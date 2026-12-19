"""Sondes locales en lecture seule, déduplication et publication sur le moteur existant."""

from __future__ import annotations

import errno
import logging
import math
import os
import threading
import time
from importlib import metadata
from pathlib import Path
from typing import Any

import psutil

from ..inflammation import DangerSignal, InflammationEngine, dir_entity, file_entity
from ..memory import ImmuneMemory
from ..regeneration import SelfHealer
from . import behavior
from .cycles import CycleLog
from .measurement import Meter
from .notifications import Changes
from .profile import ReferenceFile, load

logger = logging.getLogger("biocybe.nanocells")


def native() -> Any:
    try:
        import biocybe_nanocells
    except ImportError as exc:
        raise ValueError(
            "Installer l'extension avec python -m pip install ./native/nanocells"
        ) from exc
    if getattr(biocybe_nanocells, "API_VERSION", None) != 1:
        raise ValueError("Version de l'extension incompatible")
    return biocybe_nanocells


def _signal(
    kind: str, cell: str, weight: int, entities: tuple[str, ...], summary: str, **details: Any
) -> DangerSignal:
    return DangerSignal(
        kind,
        "nano." + cell,
        weight,
        entities,
        summary,
        details=details,
        host_factor=0,
        observe_only=True,
    )


def _processes() -> list[tuple[int, str]]:
    result = []
    for proc in psutil.process_iter(["pid", "exe"]):
        exe = proc.info.get("exe")
        if exe:
            result.append((proc.pid, os.path.normcase(exe)))
    return result


def _process_sample(pid: int, expected_path: str) -> tuple[float, list[str] | None] | None:
    """Relire l'identité autour de la collecte, sans réutiliser le cache de process_iter."""
    proc = psutil.Process(pid)
    started = proc.create_time()
    if not math.isfinite(started) or started <= 0 or os.path.normcase(proc.exe()) != expected_path:
        return None
    query = getattr(proc, "net_connections", None) or proc.connections
    try:
        peers = [
            c.raddr.ip for c in query(kind="tcp") if c.status == psutil.CONN_ESTABLISHED and c.raddr
        ]
    except (OSError, psutil.AccessDenied):
        # Conserver le constat sur le processus même si les sockets sont inaccessibles.
        peers = None
    after = psutil.Process(pid)
    if after.create_time() != started or os.path.normcase(after.exe()) != expected_path:
        return None
    return started, peers


def _inventory() -> list[tuple[str, str]]:
    return [
        (name, d.version)
        for d in metadata.distributions()
        if (name := d.metadata["Name"]) and d.version
    ]


class NanoService:
    """Un seul producteur par service. Les métriques ne contiennent aucun chemin."""

    def __init__(
        self,
        config: dict,
        engine: InflammationEngine,
        *,
        memory: ImmuneMemory | None = None,
        healer: SelfHealer | None = None,
    ):
        self.interval = config.get("interval", 5)
        if type(self.interval) is not int or not 1 <= self.interval <= 3600:
            raise ValueError("Intervalle des nanocellules hors limites (1 à 3 600 s)")
        self.profile = load(config)
        self._references = [
            (item, ReferenceFile(Path(item["path"]))) for item in self.profile["files"]
        ]
        self.behavior = behavior.configured(config, self.interval)
        db = config.get("pilot_db")
        if db is not None and (not isinstance(db, str) or not db.strip()):
            raise ValueError("Chemin de mesure du pilote invalide")
        self.meter = Meter(Path(db)) if db else None
        self.file_events = config.get("file_events", False)
        if type(self.file_events) is not bool or (self.file_events and not self.profile["files"]):
            raise ValueError("file_events requiert un booléen et des fichiers à surveiller")
        self._profile_sha = config["sha256"]
        self._trace_path = config.get("cycle_log")
        if self._trace_path is not None and (
            not isinstance(self._trace_path, str) or not self._trace_path.strip()
        ):
            raise ValueError("Chemin de trace de recette invalide")
        self._trace: CycleLog | None = None
        self._wake = threading.Event()
        self._watch: Changes | None = None
        self._retry_at = 0.0
        self._backoff = 1.0
        self.rust = native()
        self.engine = engine
        self.memory = memory
        self.healer = healer
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="biocybe.nano", daemon=True)
        self._prior: dict[tuple[str, str, str, bool], str] = {}
        self._next_inventory = 0.0
        self._exposures: list[DangerSignal] = []
        self._stats = dict(
            scans=0,
            emitted=0,
            active=0,
            errors=0,
            limited=0,
            last_scan=0,
            events_requested=int(self.file_events),
            events_active=0,
            event_scans=0,
            event_failures=0,
            event_overflows=0,
            event_recoveries=0,
            trace_errors=0,
            below_threshold=0,
            visibility_gaps=0,
            consecutive_gaps=0,
            last_healthy=0,
        )

        self.defense = None
        protection = config.get("defense", {})
        if protection.get("enabled") is True:
            from ..pilot.defense import Defense

            try:
                self.defense = Defense(protection, self._profile_sha)
            except Exception:
                self._stats["defense_errors"] = 1
                logger.exception("Défense facultative indisponible. Maintien de la collecte Nano.")

    def start(self) -> None:
        if self._thread.ident is not None:
            raise RuntimeError("Service déjà démarré")
        if self._trace_path:
            try:
                self._trace = CycleLog(
                    Path(self._trace_path), self.engine.host, self._profile_sha, self.file_events
                )
            except (OSError, ValueError):
                self._stats["trace_errors"] += 1
                self._stats["errors"] += 1
                logger.error("Trace non créée. Choisir un chemin neuf pour une nouvelle recette.")
        try:
            if self.defense:
                self.defense.start()
            self._thread.start()
        except BaseException:
            if self.defense:
                self.defense.stop()
            if self._trace:
                self._trace.close()
            raise

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        self._thread.join(timeout=5)
        if self.defense:
            self.defense.stop()
        if self._thread.is_alive():
            logger.warning("Arrêt différé de la collecte Nano")

    def snapshot(self) -> dict[str, int]:
        stats = self._stats.copy()
        if self.defense:
            stats.update(self.defense.stats)
            stats["defense_queue"] = self.defense.queue.qsize()
        stats.update(self.engine.journal_status())
        if self.behavior:
            stats["behavior_samples"] = self.behavior.samples
            stats["behavior_active"] = len(self.behavior.active)
        return stats

    def _stop_watch(self) -> None:
        watch, self._watch = self._watch, None
        self._stats["events_active"] = 0
        if watch:
            try:
                watch.stop()
            except Exception:
                self._stats["errors"] += 1
                logger.exception("Arrêt incomplet des notifications Nano")

    def _watch_failed(self, exc: Exception) -> None:
        self._stats["errors"] += 1
        self._stats["event_failures"] += 1
        if isinstance(exc, OSError) and exc.errno == getattr(errno, "ENOBUFS", -1):
            self._stats["event_overflows"] += 1
        self._stop_watch()
        self._retry_at = time.monotonic() + self._backoff
        logger.warning(
            "Notifications interrompues (%s), contrôle périodique maintenu, nouvel essai dans %g s",
            type(exc).__name__,
            self._backoff,
        )
        self._backoff = min(60.0, self._backoff * 2)

    def _subscribe(self) -> None:
        try:
            self._watch = Changes([item["path"] for item in self.profile["files"]], self._wake)
            self._watch.start()
            if not self._watch.healthy():
                raise RuntimeError("Observateur inactif")
        except Exception as exc:
            self._watch_failed(exc)
            return
        if self._retry_at:
            self._stats["event_recoveries"] += 1
        self._retry_at = 0.0
        self._backoff = 1.0
        self._stats["events_active"] = 1

    def _loop(self) -> None:
        try:
            self._collect()
        finally:
            self._stop_watch()
            if self._trace:
                self._trace.close()

    def _collect(self) -> None:
        while not self._stop.is_set():
            cycle_start = time.monotonic()
            self._wake.clear()
            if self.file_events and not self._watch and cycle_start >= self._retry_at:
                self._subscribe()
            before = (self._stats["errors"], self._stats["limited"])
            emitted = []
            try:
                emitted = self.poll()
            except Exception:
                self._stats["errors"] += 1
                logger.exception("Échec du cycle des nanocellules")
            if self._watch:
                try:
                    if not self._watch.healthy():
                        raise RuntimeError("Abonnement interrompu")
                except Exception as exc:
                    self._watch_failed(exc)
            healthy = before == (self._stats["errors"], self._stats["limited"]) and (
                not self.file_events or self._watch is not None
            )
            if self._trace:
                try:
                    self._trace.record(emitted, healthy)
                except (OSError, ValueError):
                    self._stats["trace_errors"] += 1
                    self._stats["errors"] += 1
                    logger.exception("Trace interrompue, collecte maintenue")
                    try:
                        self._trace.close()
                    except OSError:
                        logger.warning("Échec de fermeture de la trace")
                    self._trace = None
            if healthy and not self._stats["trace_errors"]:
                self._stats["last_healthy"] = int(time.time())
                self._stats["consecutive_gaps"] = 0
            else:
                self._stats["consecutive_gaps"] += 1
                self._stats["visibility_gaps"] += 1
            if self._stop.is_set():
                break
            if not self._watch:
                delay = float(self.interval)
                if self.file_events:
                    delay = min(delay, max(0.0, self._retry_at - time.monotonic()))
                self._stop.wait(delay)
                continue
            try:
                changed = self._watch.wait(self.interval)
            except Exception as exc:
                self._watch_failed(exc)
                # Respecter la même cadence maximale en cas de perte juste après un cycle.
                self._stop.wait(max(0.0, cycle_start + 0.1 - time.monotonic()))
                continue
            if changed and not self._stop.is_set():
                # Un seul producteur et au plus dix réveils par seconde, même en rafale.
                if not self._stop.wait(max(0.01, cycle_start + 0.1 - time.monotonic())):
                    self._stats["event_scans"] += 1

    def _files(self) -> tuple[list[DangerSignal], set[str]]:
        findings = []
        changed = set()
        groups = []
        for item, reference in self._references:
            path = reference.path
            decoy = item["role"] == "decoy"
            state = "modified"
            try:
                content = reference.read()
            except FileNotFoundError:
                content, state = None, "missing"
            except (OSError, ValueError, RuntimeError):
                content, state = None, "unavailable"
                self._stats["errors"] += 1
            kind, actual = self.rust.file_check(item["sha256"], decoy, content)
            if kind == "ok":
                continue
            entities: tuple[str, ...] = (file_entity(path), dir_entity(path.parent))
            if state == "unavailable":
                kind = "reference_unavailable"
                entities = entities[:1]
            else:
                groups.append((entities[1], entities[0], decoy))
                if not decoy and state == "modified":
                    changed.add(os.path.normcase(str(path)))
            findings.append(
                _signal(
                    kind,
                    item["role"],
                    75 if decoy and state != "unavailable" else 50,
                    entities,
                    f"{item['role']} · {path.name} ({state})",
                    state=state,
                    path=str(path),
                    expected_sha256=item["sha256"],
                    observed_sha256=actual,
                )
            )
        corroborated = set(self.rust.corroborated(groups))
        for finding in findings:
            if corroborated.intersection(finding.entities):
                # Contexte dérivé, aucun poids supplémentaire.
                finding.details["decoy_corroborated"] = True
        return findings, changed

    def _recovery(self, signal: DangerSignal) -> None:
        details = signal.details
        if "expected_sha256" not in details:
            return
        if self.healer is not None:
            try:
                details["recovery"] = self.healer.recovery_status(
                    details["path"], details["expected_sha256"]
                )
            except (OSError, ValueError):
                self._stats["errors"] += 1
                details["recovery"] = "invalid"

    def _recall(self, signal: DangerSignal) -> None:
        """Consultation locale uniquement. Un pair ne peut confirmer pour le SOC."""
        details = signal.details
        if self.memory is not None and details.get("observed_sha256"):
            try:
                record = self.memory.recall(details["observed_sha256"], "sha256")
                if record and record.is_confirmed_malicious:
                    details["memory"] = "confirmed_malicious"
                    signal.weight = 95
                elif record and record.is_confirmed_benign:
                    details["memory"] = "confirmed_benign"
                elif self.memory.peer_count(details["observed_sha256"], int(time.time())) >= 2:
                    details["memory"] = "peer_corroborated"
                elif record and (record.source or "").startswith("peer:"):
                    details["memory"] = "peer_unreviewed"
            except Exception:
                self._stats["errors"] += 1
                logger.exception("Lecture de la mémoire Nano indisponible")

    def _context(self, paths: set[str]) -> list[DangerSignal]:
        if not paths:
            return []
        findings = []
        matches = self.rust.sentinel(paths, _processes())
        self._stats["limited"] += max(0, len(matches) - 32)
        for pid, path in matches[:32]:
            try:
                sample = _process_sample(pid, path)
            except (OSError, psutil.Error):
                sample = None
            if sample is None:
                self._stats["errors"] += 1
                continue
            started, peers = sample
            entities = (file_entity(path),)
            findings.append(
                _signal(
                    "process_path_drift",
                    "sentinel",
                    45,
                    entities,
                    "Exécutable en cours au chemin modifié",
                    pid=pid,
                    process_created_at=started,
                )
            )
            if peers is None:
                self._stats["errors"] += 1
                continue
            count = self.rust.network(peers)
            if count:
                findings.append(
                    _signal(
                        "drift_connection",
                        "network",
                        30,
                        entities,
                        "Connexion TCP établie hors boucle locale au chemin modifié",
                        pid=pid,
                        process_created_at=started,
                        connections=count,
                    )
                )
        return findings

    def _packages(self, now: float) -> list[DangerSignal]:
        rules = self.profile["advisories"]
        if not rules or now < self._next_inventory:
            return self._exposures
        matches = self.rust.exposures(_inventory(), [(r["package"], r["version"]) for r in rules])
        self._exposures = []
        for i in matches:
            rule = rules[i]
            name = rule["package"]
            self._exposures.append(
                _signal(
                    "package_exposure",
                    "vulnerability",
                    50,
                    (f"pypi:{name}@{rule['version']}:{rule['id']}",),
                    f"{name} {rule['version']} · {rule['id']} · correctif proposé {rule['fixed']}",
                    **rule,
                )
            )
        self._next_inventory = now + 300
        return self._exposures

    def inspect(self) -> list[DangerSignal]:
        findings, changed = self._files()
        for collect in (lambda: self._context(changed), lambda: self._packages(time.monotonic())):
            try:
                findings.extend(collect())
            except Exception:
                self._stats["errors"] += 1
                logger.exception("Source de contexte Nano indisponible")
        return findings

    def poll(self) -> list[DangerSignal]:
        started = time.monotonic()
        errors = self._stats["errors"]
        findings = self.inspect()
        if self.behavior:
            try:
                learn = not findings and errors == self._stats["errors"]
                for fact in self.behavior.sample(time.monotonic(), learn=learn):
                    findings.append(
                        _signal(
                            "behavior_surge",
                            "behavior",
                            50,
                            ("behavior:" + fact["metric"],),
                            "Hausse persistante par rapport au profil local",
                            **fact,
                        )
                    )
            except Exception:
                self.behavior.reset()
                self._stats["errors"] += 1
                logger.exception("Profil comportemental indisponible")
        emitted = []
        seen: dict[tuple[str, str, str, bool], str] = {}
        files: dict[str, str] = {}
        instances: dict[tuple[str, int, float], str] = {}
        for sig in findings:
            # Un fichier peut changer plusieurs fois sans revenir à sa référence.
            # Une confirmation locale arrivée depuis le dernier cycle compte aussi.
            self._recall(sig)
            entity = sig.entities[0]
            details = sig.details
            identity = details.get("observed_sha256") or str(details.get("state", ""))
            # Les sondes produisent le fichier, puis chaque processus et ses sockets.
            # Une nouvelle version du fichier ou un PID recyclé ouvre une autre chaîne.
            if sig.kind in ("process_path_drift", "drift_connection"):
                instance = (entity, details["pid"], details["process_created_at"])
                parent = files[entity] if sig.kind == "process_path_drift" else instances[instance]
                details["parent_signal_id"] = parent
                identity = f"{parent}:{instance[1]}:{instance[2]}"
            key = (
                sig.kind,
                entity,
                identity,
                details.get("memory") == "confirmed_malicious",
            )
            previous = seen.get(key) or self._prior.get(key)
            if previous is None:
                self._recovery(sig)
                emitted.append(sig)
            seen[key] = previous or sig.signal_id
            if sig.kind == "integrity_change":
                files[entity] = seen[key]
            elif sig.kind == "process_path_drift":
                instances[instance] = seen[key]
        status = self.engine.journal_status()
        below = self.engine.ingest_nano(emitted)
        self._stats["below_threshold"] += below
        current = self.engine.journal_status()
        if current.get("journal_degraded") or current.get("journal_dropped") != status.get(
            "journal_dropped"
        ):
            self._stats["errors"] += 1
        self._prior = seen
        if self.defense and emitted:
            self.defense.files(emitted)
        # La décroissance seule ne signifie pas que le fichier est revenu à
        # sa référence. Le maintien expire si le collecteur cesse de répondre.
        if findings:
            self.engine.renew_observations(
                (sig.entities[0] for sig in findings), seconds=3 * self.interval
            )
        self._stats["scans"] += 1
        self._stats["emitted"] += len(emitted)
        self._stats["active"] = len(seen)
        self._stats["last_scan"] = int(time.time())
        if self.meter:
            try:
                self.meter.record((time.monotonic() - started) * 1000, self._stats["errors"])
            except Exception:
                self._stats["errors"] += 1
                logger.exception("Mesure du pilote indisponible")
        return emitted


def configured(
    config: dict,
    engine: InflammationEngine | None,
    *,
    check: bool = False,
    memory: ImmuneMemory | None = None,
    healer: SelfHealer | None = None,
) -> NanoService | None:
    options = config.get("nanocells", {})
    if not isinstance(options, dict) or type(options.get("enabled", False)) is not bool:
        raise ValueError("nanocells.enabled doit être un booléen")
    if not check and not options.get("enabled"):
        return None
    if engine is None:
        raise ValueError("Le moteur inflammatoire doit être actif")
    if "focus_seconds" not in (config.get("inflammation") or {}):
        engine.config.focus_seconds = 60
    return NanoService(options, engine, memory=memory, healer=healer)
