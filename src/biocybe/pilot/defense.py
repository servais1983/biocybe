"""Une file de travail locale. Aucun accès aux fonctions de remédiation."""

from __future__ import annotations

import logging
import queue
import secrets
import threading
import time

from ..inflammation.thymus import Thymus
from .decisions import open_ledger, require

logger = logging.getLogger(__name__)


class Defense:
    def __init__(self, config, profile):
        self.log = open_ledger(config)
        policy = self.log.policy
        require(profile == policy.profile, "Politique et profil incompatibles")
        self.thymus = Thymus(self.log)
        self.damage = None
        if policy.body["damage"]:
            from ..inflammation.damage_sources import Sources

            self.damage = Sources(self.log, self.alert, policy.body["damage"])
        self.vaccines = None
        if policy.body["vaccination"]:
            from ..nanocells.vaccines import Vaccines

            self.vaccines = Vaccines(self.log)
            self.vaccines.refresh(force=True)
        self.notify = None
        self.queue = queue.Queue(maxsize=256)
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.run, name="biocybe-defense", daemon=True)
        self.stats = dict(defense_lost=0, defense_errors=0, defense_processed=0, defense_alerts=0)

    def start(self):
        self.thread.start()

    def stop(self):
        self.done.set()
        if self.thread.ident is not None:
            try:
                self.queue.put_nowait(("stop", None))
            except queue.Full:
                pass
            self.thread.join(timeout=5)
            if self.thread.is_alive():
                self.stats["defense_errors"] += 1
                logger.warning("Traitements de défense encore en attente")

    def submit(self, kind, value):
        try:
            self.queue.put_nowait((kind, value))
        except queue.Full:
            self.stats["defense_lost"] += 1

    def moved(self, src, dst):
        if self.damage and src in self.damage.files:
            self.submit("move", (src, dst, secrets.token_hex(6)))

    def files(self, signals):
        for sig in signals:
            if sig.kind in ("integrity_change", "decoy_tamper") and sig.details.get(
                "observed_sha256"
            ):
                key = (
                    sig.details["observed_sha256"],
                    sig.source.split(".")[-1],
                    sig.details["state"],
                )
                self.submit("file", (key, sig.signal_id, sig.details.get("memory")))
                if self.damage and sig.details.get("path") in self.damage.files:
                    path = sig.details["path"]
                    self.submit("move", (path, path, sig.signal_id))

    def alert(self, title, body, critical=False):
        self.stats["defense_alerts"] += 1
        logger.warning("%s · %s", title, body)
        if self.notify is not None:
            from ..notify import Event, EventKind, Severity

            self.notify.notify(
                Event(
                    kind=EventKind.INCIDENT,
                    severity=Severity.CRITICAL if critical else Severity.WARNING,
                    title=title,
                    message="Observation seule · consulter les reçus DFIR",
                    source="defense",
                    payload=body,
                )
            )

    def handle(self, kind, value):
        if kind == "move" and self.damage:
            self.damage.change(*value, time.monotonic())
        if kind == "file":
            key, sid, memory = value
            if self.vaccines:
                found = self.vaccines.observe(key, sid, memory)
                if found:
                    self.alert(
                        "Conflit de verdict"
                        if found["kind"] == "vaccine.conflict"
                        else "Règle de parc",
                        found,
                    )
            matches = self.thymus.observe(key, sid)
            if matches:
                self.alert("Règle validée", dict(signal=sid, rules=matches))

    def tick(self):
        if self.vaccines:
            self.vaccines.refresh()
            self.stats["defense_rules"] = len(self.vaccines.index)
            self.stats["defense_stale"] = int(self.vaccines.error is not None)
        if self.damage:
            self.damage.tick(time.monotonic())
            self.stats["defense_partial"] = int(
                bool(self.stats["defense_lost"])
                or any(
                    v in {"unknown", "partial", "unverified", "stale"}
                    for v in self.damage.model.coverage.values()
                )
            )

    def run(self):
        deadline = 0.0
        while not self.done.is_set() or not self.queue.empty():
            try:
                if time.monotonic() >= deadline:
                    deadline = time.monotonic() + 1
                    self.tick()
                try:
                    kind, value = self.queue.get(timeout=max(0.01, deadline - time.monotonic()))
                except queue.Empty:
                    continue
                try:
                    if kind == "stop":
                        continue
                    self.handle(kind, value)
                    self.stats["defense_processed"] += 1
                finally:
                    self.queue.task_done()
            except Exception:
                self.stats["defense_errors"] += 1
                logger.exception("Traitement différé incomplet")
