"""Gestion du profil Nano et exercice isolé."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import tempfile
import time
from contextlib import ExitStack, closing
from pathlib import Path
from typing import Any


def register(parsers: Any) -> None:
    nano = parsers.add_parser("nano", help="Nanocellules Rust en observation locale")
    actions = nano.add_subparsers(dest="action", required=True)
    p = actions.add_parser("prepare", help="Créer les leurres et un profil à examiner")
    p.add_argument("--protect", type=Path, action="append", default=[])
    p.add_argument("--decoy", type=Path, action="append", default=[])
    p.add_argument("--advisories", type=Path, help="Avis PyPI locaux au format JSON")
    p.add_argument("--out", type=Path, required=True)
    p = actions.add_parser("sign", help="Signer un profil examiné avec la clé de l'éditeur")
    p.add_argument("draft", type=Path)
    p.add_argument("--private", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p = actions.add_parser(
        "configure", help="Vérifier et épingler le profil dans un nouveau YAML de pilote"
    )
    p.add_argument("profile", type=Path)
    p.add_argument("--public", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument(
        "--file-events",
        action="store_true",
        help="Réveiller Nano lors des changements des fichiers du profil",
    )
    p.add_argument("--cycle-log", type=Path, help="Nouveau fichier JSONL pour la recette")
    p.add_argument("--interval", type=int, default=5, help="Période de contrôle en secondes")
    p = actions.add_parser("pilot-report", help="Coût du processus et qualifications locales")
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--journal", type=Path, required=True)
    p.add_argument("--days", type=int, default=14)
    p = actions.add_parser("doctor", help="Contrôler la fraîcheur des mesures Nano")
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--max-age", type=int, default=180)
    p = actions.add_parser("evaluate", help="Évaluer les signaux sur des fenêtres étiquetées")
    p.add_argument("--journal", type=Path, required=True)
    p.add_argument("--truth", type=Path, required=True)
    p.add_argument("--kind")
    p.add_argument("--min-precision", type=float)
    p.add_argument("--min-recall", type=float)
    p.add_argument("--max-delay-ms", type=int)
    p.add_argument("--cycles", type=Path, help="Trace des cycles de cette session de recette")
    p.add_argument("--max-gap-ms", type=int, help="Écart maximal entre deux cycles de recette")
    p = actions.add_parser(
        "benchmark",
        help="Comparer les lectures périodiques et les notifications sur les mêmes témoins",
    )
    p.add_argument("--rounds", type=int, default=12)
    p.add_argument(
        "--resources",
        action="store_true",
        help="Isoler les deux capteurs pour mesurer le CPU, la mémoire et le nombre de fils",
    )
    p.add_argument("--out", type=Path, required=True)
    actions.add_parser("check", help="Vérifier le profil et inspecter une fois sans publier")
    p = actions.add_parser("self-test", help="Exercice isolé avec deux fichiers temporaires")
    p.add_argument("--cycles", type=int, default=10, help="Cycles au repos, 1 à 10 000")
    p.add_argument(
        "--html", type=Path, help="Conserver la chronologie de test dans un nouveau fichier"
    )


def exercise(cycles: int, html: Path | None = None) -> dict[str, Any]:
    from ..inflammation import IncidentStore, InflammationConfig, InflammationEngine
    from ..memory import DISPOSITION_CONFIRMED_MALICIOUS, VERDICT_MALICIOUS, ImmuneMemory
    from ..pilot.dfir import Journal, html_report
    from ..pilot.trust import digest, generate
    from ..regeneration import SelfHealer
    from .profile import approve, prepare
    from .service import NanoService

    if not 1 <= cycles <= 10_000:
        raise ValueError("Nombre de cycles hors limites")
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
        root = Path(work).resolve()
        target, decoy = root / "service.conf", root / "temoin.txt"
        draft, profile = root / "draft.json", root / "profile.json"
        journal = root / "journal.jsonl"
        target.write_bytes(b"mode=pilot\n")
        key = generate(root / "issuer")
        prepare([target], [decoy], None, draft)
        signed = approve(draft, root / "issuer/private.key", profile)
        engine = InflammationEngine(
            InflammationConfig(focus_seconds=60), store=IncidentStore(journal)
        )
        healer = SelfHealer(root / "vault", root / "manifest.json", audit_fn=lambda *a, **k: None)
        healer.baseline([target])
        memory = stack.enter_context(closing(ImmuneMemory(root / "memory.sqlite")))
        content = b"mode=changed\n"
        sha = digest(content)
        memory.remember(sha, indicator_type="sha256", verdict=VERDICT_MALICIOUS)
        memory.set_disposition(sha, "sha256", DISPOSITION_CONFIRMED_MALICIOUS)
        service = NanoService(
            {**signed, "publisher": key["public"]}, engine, memory=memory, healer=healer
        )
        start = time.perf_counter()
        cpu = time.process_time()
        idle = sum(len(service.poll()) for _ in range(cycles))
        cpu_ms = (time.process_time() - cpu) * 1000
        wall_ms = (time.perf_counter() - start) * 1000
        decoy.write_bytes(b"changed")
        first = service.poll()
        target.write_bytes(content)
        second = service.poll()
        repeat = service.poll()
        decoy.unlink()
        missing = service.poll()
        incidents = engine.open_incidents()
        timeline = Journal(journal).timeline(incidents[0].incident_id) if incidents else {}
        checks = {
            "idle": idle == 0,
            "decoy": [s.kind for s in first] == ["decoy_tamper"],
            "integrity": len(second) == 1
            and second[0].kind == "integrity_change"
            and second[0].details.get("decoy_corroborated") is True,
            "memory": len(second) == 1
            and second[0].details.get("memory") == DISPOSITION_CONFIRMED_MALICIOUS,
            "recovery": len(second) == 1 and second[0].details.get("recovery") == "verified",
            "deduplicated": not repeat,
            "deletion": len(missing) == 1 and missing[0].details["state"] == "missing",
            "systemic": len(incidents) == 1 and incidents[0].severity == "systemic",
            "dfir": timeline.get("signals") == 3
            and timeline.get("missing_signals") == 0
            and engine.snapshot()["focus_updates"] == 1,
            "observation": target.read_bytes() == content
            and not decoy.exists()
            and all(i.observe_only for i in incidents),
        }
        if html is not None and timeline:
            html_report(timeline, html, exercise=True)
        return {
            "ok": all(checks.values()),
            "checks": checks,
            "metrics": service.snapshot(),
            "idle": {"cycles": cycles, "cpu_ms": round(cpu_ms, 3), "elapsed_ms": round(wall_ms, 3)},
        }


def _run(args: argparse.Namespace) -> dict[str, Any]:
    from .profile import approve, prepare

    if args.action == "benchmark":
        from .benchmark import run

        return run(args.out, args.rounds, resources=args.resources)
    if args.action == "doctor":
        from .evaluation import doctor

        return doctor(args.db, args.max_age)
    if args.action == "evaluate":
        from .evaluation import evaluate

        return evaluate(
            args.journal,
            args.truth,
            kind=args.kind,
            min_precision=args.min_precision,
            min_recall=args.min_recall,
            max_delay_ms=args.max_delay_ms,
            cycles=args.cycles,
            max_gap_ms=args.max_gap_ms,
        )
    if args.action == "pilot-report":
        from .measurement import report

        return report(args.db, args.journal, args.days)
    if args.action == "prepare":
        return prepare(args.protect, args.decoy, args.advisories, args.out)
    if args.action == "sign":
        return approve(args.draft, args.private, args.out)
    if args.action == "configure":
        from .profile import configure

        return configure(
            args.profile,
            args.public,
            args.out,
            file_events=args.file_events,
            cycle_log=args.cycle_log,
            interval=args.interval,
        )
    if args.action == "self-test":
        return exercise(args.cycles, args.html)

    from ..cli import _load_config
    from ..inflammation import InflammationEngine
    from .service import configured

    service = configured(_load_config(args.config) or {}, InflammationEngine(), check=True)
    if service is None:
        raise ValueError("Profil non configuré")
    findings = service.inspect()
    stats = service.snapshot()
    return {
        "ok": not findings and not stats["errors"] and not stats["limited"],
        "errors": stats["errors"],
        "limited": stats["limited"],
        "findings": [
            {"kind": s.kind, "cell": s.source, "entities": s.entities, "details": s.details}
            for s in findings
        ],
    }


def execute(args: argparse.Namespace) -> int:
    try:
        result = _run(args)
        print(json.dumps(result, ensure_ascii=False))
        return 1 if result.get("ok") is False else 0
    except (
        OSError,
        sqlite3.Error,
        ValueError,
        TypeError,
        KeyError,
        RuntimeError,
        OverflowError,
    ) as exc:
        print(f"BioCybe Nano · {exc}", file=sys.stderr)
        return 2
