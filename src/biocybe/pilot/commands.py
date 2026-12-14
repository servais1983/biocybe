"""Entrées CLI du pilote. Pas de secrets dans les arguments."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from typing import Any


def register(parsers: Any) -> None:
    def actions(name: str, help_text: str) -> Any:
        parent = parsers.add_parser(name, help=help_text)
        return parent.add_subparsers(dest="pilot_action", required=True)

    def journal(p: argparse.ArgumentParser) -> None:
        p.add_argument("--journal", type=Path, default=Path("db/incidents/incidents.jsonl"))

    guard = actions("guard", "Sceller et contrôler la référence de récupération")
    guard.add_parser("keygen", help="Nouvelle paire de clés Ed25519").add_argument(
        "directory", type=Path
    )
    for action in ("seal", "verify", "snapshot", "plan", "restore", "rollback"):
        p = guard.add_parser(action)
        p.add_argument("--seal", type=Path, required=True)
        p.add_argument("--private" if action == "seal" else "--public", type=Path, required=True)
        p.add_argument("--manifest", type=Path, default=Path("db/regeneration/baseline.json"))
        p.add_argument("--vault", type=Path, default=Path("db/regeneration/vault"))
        if action in ("plan", "restore", "rollback"):
            p.add_argument("target", type=Path)
            p.add_argument("--transaction", type=Path, required=True)
            if action != "plan":
                p.add_argument("--approve", required=True)
        if action == "snapshot":
            p.add_argument("destination", type=Path)

    exchange = actions("exchange", "Échanger des empreintes signées entre pairs connus")
    for action in ("publish", "receive", "sync"):
        p = exchange.add_parser(action)
        p.add_argument("--db", type=Path, default=Path("db/memory/immune_memory.db"))
        p.add_argument("--node", required=True)
        p.add_argument(
            "--private" if action == "publish" else "--registry", type=Path, required=True
        )
        p.add_argument("bundle", type=Path)

    dfir = actions("dfir", "Reconstituer un incident ou lancer un serveur MCP local")
    for action in ("timeline", "mcp", "list"):
        p = dfir.add_parser(action)
        journal(p)
        if action == "timeline":
            p.add_argument("incident")
            p.add_argument("--html", type=Path)

    p = dfir.add_parser("case", help="Constituer et signer le dossier d'un incident")
    journal(p)
    p.add_argument("incident")
    p.add_argument("--private", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--node")
    p.add_argument("--fleet-db", type=Path)
    p = dfir.add_parser("verify", help="Contrôler la signature et les pièces")
    p.add_argument("directory", type=Path)
    p.add_argument("--public", type=Path, required=True)
    p.add_argument("--journal", type=Path)
    fleet = actions("fleet", "Gérer les capteurs, la console et les exports SOC")
    for action in (
        "enroll",
        "rotate",
        "revoke",
        "serve",
        "list",
        "report",
        "forward",
        "ecs",
        "demo",
        "benchmark",
        "correlate",
    ):
        p = fleet.add_parser(action)
        if action not in ("report", "benchmark", "demo"):
            p.add_argument("--db", type=Path, default=Path("db/fleet.sqlite"))
        if action in ("enroll", "rotate", "revoke", "report"):
            p.add_argument("--node", required=True)
        if action in ("report", "forward"):
            p.add_argument("--url", required=True)
            p.add_argument("--ca", help="Fichier PEM de confiance")
        if action in ("forward", "ecs"):
            p.add_argument("--limit", type=int, default=100)
        if action == "ecs":
            p.add_argument("--after", type=int, default=0, help="Dernière séquence déjà exportée")
        if action == "correlate":
            p.add_argument("--window", type=int, default=900)
            p.add_argument("--minimum", type=int, default=2)
        if action == "report":
            p.add_argument(
                "--link-files", action="store_true", help="Joindre les jetons HMAC des signaux Nano"
            )
            journal(p)
            p.add_argument(
                "--heartbeat",
                type=Path,
                default=Path(os.getenv("BIOCYBE_HEARTBEAT_FILE") or "db/heartbeat"),
            )
        if action == "list":
            p.add_argument("--state", default="")
            p.add_argument("--offset", type=int, default=0)
            p.add_argument("--query", default="")
        if action in ("demo", "serve"):
            p.add_argument("--port", default=8765, type=int)
        if action == "forward":
            p.add_argument("--target", choices=["splunk", "soar"], required=True)
        if action == "benchmark":
            p.add_argument("--agents", type=int, default=5000)
            p.add_argument("--workers", type=int, default=8)


def _fleet(args: argparse.Namespace) -> dict[str, Any] | None:
    from . import fleet, forward

    action = args.pilot_action
    if action == "benchmark":
        from .benchmark import benchmark

        return benchmark(args.agents, args.workers)
    if action == "report":
        return forward.submit(
            args.url,
            args.node,
            os.getenv("BIOCYBE_AGENT_TOKEN", ""),
            fleet.local_report(
                args.journal,
                args.heartbeat,
                correlation_key=os.getenv("BIOCYBE_CORRELATION_KEY", "")
                if args.link_files
                else None,
            ),
            args.ca,
        )
    if action == "demo":
        from .demo import demo

        demo(args.port)
        return None
    registry = fleet.Fleet(args.db)
    if action in ("enroll", "rotate"):
        return {"node": args.node, "token": registry.enroll(args.node, rotate=action == "rotate")}
    if action == "revoke":
        registry.revoke(args.node)
        return {"revoked": args.node}
    if action == "correlate":
        return fleet.correlate(registry, args.window, args.minimum)
    if action == "list":
        return registry.overview(args.query, args.state, args.offset)
    if action == "serve":
        fleet.serve(registry, args.port)
    if action == "forward":
        name = "BIOCYBE_SPLUNK_TOKEN" if args.target == "splunk" else "BIOCYBE_SOAR_KEY"
        return forward.forward(
            registry, args.target, args.url, os.getenv(name, ""), args.limit, args.ca
        )
    if action == "ecs":
        for row in forward.batch(registry, "", args.limit, args.after):
            event = forward.ecs(row)
            event["event"]["sequence"] = row["seq"]
            print(json.dumps(event))
    return None


def _dispatch(args: argparse.Namespace) -> dict[str, Any] | None:
    action = args.pilot_action
    if args.command == "guard":
        from . import guard, trust

        if action == "keygen":
            return trust.generate(args.directory)
        paths = (Path(args.config), args.manifest, args.vault)
        if action in ("plan", "restore", "rollback"):
            from . import recovery

            return recovery.run(
                action,
                args.target,
                args.transaction,
                args.seal,
                args.public,
                *paths,
                approval=getattr(args, "approve", None),
            )
        if action == "seal":
            return guard.seal(args.private, args.seal, *paths)
        if action == "snapshot":
            return guard.snapshot(args.seal, args.public, *paths, args.destination)
        return {"ok": True, "manifest_sha256": guard.verify(args.seal, args.public, *paths)}
    if args.command == "exchange":
        from ..memory import ImmuneMemory
        from . import exchange

        with closing(ImmuneMemory(args.db)) as memory:
            if action == "publish":
                return exchange.publish(memory, args.node, args.private, args.bundle)
            if action == "sync":
                return exchange.sync(memory, args.node, args.registry, args.bundle)
            return exchange.receive(memory, args.node, args.registry, args.bundle)
    if args.command == "dfir":
        from .dfir import Journal, html_report

        if action in ("case", "verify"):
            from . import case

            if action == "verify":
                return case.verify(args.directory, args.public, args.journal)
            return case.build(
                args.journal,
                args.incident,
                args.out,
                args.private,
                node=args.node,
                fleet_db=args.fleet_db,
            )
        if action == "mcp":
            from .assistant import build

            build(args.journal).run(transport="stdio")
            return None
        data = Journal(args.journal)
        if action == "list":
            return data.recent()
        report = data.timeline(args.incident)
        report["related"] = data.related(args.incident)
        if args.html:
            html_report(report, args.html)
        return report
    return _fleet(args)


def execute(args: argparse.Namespace) -> int:
    try:
        result = _dispatch(args)
        if result is not None:
            print(json.dumps(result, ensure_ascii=False))
            if result.get("ok") is False:
                return 1
        return 0
    except ImportError as exc:
        print(
            f"Module manquant ({exc.name}). Installer biocybe[pilot] ou biocybe[mcp].",
            file=sys.stderr,
        )
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        OverflowError,
        RuntimeError,
        sqlite3.Error,
    ) as exc:
        print(f"BioCybe · {exc}", file=sys.stderr)
    return 2
