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

    defense = actions("defense", "Politiques et décisions signées")
    sign = defense.add_parser("sign")
    sign.add_argument(
        "domain", choices=("policy", "window", "review", "observations", "quality", "withdraw")
    )
    sign.add_argument("body", type=Path)
    sign.add_argument("--private", type=Path, required=True)
    sign.add_argument("--out", type=Path, required=True)
    sample = defense.add_parser("prepare-window")
    sample.add_argument("spec", type=Path)
    sample.add_argument("--out", type=Path, required=True)
    defense.add_parser("status")
    for action in ("attest", "approve", "publish"):
        p = defense.add_parser(action)
        p.add_argument("body", type=Path)
        p.add_argument("--private", type=Path, required=True)
        p.add_argument("--out", type=Path, required=True)
        if action == "approve":
            p.add_argument("--role", choices=("analyst", "lead"), required=True)
        else:
            p.add_argument("--registry", type=Path, required=True)
        if action == "attest":
            p.add_argument("--origin", required=True)
            for name in ("directory", "public", "journal", "events"):
                p.add_argument("--" + name, type=Path, required=True)
    review = defense.add_parser("review")
    review.add_argument("request", type=Path)
    export = defense.add_parser("export")
    export.add_argument("--after", type=int, default=0)
    export.add_argument("--out", type=Path, required=True)

    guard = actions("guard", "Sceller et contrôler la référence de récupération")
    guard.add_parser("keygen", help="Nouvelle paire de clés Ed25519").add_argument(
        "directory", type=Path
    )
    for action in ("seal", "verify", "snapshot", "plan", "restore", "rollback", "audit"):
        p = guard.add_parser(action)
        p.add_argument("--seal", type=Path, required=True)
        p.add_argument("--private" if action == "seal" else "--public", type=Path, required=True)
        p.add_argument("--manifest", type=Path, default=Path("db/regeneration/baseline.json"))
        p.add_argument("--vault", type=Path, default=Path("db/regeneration/vault"))
        if action in ("plan", "restore", "rollback", "audit"):
            p.add_argument("target", type=Path)
            p.add_argument("--transaction", type=Path, required=True)
            if action == "audit":
                p.add_argument(
                    "--receipt",
                    required=True,
                    dest="approve",
                    help="Empreinte du reçu de restauration",
                )
            elif action != "plan":
                p.add_argument("--approve", required=True)
        if action == "snapshot":
            p.add_argument("destination", type=Path)

    exchange = actions("exchange", "Échanger des empreintes signées entre pairs connus")
    for action in ("train", "aggregate"):
        p = exchange.add_parser(action, help="Calculer ou agréger des profils statistiques signés")
        p.add_argument("--node", required=True)
        p.add_argument("--group", required=True)
        if action == "train":
            p.add_argument("--private", type=Path, required=True)
            p.add_argument("--out", type=Path, required=True)
        else:
            p.add_argument("--registry", type=Path, required=True)
            p.add_argument("--inbox", type=Path, required=True)
            p.add_argument("--state", type=Path, required=True)
    for action in ("publish", "receive", "sync"):
        p = exchange.add_parser(action)
        p.add_argument("--db", type=Path, default=Path("db/memory/immune_memory.db"))
        p.add_argument("--node", required=True)
        p.add_argument(
            "--private" if action == "publish" else "--registry", type=Path, required=True
        )
        p.add_argument("bundle", type=Path)

    dfir = actions("dfir", "Reconstituer un incident ou lancer un serveur MCP local")
    p = dfir.add_parser("demo", help="Construire un dossier signé sur données fictives")
    p.add_argument("--out", type=Path, required=True)
    for action in ("timeline", "mcp", "list"):
        p = dfir.add_parser(action)
        journal(p)
        if action == "timeline":
            p.add_argument("incident")
            p.add_argument("--html", type=Path)
            p.add_argument("--events", type=Path, help="Export système JSONL du même hôte")

    p = dfir.add_parser("case", help="Constituer et signer le dossier d'un incident")
    p.add_argument("--receipts", type=Path)
    journal(p)
    p.add_argument("--events", type=Path, help="Export système JSONL du même hôte")
    p.add_argument("incident")
    p.add_argument("--private", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--node")
    source = p.add_mutually_exclusive_group()
    source.add_argument("--fleet-db", type=Path)
    source.add_argument("--registry", type=Path)
    p.add_argument("--tenant")
    p = dfir.add_parser("verify", help="Contrôler la signature et les pièces")
    p.add_argument(
        "--defense", action="store_true", help="Vérifier les reçus de la politique locale"
    )
    p.add_argument("--events", type=Path, help="Comparer l'export système au dossier signé")
    p.add_argument("directory", type=Path)
    p.add_argument("--public", type=Path, required=True)
    p.add_argument("--journal", type=Path)
    fleet = actions("fleet", "Gérer les capteurs, la console et les exports SOC")
    for action in (
        "init-client",
        "backup",
        "verify-backup",
        "recover",
        "relay",
        "mirror",
        "watch",
        "sync-reviews",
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
        if action in ("backup", "verify-backup", "recover"):
            p.add_argument("directory", type=Path)
            p.add_argument(
                "--private" if action == "backup" else "--public", type=Path, required=True
            )
        if action not in (
            "report",
            "relay",
            "mirror",
            "watch",
            "benchmark",
            "demo",
            "verify-backup",
        ):
            source = p.add_mutually_exclusive_group()
            source.add_argument("--db", type=Path)
            source.add_argument("--registry", type=Path, help="Registre JSON des clients")
            if action != "serve":
                p.add_argument("--tenant", help="Identifiant du client")
        if action in ("enroll", "rotate", "revoke", "report", "relay", "mirror"):
            p.add_argument("--node", required=True)
        if action in ("report", "forward", "relay", "mirror", "watch", "sync-reviews"):
            p.add_argument("--url", required=action != "forward")
            p.add_argument("--ca", help="Fichier PEM de confiance")
        if action in ("forward", "ecs"):
            p.add_argument("--limit", type=int, default=100)
        if action == "ecs":
            p.add_argument("--after", type=int, default=0, help="Dernière séquence déjà exportée")
        if action == "correlate":
            p.add_argument("--window", type=int, default=900)
            p.add_argument("--minimum", type=int, default=2)
        if action in ("mirror", "watch"):
            p.add_argument("--secondary", required=True)
            p.add_argument("--secondary-ca", help="Fichier PEM du secours")
        if action == "watch":
            p.add_argument("--node")
            p.add_argument("--incident")
            p.add_argument("--state", choices=["new", "open", "closed"], default="")
            p.add_argument("--offset", type=int, default=0)
        if action in ("mirror", "relay"):
            p.add_argument(
                "--context", action="store_true", help="Inclure les faits Nano minimisés"
            )
            p.add_argument(
                "--link-activity",
                action="store_true",
                help="Inclure le contexte Nano et les liens fichier, processus et connexion",
            )
            p.add_argument("--outbox", type=Path, required=True)
        if action in ("relay", "mirror", "sync-reviews"):
            p.add_argument("--batches", type=int, default=16)
        if action == "relay":
            mode = p.add_mutually_exclusive_group()
            mode.add_argument("--status", action="store_true")
            mode.add_argument("--queue-only", action="store_true")
            mode.add_argument("--flush-only", action="store_true")
        if action in ("report", "relay", "mirror"):
            p.add_argument(
                "--link-files", action="store_true", help="Joindre les jetons HMAC des signaux Nano"
            )
            journal(p)
        if action in ("report", "mirror"):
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
    if action in ("mirror", "watch", "sync-reviews"):
        from . import ha
        from .tenants import Directory

        if action == "watch":
            return ha.watch(
                args.url,
                args.secondary,
                os.getenv("BIOCYBE_SOC_TOKEN", ""),
                os.getenv("BIOCYBE_SOC_SECONDARY_TOKEN", ""),
                ca=args.ca,
                secondary_ca=args.secondary_ca,
                node=args.node,
                incident=args.incident,
                state=args.state,
                offset=args.offset,
            )
        if action == "sync-reviews":
            if not args.registry or not args.tenant:
                raise ValueError("Indiquer --registry et --tenant pour la réplication")
            directory = Directory(args.registry)
            if "replica_env" in directory.clients.get(args.tenant, {}):
                raise ValueError("Réplication sortante interdite depuis le secours")
            return ha.sync_reviews(
                directory.open(args.tenant, readonly=True),
                args.url,
                os.getenv("BIOCYBE_REPLICA_TOKEN", ""),
                args.ca,
                args.batches,
            )
        return ha.mirror(
            args.journal,
            args.heartbeat,
            args.outbox,
            args.node,
            args.url,
            args.secondary,
            os.getenv("BIOCYBE_AGENT_TOKEN", ""),
            os.getenv("BIOCYBE_SECONDARY_TOKEN", ""),
            ca=args.ca,
            secondary_ca=args.secondary_ca,
            batches=args.batches,
            context=args.context,
            link_activity=args.link_activity,
            secret=os.getenv("BIOCYBE_CORRELATION_KEY", "") if args.link_files else None,
        )
    if action == "relay":
        from .relay import Relay

        if (args.flush_only or args.status) and not args.outbox.is_file():
            raise ValueError("File existante requise")
        relay = Relay(args.outbox, args.journal, args.node, args.url)
        if args.status:
            return {"pending": relay.depth()}
        staged = (
            {}
            if args.flush_only
            else relay.stage(
                os.environ.get("BIOCYBE_CORRELATION_KEY", "") if args.link_files else None,
                context=args.context,
                link_activity=args.link_activity,
            )
        )
        result = (
            {"pending": relay.depth()}
            if args.queue_only
            else relay.flush(os.getenv("BIOCYBE_AGENT_TOKEN", ""), args.ca, args.batches)
        )
        ok = staged.get("status", "caught_up") == "caught_up" and (
            args.queue_only or not result["pending"]
        )
        return {"ok": ok, **staged, **result}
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
    if action in ("backup", "verify-backup", "recover"):
        from . import backup
        from .tenants import Directory

        if action == "verify-backup":
            return backup.verify(args.directory, args.public)
        if bool(args.registry) != bool(args.tenant):
            raise ValueError("Indiquer --registry et --tenant ensemble")
        if action == "recover":
            if not args.registry and not args.db:
                raise ValueError("Indiquer une nouvelle base avec --db")
            dest = Directory(args.registry).path(args.tenant) if args.registry else args.db
            return backup.recover(args.directory, args.public, dest, args.tenant)
        source = (
            Directory(args.registry).open(args.tenant, readonly=True)
            if args.registry
            else fleet.Fleet(args.db or Path("db/fleet.sqlite"), readonly=True)
        )
        return backup.backup(source, args.directory, args.private)
    if args.registry:
        from .tenants import Directory

        directory = Directory(args.registry)
        if action == "serve":
            fleet.serve_app(directory.app(), args.port)
            return None
        if not args.tenant:
            raise ValueError("--tenant requis avec --registry")
        if action == "init-client":
            return directory.initialize(args.tenant)
        if action == "forward":
            if args.url:
                raise ValueError("La destination est définie par le registre")
            return directory.deliver(args.tenant, args.target, args.limit, args.ca)
        registry = directory.open(args.tenant)
    else:
        if getattr(args, "tenant", None) or action == "init-client":
            raise ValueError("--registry requis pour le mode multiclient")
        if action == "forward" and not args.url:
            raise ValueError("--url requis pour le mode monoclient")
        registry = fleet.Fleet(args.db or Path("db/fleet.sqlite"))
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
            event = forward.ecs(row, registry.tenant)
            event["event"]["sequence"] = row["seq"]
            print(json.dumps(event))
    return None


def _dispatch(args: argparse.Namespace) -> dict[str, Any] | None:
    action = args.pilot_action
    if args.command == "defense":
        from ..cli import _load_config
        from ..inflammation.thymus import Thymus
        from .decisions import DOMAIN, open_ledger, read
        from .trust import encode, save_new, signed

        if action == "sign":
            save_new(args.out, encode(signed(args.private, DOMAIN + args.domain, read(args.body))))
            return {"ok": True, "file": str(args.out)}
        settings = (_load_config(args.config) or {})["nanocells"]["defense"]
        if action in ("attest", "approve", "publish"):
            import time

            from . import vaccination
            from .decisions import Policy
            from .tenants import Directory

            site_policy = Policy(settings["issuer"], read(settings["policy"]))
            body = read(args.body)
            if action == "approve":
                item = vaccination.approve(site_policy, body, args.role, args.private)
            else:
                fleet = Directory(args.registry).open(site_policy.scope["tenant"], readonly=True)
                if action == "attest":
                    item = vaccination.attest(
                        site_policy,
                        args.origin,
                        body,
                        args.directory,
                        args.public,
                        args.journal,
                        args.events,
                        args.private,
                        fleet=fleet,
                    )
                else:
                    item = vaccination.publish(
                        site_policy, body, args.private, int(time.time()), fleet
                    )
            save_new(args.out, encode(item))
            return {"ok": True, "file": str(args.out)}
        if action == "prepare-window":
            from ..inflammation.thymus import prepare_window
            from .decisions import Policy

            site_policy = Policy(settings["issuer"], read(settings["policy"]))
            result = prepare_window(site_policy, read(args.spec))
            save_new(args.out, encode(result))
            return {"ok": True, "file": str(args.out)}
        ledger = open_ledger(settings)
        if action == "export":
            receipts = ledger.export(args.after)
            save_new(args.out, encode(receipts))
            return {"ok": True, "count": len(receipts)}
        thymus = Thymus(ledger)
        if action == "review":
            return dict(thymus.apply(read(args.request)))
        return {**ledger.verify(), "policy": ledger.policy.hash, "detectors": thymus.states}

    if args.command == "guard":
        from . import guard, trust

        if action == "keygen":
            return trust.generate(args.directory)
        paths = (Path(args.config), args.manifest, args.vault)
        if action in ("plan", "restore", "rollback", "audit"):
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
        if action in ("train", "aggregate"):
            from ..cli import _load_config
            from . import federation

            model = federation.local(_load_config(args.config) or {}, args.node, args.group)
            if action == "train":
                return federation.publish(model, args.private, args.out)
            return federation.aggregate(model, args.registry, args.inbox, args.state)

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

        if action == "demo":
            from .exercise import run

            return run(args.out)

        if action in ("case", "verify"):
            from . import case

            policy = None
            if getattr(args, "receipts", None) or getattr(args, "defense", False):
                from ..cli import _load_config
                from .decisions import Policy, read

                cfg = (_load_config(args.config) or {})["nanocells"]["defense"]
                policy = Policy(cfg["issuer"], read(cfg["policy"]))
            if action == "verify":
                return case.verify(
                    args.directory, args.public, args.journal, events=args.events, policy=policy
                )
            if bool(args.registry) != bool(args.tenant):
                raise ValueError("Indiquer --registry et --tenant ensemble")
            if args.registry:
                from .tenants import Directory

                args.fleet_db = Directory(args.registry).path(args.tenant)
            return case.build(
                args.journal,
                args.incident,
                args.out,
                args.private,
                node=args.node,
                fleet_db=args.fleet_db,
                policy=policy,
                receipts=args.receipts,
                tenant=args.tenant,
                events=args.events,
            )
        if action == "mcp":
            from .assistant import build

            build(args.journal).run(transport="stdio")
            return None
        data = Journal(args.journal)
        if action == "list":
            return data.recent()
        report = data.reconstruct(args.incident, args.events)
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
