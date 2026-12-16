"""Dossier d'enquête transportable. Le journal source reste chez le détenteur."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from .. import __version__
from ..nanocells.profile import read_regular
from . import graph
from .correlation import correlate
from .dfir import Journal, html_report, utc
from .fleet import Fleet, valid_node
from .trust import checked, digest, encode, save_new, signed

PURPOSE = "biocybe.dfir.case"
FILES = ("timeline.json", "report.html")
MAX_BYTES = 64 * 1024 * 1024


def _links(report: dict, node: str, db: Path, tenant: str | None) -> dict:
    valid_node(node)
    if not db.is_file():
        raise ValueError("Registre du parc introuvable")
    links = correlate(Fleet(db, readonly=True, tenant=tenant), window=86400)
    signals = {e["id"] for e in report["events"] if e["type"] == "signal"}
    alerts = {report["incident"] + "." + level for level in ("local", "systemic")}
    links["matches"] = [
        match
        for match in links["matches"]
        if any(
            ev["node"] == node
            and ev.get("incident", report["incident"]) == report["incident"]
            and ev["reference"] in (alerts if match["basis"] == "technique" else signals)
            and all(sid in signals for sid in ev.get("chain", []))
            for ev in match["evidence"]
        )
    ]
    return {"node": node, "tenant": tenant, **links}


def _hashes(directory: Path) -> dict[str, str]:
    return {f: digest(read_regular(directory / f, MAX_BYTES)) for f in FILES}


def build(
    journal: Path,
    incident: str,
    directory: Path,
    private: Path,
    *,
    node: str | None = None,
    fleet_db: Path | None = None,
    tenant: str | None = None,
    events: Path | None = None,
    exercise: bool = False,
) -> dict[str, Any]:
    if (node is None) != (fleet_db is None) or (tenant is not None and fleet_db is None):
        raise ValueError("Indiquer ensemble le poste et le registre du parc")
    directory = directory.absolute()
    data = Journal(journal)
    report = data.reconstruct(incident, events)
    if node is not None and fleet_db is not None:
        report["fleet"] = _links(report, node, fleet_db, tenant)
    gaps = report["graph"]["summary"]["has_gaps"]
    report["review"] = {
        "gaps_detected": gaps,
        "start": report["events"][0]["utc"],
        "end": report["events"][-1]["utc"],
        "techniques": sorted({t for e in report["events"] for t in e.get("techniques", [])}),
        "sources": sorted({e["source"] for e in report["events"] if e["type"] == "signal"}),
    }
    directory.mkdir(mode=0o700, exist_ok=False)
    save_new(directory / "timeline.json", encode(report))
    html_report(report, directory / "report.html", exercise=exercise)
    body = {
        "incident": incident,
        "tenant": tenant,
        "created": utc(time.time()),
        "version": __version__,
        "journal_sha256": data.sha256,
        "gaps_detected": gaps,
        "files": _hashes(directory),
    }
    if events is not None:
        body["events_sha256"] = report["graph"]["input"]["sha256"]
    save_new(directory / "manifest.json", encode(signed(private, PURPOSE, body)))
    return body


def verify(
    directory: Path, public: Path, journal: Path | None = None, *, events: Path | None = None
) -> dict[str, Any]:
    directory = directory.absolute()
    envelope = json.loads(read_regular(directory / "manifest.json", 65536))
    body = checked(public.read_text(encoding="ascii").strip(), PURPOSE, envelope)
    if {p.name for p in directory.iterdir()} != {*FILES, "manifest.json"} or body[
        "files"
    ] != _hashes(directory):
        raise ValueError("Contenu du dossier modifié")
    if journal is not None and Journal(journal).sha256 != body["journal_sha256"]:
        raise ValueError("Le journal diffère de l'instantané signé")
    if events is not None and digest(read_regular(events.absolute(), graph.MAX_BYTES)) != body.get(
        "events_sha256"
    ):
        raise ValueError("Export système différent du dossier signé")
    return {
        **body,
        "ok": True,
        "journal_checked": journal is not None,
        "events_checked": events is not None,
    }
