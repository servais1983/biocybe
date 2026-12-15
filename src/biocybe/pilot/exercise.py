"""Exercice reproductible sur des faits fictifs, sans accès aux capteurs du poste."""

from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path
from typing import Any

from ..inflammation import DangerSignal, IncidentStore, InflammationConfig, InflammationEngine
from ..nanocells.evaluation import evaluate
from . import case, trust
from .activity import CONNECTION, FILE, PROCESS, SOURCES
from .dfir import utc


def run(out: Path) -> dict[str, Any]:
    out.mkdir(mode=0o700, exist_ok=False)
    root = out.resolve()
    journal = root / "journal.jsonl"
    telemetry = root / "events.jsonl"
    truth = root / "truth.json"
    stamp = int(time.time()) - 60
    engine = InflammationEngine(
        InflammationConfig(focus_seconds=60), store=IncidentStore(journal), host="demo-01"
    )

    def add(kind: str, offset: int, **details: Any) -> str:
        signal = DangerSignal(
            kind,
            SOURCES[kind],
            60,
            ("file:synthetic-demo",),
            details=details,
            observe_only=True,
            timestamp=stamp + offset,
            host_factor=0,
        )
        engine.ingest(signal)
        return signal.signal_id

    changed = add(FILE, 1, state="modified")
    proc = add(PROCESS, 4, pid=420, process_created_at=stamp + 3, parent_signal_id=changed)
    add(PROCESS, 5, pid=421, process_created_at=stamp + 4, parent_signal_id=changed)
    add(CONNECTION, 7, pid=420, process_created_at=stamp + 3, parent_signal_id=proc, connections=1)
    (incident,) = engine.open_incidents()
    data = []
    for offset, category, kind, pid, parent in (
        (-1, "process", "start", 400, None),
        (3, "process", "start", 420, 400),
        (4, "process", "start", 421, 400),
        (5, "network", "connection", 420, None),
        (6, "process", "start", 430, 420),
        (8, "file", "creation", 430, None),
        (12, "process", "end", 430, None),
        (15, "process", "end", 420, None),
    ):
        process: dict[str, Any] = {"pid": pid, "entity_id": f"demo-{pid}"}
        if parent:
            process["parent"] = {"entity_id": f"demo-{parent}"}
        data.append(
            {
                "@timestamp": utc(stamp + offset),
                "host": {"name": "demo-01", "os": {"type": "linux"}},
                "event": {"category": [category], "type": [kind]},
                "process": process,
            }
        )
    trust.save_new(telemetry, b"".join(trust.encode(row) + b"\n" for row in data))
    trust.save_new(
        truth,
        trust.encode(
            [
                {
                    "id": "idle",
                    "start_ms": (stamp - 5) * 1000,
                    "end_ms": stamp * 1000,
                    "positive": False,
                },
                {
                    "id": "exercise",
                    "start_ms": stamp * 1000,
                    "end_ms": (stamp + 20) * 1000,
                    "positive": True,
                },
            ]
        ),
    )
    score = evaluate(journal, truth, kind=CONNECTION, min_recall=1, min_precision=1)
    trust.save_new(root / "evaluation.json", trust.encode(score))
    with tempfile.TemporaryDirectory() as work:
        keys = Path(work) / "temp"
        trust.generate(keys)
        public = root / "public.hex"
        trust.save_new(public, (keys / "public.hex").read_bytes())
        case.build(
            journal,
            incident.incident_id,
            root / "case",
            keys / "private.key",
            events=telemetry,
            exercise=True,
        )
        verified = case.verify(root / "case", public, journal, events=telemetry)
    graph = json.loads((root / "case/timeline.json").read_bytes())["graph"]
    return {
        "ok": score["ok"]
        and verified["ok"]
        and graph["candidate_count"] == 2
        and not graph["summary"]["has_gaps"],
        "synthetic": True,
        "incident": incident.incident_id,
        "report": str(out / "case/report.html"),
        "nodes": len(graph["nodes"]),
        "edges": len(graph["edges"]),
        "sources_checked": verified["events_checked"] and verified["journal_checked"],
    }
