"""Vitrine locale. Toutes les données sont générées dans un dossier temporaire."""

from __future__ import annotations

import tempfile
import time
from pathlib import Path
from typing import Any

from ..inflammation import DangerSignal, IncidentStore, InflammationEngine
from .dfir import Journal, html_report
from .fleet import Fleet, console_page


def create_demo(root: Path) -> Any:
    from flask import Flask, Response, abort, request

    app = Flask(__name__, static_folder=None, template_folder="views")
    fleet = Fleet(root / "demo.sqlite")
    path = root / "events.jsonl"
    engine = InflammationEngine(store=IncidentStore(path), host="demo-01")
    for kind in ("integrity_drift", "ransomware_burst"):
        engine.ingest(
            DangerSignal(kind, "regeneration", 70, entities=("file:exemple",), mitre=("T1486",))
        )
    incident = engine.open_incidents()[0]
    html_report(Journal(path).timeline(incident.incident_id), root / "report.html")
    for i in range(1, 25):
        node = f"demo-{i:02d}"
        token = fleet.enroll(node)
        now = int(time.time())
        if i == 24:
            continue
        if i == 23:
            fleet.revoke(node)
            continue
        alerts = []
        if i == 1:
            alerts = [
                {
                    "id": incident.incident_id + ".systemic",
                    "time": now,
                    "level": "systemic",
                    "kind": "ransomware_burst",
                    "techniques": ["T1486"],
                }
            ]
        if i == 2:
            alerts = [
                {
                    "id": "demo-1116",
                    "time": now,
                    "level": "local",
                    "kind": "defender_1116",
                    "techniques": [],
                }
            ]
        fleet.ingest(
            node,
            token,
            {
                "platform": "linux" if i % 2 else "windows",
                "version": "demo",
                "health": "alert" if alerts else "degraded" if i == 3 else "ok",
                "observed": now,
                "metrics": {"open_incidents": len(alerts)},
                "alerts": alerts,
                "sightings": [{"id": f"demo-signal-{i}", "time": now, "tag": "a" * 64}]
                if i in (1, 2)
                else [],
            },
        )

    snapshot_time = int(time.time())

    @app.get("/")
    def show():
        try:
            q = request.args.get("q", "")
            state = request.args.get("state", "")
            node = request.args.get("node")
            offset = int(request.args.get("offset", 0))
            return console_page(
                fleet,
                fleet.overview(q, state, offset, as_of=snapshot_time),
                q,
                state,
                offset,
                node,
                demo_at=snapshot_time,
            )
        except (ValueError, OverflowError):
            abort(400)

    @app.get("/enquete")
    def investigation():
        return Response((root / "report.html").read_bytes(), mimetype="text/html")

    return app


def demo(port: int) -> None:
    from waitress import serve

    with tempfile.TemporaryDirectory() as work:
        app = create_demo(Path(work))
        print(f"Simulation locale · http://127.0.0.1:{port} · Ctrl+C pour fermer", flush=True)
        serve(app, host="127.0.0.1", port=port, threads=2, max_request_body_size=1024)
