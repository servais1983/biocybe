"""Scénario de charge reproductible sans réseau, sans jetons ni bases de production."""

from __future__ import annotations

import secrets
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from typing import Any

from .fleet import Fleet, create_app


def benchmark(agents: int = 5000, workers: int = 8) -> dict[str, Any]:
    if not 1 <= agents <= 50000 or not 1 <= workers <= 32:
        raise ValueError("1 à 50 000 agents et 1 à 32 travailleurs")
    with tempfile.TemporaryDirectory() as work:
        fleet = Fleet(Path(work) / "pilot.sqlite")
        app = create_app(fleet, secrets.token_urlsafe(32))
        credentials = [
            (node, fleet.enroll(node)) for node in (f"sim-{i:05d}" for i in range(agents))
        ]

        def send(pair: tuple[str, str]) -> tuple[int, float]:
            node, token = pair
            start = time.perf_counter()
            stamp = int(time.time())
            data = {
                "observed": stamp,
                "health": "alert",
                "platform": "test",
                "version": "sim",
                "metrics": {"open_incidents": 1},
                "alerts": [
                    {
                        "id": "fixture",
                        "time": stamp,
                        "kind": "simulation",
                        "level": "local",
                        "techniques": [],
                    }
                ],
            }
            response = app.test_client().post(
                f"/v1/agents/{node}/report", json=data, headers={"Authorization": "Bearer " + token}
            )
            return response.status_code, (time.perf_counter() - start) * 1000

        start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            result = list(pool.map(send, credentials))
        elapsed = time.perf_counter() - start
        times = sorted(duration for code, duration in result)
        failed = sum(code != 200 for code, _ in result)
        with closing(fleet.connect()) as db:
            stored = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            reporting = db.execute("SELECT COUNT(*) FROM agents WHERE seen>0").fetchone()[0]
        fleet.revoke(credentials[0][0])
        revoked = send(credentials[0])[0] == 401
        return {
            "mode": "Flask test client / SQLite / sans réseau",
            "agents": agents,
            "workers": workers,
            "failed": failed,
            "stored_alerts": stored,
            "reporting": reporting,
            "revocation_checked": revoked,
            "elapsed_s": round(elapsed, 3),
            "reports_s": round(agents / elapsed, 1),
            "p50_ms": round(times[(agents - 1) // 2], 2),
            "p95_ms": round(times[(agents * 95 - 1) // 100], 2),
            "ok": not failed and stored == reporting == agents and revoked,
        }
