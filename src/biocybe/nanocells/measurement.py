"""Bilan local du pilote, sans chemin de fichier ni identité d'analyste."""

from __future__ import annotations

import itertools
import math
import sqlite3
import time
from collections import Counter
from contextlib import closing
from pathlib import Path
from typing import Any

import psutil

from ..inflammation import IncidentStore
from ..pilot.dfir import utc

DAY = 86400


class Meter:
    """Mesure le processus complet. Une mesure par minute au maximum."""

    def __init__(self, path: Path):
        self.path = path
        self.proc = psutil.Process()
        self.start = time.monotonic()
        self.cpu_start = time.process_time()
        self.errors = 0

    def record(self, scan_ms: float, errors: int) -> None:
        now = time.monotonic()
        span = now - self.start
        if span < 60:
            return
        cpu = time.process_time()
        at = int(time.time())
        item = (
            at,
            round((cpu - self.cpu_start) * 100 / span, 3),
            self.proc.memory_info().rss,
            round(scan_ms, 3),
            errors - self.errors,
        )
        self.start, self.cpu_start, self.errors = now, cpu, errors
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS samples(
                at INTEGER PRIMARY KEY, cpu REAL, rss INTEGER, scan_ms REAL, errors INTEGER)""")
            db.execute("INSERT OR IGNORE INTO samples VALUES(?,?,?,?,?)", item)
            db.execute("DELETE FROM samples WHERE at<?", (at - 31 * DAY,))


def report(path: Path, journal: Path, days: int = 14) -> dict[str, Any]:
    if not 1 <= days <= 30 or not path.is_file() or not journal.is_file():
        raise ValueError("Mesures et journal existants requis, de 1 à 30 jours")
    now = time.time()
    start = now - days * DAY
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        rows = db.execute(
            "SELECT at,cpu,rss,scan_ms,errors FROM samples WHERE at BETWEEN ? AND ? ORDER BY at",
            (start, now),
        ).fetchall()
    if not rows:
        raise ValueError("Aucune mesure dans la fenêtre")
    verdicts: Counter[str] = Counter()
    for incident in IncidentStore(journal).load_latest().values():
        if start <= incident["opened_at"] <= now and any(
            s.startswith("nano.") for s in incident["sources"]
        ):
            verdicts[incident.get("disposition") or "unreviewed"] += 1

    def p95(column: int) -> float:
        return float(sorted(row[column] for row in rows)[math.ceil(len(rows) * 0.95) - 1])

    times = [start, *(r[0] for r in rows), now]
    return {
        "start": utc(start),
        "end": utc(now),
        "samples": len(rows),
        "utc_dates_with_samples": len({utc(r[0])[:10] for r in rows}),
        "longest_gap_seconds": max(b - a for a, b in itertools.pairwise(times)),
        "cpu_percent_of_core_p95": p95(1),
        "rss_bytes_p95": int(p95(2)),
        "sampled_scan_ms_p95": p95(3),
        "recorded_errors": sum(r[4] for r in rows),
        "incidents": sum(verdicts.values()),
        "false_positive": verdicts["false_positive"],
        "true_positive": verdicts["true_positive"],
        "unreviewed": verdicts["unreviewed"],
    }
