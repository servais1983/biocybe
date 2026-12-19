"""Confronter un journal local aux fenêtres étiquetées indépendamment du moteur."""

from __future__ import annotations

import itertools
import json
import math
from bisect import bisect_left
from pathlib import Path
from typing import Any

from ..pilot.dfir import Journal, label
from ..pilot.sequences import KINDS
from ..pilot.trust import digest, encode
from .cycles import assess
from .profile import read_regular


def evaluate(
    journal: Path,
    truth: Path,
    *,
    kind: str | None = None,
    detector: dict | None = None,
    period: tuple[int, int] | None = None,
    min_precision: float | None = None,
    min_recall: float | None = None,
    max_delay_ms: int | None = None,
    cycles: Path | None = None,
    max_gap_ms: int | None = None,
) -> dict[str, Any]:
    if (cycles is None) != (max_gap_ms is None):
        raise ValueError("Indiquer ensemble --cycles et --max-gap-ms")
    if kind is not None and kind not in KINDS:
        raise ValueError("Type de signal Nano inconnu")
    if any(n is not None and not 0 <= n <= 1 for n in (min_precision, min_recall)) or (
        max_delay_ms is not None and max_delay_ms < 0
    ):
        raise ValueError("Objectif de performance invalide")
    expected = None
    if detector is not None:
        from ..inflammation.thymus import match_key, rule_id

        rule_id(detector)
        expected = match_key(detector)
        if cycles is None:
            raise ValueError("Évaluation d'un détecteur sans couverture")
    raw = read_regular(truth.absolute(), 4 * 1024 * 1024)
    rows = json.loads(raw)
    if not isinstance(rows, list) or not 1 <= len(rows) <= 10000:
        raise ValueError("Liste de 1 à 10 000 fenêtres requise")
    last = 0
    ids = set()
    for row in rows:
        if (
            not isinstance(row, dict)
            or set(row) != {"id", "start_ms", "end_ms", "positive"}
            or type(row["positive"]) is not bool
            or type(row["start_ms"]) is not int
            or type(row["end_ms"]) is not int
            or not last <= row["start_ms"] < row["end_ms"] < 253402300800000
            or label(row["id"]) in ids
        ):
            raise ValueError("Fenêtres invalides, superposées ou en double")
        if period and not period[0] <= row["start_ms"] < row["end_ms"] <= period[1]:
            raise ValueError("Essai hors période")
        ids.add(row["id"])
        last = row["end_ms"]
    if {r["positive"] for r in rows} != {True, False}:
        raise ValueError("Prévoir des cas positifs et négatifs")
    data = Journal(journal)
    if data.invalid:
        raise ValueError("Journal illisible par endroits")
    times = []
    seen: dict[str, str] = {}
    signals: dict[str, str] = {}
    hosts = set()
    for incident, entries in data.rows.items():
        timeline = data.timeline(incident)
        if timeline["invalid_lines"] or timeline["conflicts"] or timeline["missing_signals"]:
            raise ValueError("Journal incomplet ou contradictoire")
        for record in entries:
            hosts.add(record.get("host"))
            for s in record["signals"]:
                if s.get("observe_only") is not True or not s["source"].startswith("nano."):
                    continue
                if s["kind"] not in KINDS or (kind and kind != s["kind"]):
                    continue
                sid = s["signal_id"]
                fingerprint = digest(encode(s))
                if sid in seen:
                    if seen[sid] != fingerprint:
                        raise ValueError("Identifiant de signal contradictoire")
                    continue
                signals[sid] = s["kind"]
                seen[sid] = fingerprint
                # La couverture porte sur toutes les émissions de ce type.
                # Seule la règle examinée reçoit le crédit de la détection.
                if expected is not None:
                    facts = s.get("details", {})
                    if (
                        facts.get("observed_sha256"),
                        s["source"].removeprefix("nano."),
                        facts.get("state"),
                    ) != expected:
                        continue
                times.append(int(s["timestamp"] * 1000))
    if len(hosts) > 1:
        raise ValueError("Séparer les journaux de chaque hôte")
    coverage: dict[str, Any] = {"status": "unverified", "unobserved": None}
    unknown: dict[str, str] = {}
    if cycles is not None and max_gap_ms is not None:
        coverage, unknown = assess(cycles, rows, hosts, signals, kind, max_gap_ms)
    times.sort()
    totals = dict(tp=0, tn=0, fp=0, fn=0)
    latency = []
    details: list[dict[str, Any]] = []
    used = 0
    for row in rows:
        start = row["start_ms"]
        i, j = bisect_left(times, start), bisect_left(times, row["end_ms"])
        used += j - i
        if row["id"] in unknown:
            details.append(
                {
                    "id": row["id"],
                    "result": "unknown",
                    "reason": unknown[row["id"]],
                    "signals": j - i,
                    "first_ms": None,
                }
            )
            continue
        observed = j > i
        guess = ("t" if observed == row["positive"] else "f") + ("p" if observed else "n")
        totals[guess] += 1
        delay = times[i] - start if observed else None
        if guess == "tp" and delay is not None:
            latency.append(delay)
        details.append({"id": row["id"], "result": guess, "signals": j - i, "first_ms": delay})
    tp, fp = totals["tp"], totals["fp"]
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + totals["fn"]) if tp + totals["fn"] else None
    p95 = sorted(latency)[math.ceil(0.95 * len(latency)) - 1] if latency else None
    failures = ["coverage"] if unknown else []
    if min_precision is not None and (precision is None or precision < min_precision):
        failures.append("precision")
    if min_recall is not None and (recall is None or recall < min_recall):
        failures.append("recall")
    if max_delay_ms is not None and (p95 is None or p95 > max_delay_ms):
        failures.append("delay_p95_ms")
    return {
        "ok": not failures,
        "failed_targets": failures,
        "coverage": coverage,
        "validated": not failures and coverage["status"] == "complete",
        "kind": kind,
        "truth_sha256": digest(raw),
        "journal_sha256": data.sha256,
        **totals,
        "precision": precision,
        "recall": recall,
        "delay_p95_ms": p95,
        "false_positive_rate": fp / (fp + totals["tn"]) if fp + totals["tn"] else None,
        "outside_windows": len(times) - used,
        "windows": details,
    }


def doctor(path: Path, max_age: int) -> dict[str, Any]:
    """Lire les mesures du capteur et contrôler son stockage sans modifier la base."""
    import sqlite3
    import time
    from contextlib import closing

    if not 60 <= max_age <= 86400 or not path.is_file() or path.is_symlink():
        raise ValueError("Base de mesures requise et délai entre 60 et 86 400 secondes")
    now = int(time.time())
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
            raise ValueError("Base de mesures endommagée")
        samples = db.execute("SELECT at,errors FROM samples ORDER BY at DESC LIMIT 20").fetchall()
    if not samples or any(type(t) is not int or type(e) is not int or e < 0 for t, e in samples):
        raise ValueError("Mesures absentes ou invalides")
    age = now - samples[0][0]
    errors = sum(e for _, e in samples)
    gap = max((a[0] - b[0] for a, b in itertools.pairwise(samples)), default=0)
    issues = []
    if age < 0:
        issues.append("clock_skew")
    elif age > max_age:
        issues.append("stale")
    if gap > max_age:
        issues.append("collection_gap")
    if errors:
        issues.append("sensor_errors")
    if len(samples) < 2:
        issues.append("warming_up")
    return {
        "ok": not issues,
        "issues": issues,
        "age_seconds": age,
        "samples": len(samples),
        "longest_gap_seconds": gap,
        "errors": errors,
    }
