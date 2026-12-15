"""Trace facultative de recette, distincte du relevé de ressources par minute."""

from __future__ import annotations

import itertools
import json
import os
import time
from bisect import bisect_left, bisect_right
from pathlib import Path
from typing import Any

from ..inflammation import DangerSignal
from ..pilot.activity import SIGNAL_ID
from ..pilot.sequences import KINDS
from ..pilot.trust import digest, encode
from .profile import SHA, read_regular

LIMIT = 16 * 1024 * 1024
MAX_CYCLES = 100_000


class CycleLog:
    """Un fichier neuf par session. Ne conserve ni les chemins ni le contenu."""

    def __init__(self, path: Path, host: str, profile: str, events: bool):
        self.count = 0
        self.stream = os.fdopen(
            os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600),
            "wb",
        )
        try:
            self.stream.write(
                encode(
                    {"v": 1, "host": digest(host.encode()), "profile": profile, "events": events}
                )
                + b"\n"
            )
            self.stream.flush()
        except BaseException:
            self.close()
            raise

    def record(self, emitted: list[DangerSignal], healthy: bool) -> None:
        self.count += 1
        data = (
            encode(
                [
                    self.count,
                    time.time_ns() // 1_000_000,
                    time.monotonic_ns() // 1_000_000,
                    healthy,
                    [[s.signal_id, s.kind] for s in emitted],
                ]
            )
            + b"\n"
        )
        if self.count > MAX_CYCLES or self.stream.tell() + len(data) > LIMIT:
            raise ValueError("Limite de la trace de recette atteinte")
        self.stream.write(data)
        self.stream.flush()

    def close(self) -> None:
        self.stream.close()


def assess(
    path: Path,
    rows: list[dict],
    hosts: set,
    signals: dict[str, str],
    kind: str | None,
    max_gap_ms: int,
) -> tuple[dict[str, Any], dict[str, str]]:
    if type(max_gap_ms) is not int or not 1 <= max_gap_ms <= 7_200_000:
        raise ValueError("Écart maximal de collecte invalide")
    raw = read_regular(path.absolute(), LIMIT)
    if not raw.endswith(b"\n") or not 2 <= raw.count(b"\n") <= MAX_CYCLES + 1:
        raise ValueError("Trace vide, trop longue ou incomplète")
    lines = iter(raw.splitlines())
    header = json.loads(next(lines))
    if (
        not isinstance(header, dict)
        or set(header) != {"v", "host", "profile", "events"}
        or type(header["v"]) is not int
        or header["v"] != 1
        or type(header["events"]) is not bool
        or any(
            not isinstance(header[k], str) or not SHA.fullmatch(header[k])
            for k in ("host", "profile")
        )
        or any(not isinstance(h, str) or digest(h.encode()) != header["host"] for h in hosts)
    ):
        raise ValueError("Trace de session invalide ou autre hôte")
    times: list[int] = []
    bad: list[int] = []
    gaps: list[int] = []
    emitted: dict[str, str] = {}
    first_offset = previous_mono = 0
    for i, line in enumerate(lines, 1):
        row = json.loads(line)
        if not isinstance(row, list) or len(row) != 5:
            raise ValueError("Cycle invalide")
        seq, stamp, mono, healthy, ids = row
        if (
            any(type(n) is not int or n < 0 for n in (seq, stamp, mono))
            or seq != i
            or type(healthy) is not bool
            or not isinstance(ids, list)
            or (times and (stamp <= times[-1] or mono <= previous_mono))
        ):
            raise ValueError("Cycle absent, dupliqué ou non ordonné")
        if not times:
            first_offset = stamp - mono
        if abs(stamp - mono - first_offset) > 100:
            raise ValueError("Décalage entre horloges pendant la collecte")
        if times and max(stamp - times[-1], mono - previous_mono) > max_gap_ms:
            gaps.append(i - 1)
        if not healthy:
            bad.append(i - 1)
        for pair in ids:
            if (
                not isinstance(pair, list)
                or len(pair) != 2
                or not all(isinstance(s, str) for s in pair)
                or not SIGNAL_ID.fullmatch(pair[0])
                or pair[1] not in KINDS
                or pair[0] in emitted
            ):
                raise ValueError("Référence de cycle invalide")
            if kind is None or pair[1] == kind:
                emitted[pair[0]] = pair[1]
        previous_mono = mono
        times.append(stamp)
    if emitted != signals:
        raise ValueError("Les signaux émis et le journal ne correspondent pas")
    unknown = {}
    for window in rows:
        start, end = window["start_ms"], window["end_ms"]
        a, b = bisect_right(times, start) - 1, bisect_left(times, end)
        if a < 0 or b >= len(times):
            reason = "unbracketed"
        elif bisect_left(times, start) == b:
            reason = "no_scan"
        elif bisect_right(bad, b) > bisect_left(bad, a):
            reason = "sensor_error"
        elif bisect_right(gaps, b) > bisect_right(gaps, a):
            reason = "collection_gap"
        else:
            continue
        unknown[window["id"]] = reason
    return {
        "status": "incomplete" if unknown else "complete",
        "cycles": len(times),
        "sha256": digest(raw),
        "profile_sha256": header["profile"],
        "file_events": header["events"],
        "max_gap_ms": max_gap_ms,
        "longest_gap_ms": max((b - a for a, b in itertools.pairwise(times)), default=0),
        "unobserved": len(unknown),
    }, unknown
