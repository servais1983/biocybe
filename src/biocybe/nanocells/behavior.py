"""Profil statistique local, sans nom de processus ni adresse réseau."""

from __future__ import annotations

import platform
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from statistics import median
from typing import Any

import psutil

from ..pilot.trust import digest, encode

# Écart absolu minimum, même sur une machine parfaitement stable.
FLOORS = {"processes": 20, "memory_percent": 15, "sent_kib_s": 1024}
WARMUP = 30
CAPACITY = 240
PERSISTENCE = 3


class Behavior:
    """Un producteur par poste. Aucun apprentissage pendant une dérive."""

    def __init__(self, path: Path, profile_sha256: str, interval: int, *, joint: bool = False):
        self.path = path
        self.joint = joint
        self.moderate = dict.fromkeys(FLOORS, 0)
        self.scope = digest(encode([platform.node(), profile_sha256]))
        self.period = max(interval, 60)
        self.last: tuple[float, int] | None = None
        self.streak = dict.fromkeys(FLOORS, 0)
        self.samples = 0
        self.active: list[dict[str, Any]] = []

    def sample(self, now: float, *, learn: bool) -> list[dict[str, Any]]:
        if self.last and now - self.last[0] < self.period:
            return self.active
        counters = psutil.net_io_counters()
        if counters is None:
            raise ValueError("Compteurs réseau absents")
        sent = counters.bytes_sent
        previous = self.last
        self.last = (now, sent)
        if not previous or sent < previous[1] or now - previous[0] > self.period * 2:
            self.reset()
            return []
        values = (
            len(psutil.pids()),
            round(psutil.virtual_memory().percent),
            int((sent - previous[1]) / (now - previous[0]) / 1024),
        )
        return self.observe(values, learn=learn)

    def reset(self) -> None:
        self.active = []
        self.moderate = dict.fromkeys(FLOORS, 0)
        self.streak = dict.fromkeys(FLOORS, 0)

    def observe(self, values: tuple[int, int, int], *, learn: bool) -> list[dict[str, Any]]:
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS behavior_v1(
                 seq INTEGER PRIMARY KEY, scope TEXT NOT NULL, processes INTEGER NOT NULL,
                 memory_percent INTEGER NOT NULL, sent_kib_s INTEGER NOT NULL)"""
            )
            rows = db.execute(
                "SELECT scope,processes,memory_percent,sent_kib_s FROM behavior_v1 "
                "ORDER BY seq DESC LIMIT ?",
                (CAPACITY,),
            ).fetchall()
            if any(row[0] != self.scope for row in rows):
                raise ValueError("Base comportementale associée à un autre poste ou profil")
            self.samples = len(rows)
            active = []
            candidates = []
            paired = False
            if self.samples >= WARMUP:
                for i, (metric, floor) in enumerate(FLOORS.items()):
                    history = [row[i + 1] for row in rows]
                    center = median(history)
                    mad = median(abs(n - center) for n in history)
                    threshold = center + max(floor, 6 * mad)
                    self.streak[metric] = self.streak[metric] + 1 if values[i] > threshold else 0
                    if self.joint:
                        lower = (threshold + center) / 2
                        self.moderate[metric] = (
                            self.moderate[metric] + 1 if values[i] > lower else 0
                        )
                        if self.moderate[metric] >= PERSISTENCE:
                            candidates.append(
                                dict(
                                    metric=metric,
                                    value=values[i],
                                    median=center,
                                    threshold=lower,
                                    samples=self.samples,
                                    joint=True,
                                )
                            )
                    if self.streak[metric] >= PERSISTENCE:
                        active.append(
                            dict(
                                metric=metric,
                                value=values[i],
                                median=center,
                                threshold=threshold,
                                samples=self.samples,
                            )
                        )
                paired = sum(n > 0 for n in self.moderate.values()) >= 2
                if len(candidates) >= 2:
                    strong = {f["metric"] for f in active}
                    active.extend(c for c in candidates if c["metric"] not in strong)
            if learn and not paired and not any(self.streak.values()):
                db.execute(
                    "INSERT INTO behavior_v1(scope,processes,memory_percent,sent_kib_s) VALUES(?,?,?,?)",
                    (self.scope, *values),
                )
                db.execute(
                    "DELETE FROM behavior_v1 WHERE seq <= (SELECT max(seq) FROM behavior_v1) - ?",
                    (CAPACITY,),
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS behavior_update(scope TEXT PRIMARY KEY, at INTEGER NOT NULL)"
                )
                db.execute(
                    "INSERT OR REPLACE INTO behavior_update VALUES(?,?)",
                    (self.scope, int(time.time())),
                )
                self.samples = min(self.samples + 1, CAPACITY)
            self.active = active
            return active


def configured(config: dict[str, Any], interval: int) -> Behavior | None:
    options = config.get("behavior", {})
    if not isinstance(options, dict) or type(options.get("enabled", False)) is not bool:
        raise ValueError("nanocells.behavior.enabled doit être booléen")
    if not options.get("enabled"):
        return None
    joint = options.get("joint", False)
    if type(joint) is not bool:
        raise ValueError("nanocells.behavior.joint doit être booléen")
    return Behavior(
        Path(options.get("db", "db/nano/behavior.sqlite")), config["sha256"], interval, joint=joint
    )
