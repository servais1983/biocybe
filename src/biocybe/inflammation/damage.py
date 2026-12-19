"""Mesure des effets, indépendante des signatures et du score inflammatoire."""

from __future__ import annotations

from collections import Counter

from ..pilot.decisions import fields, integer, options, require, token
from ..pilot.trust import digest, encode

DEFAULTS = dict(
    entropy=35,
    extension=30,
    service=20,
    silence=10,
    snapshot=35,
    files=3,
    renamed=5,
    same=4,
    services=2,
    short=10,
    long=60,
    observe=25,
    alert=50,
    critical=80,
    rearm=60,
    minimum_milli=7500,
    delta_milli=1500,
)
FAMILIES = ("entropy", "extension", "service", "silence", "snapshot")


def instance(actor):
    if actor is None:
        return None
    fields(actor, "boot pid started_ns name confidence")
    token(actor["name"])
    token(actor["boot"])
    integer(actor["pid"], 1, 2**32 - 1)
    integer(actor["started_ns"], 1, 2**63 - 1)
    if actor["confidence"] is not None:
        integer(actor["confidence"], 0, 100)
    return digest(encode([actor["boot"], actor["pid"], actor["started_ns"]]))


class Damage:
    def __init__(self, ledger, alert, config):
        self.log = ledger
        self.alert = alert
        self.cfg = c = options(DEFAULTS, config.get("thresholds", {}))
        require(
            c["observe"] < c["alert"] < c["critical"] <= 100
            and c["same"] <= c["renamed"]
            and c["short"] <= c["long"] <= 3600
        )
        require(
            c["minimum_milli"] <= 8000
            and c["delta_milli"] <= 8000
            and all(c[k] <= 100 for k in FAMILIES)
        )
        self.facts = {}
        self.level = 0
        self.below = None
        self.coverage = {}
        self.latest = {}
        self.last = 0

    def add(self, now, family, object_id, value, sid, actor=None):
        require(family in FAMILIES)
        ref = token(sid)
        who = instance(actor)
        key = (family, token(object_id))
        if key not in self.facts and len(self.facts) >= 2048:
            self.expire(now)
            require(len(self.facts) < 2048, "Saturation des preuves de dommage")
        if key in self.facts:
            old = self.facts[key]
            if old["id"] == ref:
                require(old["actor"] == actor and old["value"] == value, "Conflit de preuve")
                return
            if old["at"] > now:
                return
        self.facts[key] = dict(
            at=now, id=ref, object=object_id, value=value, instance=who, actor=actor
        )

    def expire(self, now):
        for (family, k), row in list(self.facts.items()):
            length = self.cfg["short" if family in ("entropy", "extension") else "long"]
            if now - row["at"] > length:
                del self.facts[family, k]

    def _score(self, groups):
        c = self.cfg
        points = {}
        for family in FAMILIES:
            rows = groups.get(family, [])
            if family == "extension":
                common = max(Counter(row["value"] for row in rows).values(), default=0)
                hit = len(rows) >= c["renamed"] and common >= c["same"]
            elif family == "entropy":
                hit = (
                    sum(
                        r["value"][1] >= c["minimum_milli"]
                        and r["value"][1] - r["value"][0] >= c["delta_milli"]
                        for r in rows
                    )
                    >= c["files"]
                )
            elif family == "service":
                hit = len(rows) >= c["services"]
            else:
                hit = bool(rows)
            points[family] = c[family] if hit else 0
        return dict(total=min(100, sum(points.values())), points=points)

    def assess(self, now):
        require(now >= self.last, "Horloge monotone incohérente")
        self.last = now
        self.expire(now)
        groups = {}
        processes = {}
        for (family, _), row in self.facts.items():
            groups.setdefault(family, []).append(row)
            if row["instance"] is not None:
                processes.setdefault(row["instance"], {}).setdefault(family, []).append(row)
        host = self._score(groups)
        scores = {key: self._score(parts) for key, parts in processes.items()}
        score = host["total"]
        c = self.cfg
        level = (
            3
            if score >= c["critical"]
            else 2
            if score >= c["alert"]
            else int(score >= c["observe"])
        )
        if not level:
            if self.below is None:
                self.below = now
            if now - self.below >= c["rearm"]:
                self.level = 0
        else:
            self.below = None
        escalated = level >= 2 and level > self.level
        result = dict(
            host=host,
            processes=scores,
            level=level,
            coverage=dict(self.coverage),
            facts=groups,
            dry_run=True,
        )
        if result == self.latest:
            return result
        if not self.facts and not self.latest:
            return result
        info = dict(score=score, points=host["points"], level=level, dry_run=True)
        if escalated and level == 3:
            info["proposal"] = self.proposal(scores)
            result["proposal"] = info["proposal"]
        try:
            self.log.record(
                "damage.alert" if escalated else "damage.trace",
                "damage",
                {**result, "measured_at": now},
            )
        except Exception:
            if escalated:
                self.alert("Dommage · preuve non vérifiée", dict(score=score, dry_run=True), True)
                self.level = level
            raise
        self.latest = result
        if escalated:
            self.level = level
            self.alert("Dommage observé", info, level == 3)
        return result

    def proposal(self, scores):
        from ..nk_cells.nk_cell import NKCell, NKConfig

        for fact in self.facts.values():
            actor = fact["actor"]
            if (
                actor
                and actor["confidence"] is not None
                and scores[fact["instance"]]["total"] >= self.cfg["critical"]
            ):
                nk = NKCell(NKConfig(enabled=True, dry_run=True))
                return nk.evaluate(
                    pid=actor["pid"],
                    process_name=actor["name"],
                    confidence=actor["confidence"],
                    reason="Évaluation indépendante signée",
                ).to_dict()
        return dict(executed=False, dry_run=True, action="review")
