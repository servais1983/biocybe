"""Chronologies Nano minimisées. Les séquences sont des pistes à examiner."""

from __future__ import annotations

import json
import sqlite3
import time
from typing import Any

from . import activity
from .activity import WINDOW
from .dfir import label

KINDS = {
    "integrity_change": "Intégrité modifiée",
    "decoy_tamper": "Leurre modifié",
    "process_path_drift": "Processus au chemin modifié",
    "drift_connection": "Connexion au chemin modifié",
    "reference_unavailable": "Référence indisponible",
    "package_exposure": "Version exposée",
    "behavior_surge": "Hausse persistante",
}
METRICS = {
    "processes": "Processus",
    "memory_percent": "Mémoire (%)",
    "sent_kib_s": "Émissions (Kio/s)",
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS nano_facts(
 node TEXT NOT NULL, signal_id TEXT NOT NULL, incident TEXT NOT NULL,
 occurred_ms INTEGER NOT NULL, kind TEXT NOT NULL, context TEXT NOT NULL,
 PRIMARY KEY(node,signal_id,incident)
);
CREATE INDEX IF NOT EXISTS facts_time ON nano_facts(occurred_ms DESC,node,incident,signal_id);
CREATE INDEX IF NOT EXISTS facts_window ON nano_facts(node,occurred_ms);
CREATE INDEX IF NOT EXISTS facts_by_incident ON nano_facts(node,incident);
"""


def extract(inc: dict, *, link_activity: bool = False) -> list[dict]:
    """Projeter les champs explicitement autorisés avant mise en file."""
    facts = []
    for signal in inc.get("signals", []):
        kind = signal.get("kind")
        if (
            signal.get("observe_only") is not True
            or not signal.get("source", "").startswith("nano.")
            or kind not in KINDS
        ):
            continue
        row = {
            "id": signal["signal_id"],
            "incident": inc["incident_id"],
            "ms": int(signal["timestamp"] * 1000),
            "kind": kind,
            "context": activity.project(signal) if link_activity else {},
        }
        details = signal.get("details", {})
        if kind == "behavior_surge":
            row["context"] = {
                k: details[k] for k in ("metric", "value", "median", "threshold", "samples")
            }
            row["context"]["joint"] = details.get("joint") is True
        facts.append(row)
    if len(facts) > 64:
        raise ValueError("Trop de faits dans un instantané")
    return facts


def validate(data: dict, now: int) -> None:
    facts = data.get("facts", [])
    if not isinstance(facts, list) or len(facts) > 64:
        raise ValueError("Liste de faits incorrecte")
    incidents = {a["id"].removesuffix("." + a["level"]) for a in data["alerts"]}
    for item in facts:
        if (
            not isinstance(item, dict)
            or set(item) != {"id", "incident", "ms", "kind", "context"}
            or not label(item["id"])
            or label(item["incident"]) not in incidents
            or type(item["ms"]) is not int
            or not 0 < item["ms"] <= (now + 60) * 1000
            or not isinstance(item["kind"], str)
            or item["kind"] not in KINDS
        ):
            raise ValueError("Fait non rattaché à une alerte valide")
        ctx = item["context"]
        if item["kind"] != "behavior_surge":
            if ctx != {} and not activity.valid_context(item["kind"], item["id"], ctx):
                raise ValueError("Contexte inattendu")
            continue
        if (
            not isinstance(ctx, dict)
            or set(ctx) != {"metric", "value", "median", "threshold", "samples", "joint"}
            or not isinstance(ctx["metric"], str)
            or ctx["metric"] not in METRICS
            or type(ctx["joint"]) is not bool
            or type(ctx["samples"]) is not int
            or not 30 <= ctx["samples"] <= 240
            or not all(
                type(ctx[k]) in (int, float) and 0 <= ctx[k] <= 10**12
                for k in ("median", "value", "threshold")
            )
            or not ctx["median"] < ctx["threshold"] < ctx["value"]
        ):
            raise ValueError("Mesure comportementale incorrecte")


def persist(db: sqlite3.Connection, node: str, items: list[dict]) -> None:
    # Un ancien envoi sans référence peut être enrichi. Si deux versions
    # divergent, conserver la trace du conflit même lors d'un nouveau rejeu.
    db.executemany(
        """INSERT INTO nano_facts VALUES(?,?,?,?,?,?)
        ON CONFLICT(node,signal_id,incident) DO UPDATE SET context=CASE
        WHEN nano_facts.kind=excluded.kind AND nano_facts.occurred_ms=excluded.occurred_ms
            AND nano_facts.context='{}' THEN excluded.context
        ELSE '{"conflict":true}' END
        WHERE nano_facts.kind IN ('integrity_change','process_path_drift','drift_connection','behavior_surge')
        AND (nano_facts.kind!=excluded.kind OR nano_facts.occurred_ms!=excluded.occurred_ms
        OR (excluded.context!='{}' AND nano_facts.context!=excluded.context))""",
        [
            (node, i["id"], i["incident"], i["ms"], i["kind"], json.dumps(i["context"]))
            for i in items
        ],
    )


def analyze(db: sqlite3.Connection, node: str, key: str) -> dict[str, Any]:
    """Ancrer chaque piste sur cet incident. Ne jamais déduire une causalité."""

    def rows(query: str, params: tuple) -> list[dict]:
        return [
            {**dict(row), "context": json.loads(row["context"])}
            for row in db.execute(query, params)
        ]

    signals = rows(
        """SELECT * FROM nano_facts WHERE node=? AND incident=?
        ORDER BY occurred_ms DESC,signal_id LIMIT 257""",
        (node, key),
    )
    truncated = len(signals) > 256
    signals = signals[:256][::-1]
    links = activity.resolve(signals)
    truncated |= links["truncated"]
    index = {s["signal_id"]: s for s in signals}
    matches: list[dict[str, Any]] = [
        {
            "rule": "path_activity",
            "basis": "sensor_links",
            "label": "Même chemin et même instance de processus observés par le capteur",
            "steps": [index[sid] for sid in chain],
        }
        for chain in links["chains"]
    ]
    # Une référence absente ou contradictoire ne doit jamais être remplacée
    # par un voisin dans le temps. Réserver cette piste aux anciens faits.
    changes = [s for s in signals if s["kind"] == activity.FILE]
    processes = [s for s in signals if s["kind"] == activity.PROCESS]
    ambiguous = 0
    candidate = None
    for end in signals:
        if end["kind"] != activity.CONNECTION or end["context"]:
            continue
        last = end["occurred_ms"]
        first = last - WINDOW * 1000
        paths = [s for s in changes if first <= s["occurred_ms"] <= last]
        if not paths:
            continue
        procs = [p for p in processes if paths[0]["occurred_ms"] <= p["occurred_ms"] <= last]
        if not procs:
            continue
        if (
            len(procs) != 1
            or (len(paths) > 1 and paths[1]["occurred_ms"] <= procs[0]["occurred_ms"])
            or paths[0]["context"]
            or procs[0]["context"]
        ):
            ambiguous += 1
            continue
        if candidate is None:
            candidate = [paths[0], procs[0], end]
    if candidate:
        matches.append(
            {
                "rule": "path_activity",
                "basis": "time_only",
                "label": "Proximité temporelle seule · fichier et processus à vérifier",
                "steps": candidate,
            }
        )
    spikes = [s for s in signals if s["kind"] == "behavior_surge" and "metric" in s["context"]]
    if spikes:
        anchor = spikes[-1]
        radius = WINDOW * 1000
        neighbors = rows(
            """SELECT * FROM nano_facts WHERE node=? AND kind='behavior_surge'
            AND occurred_ms BETWEEN ? AND ? ORDER BY occurred_ms,signal_id LIMIT 257""",
            (node, anchor["occurred_ms"] - radius, anchor["occurred_ms"] + radius),
        )
        truncated |= len(neighbors) > 256
        others = [
            n
            for n in neighbors[:256]
            if n["signal_id"] != anchor["signal_id"]
            and "metric" in n["context"]
            and n["context"]["metric"] != anchor["context"]["metric"]
        ]
        if others:
            closest = min(others, key=lambda n: abs(n["occurred_ms"] - anchor["occurred_ms"]))
            matches.append(
                {
                    "rule": "joint_metrics",
                    "label": "Plusieurs indicateurs en hausse sur ce poste",
                    "steps": sorted([anchor, closest], key=lambda n: n["occurred_ms"]),
                }
            )
    peers = [
        dict(r)
        for r in db.execute(
            """SELECT DISTINCT b.node,b.signal_id,b.occurred
        FROM nano_facts f JOIN sightings a ON a.node=f.node AND a.signal_id=f.signal_id
        JOIN sightings b ON b.tag=a.tag AND b.node!=a.node
        JOIN agents ag ON ag.node=b.node AND ag.revoked=0
        WHERE f.node=? AND f.incident=? AND abs(b.occurred-a.occurred)<=? AND min(a.occurred,b.occurred)>=?
        ORDER BY b.occurred DESC,b.node,b.signal_id LIMIT 21""",
            (node, key, WINDOW, int(time.time()) - 86400),
        )
    ]
    return {
        "signals": signals,
        "sequences": matches,
        "activity_incomplete": links["incomplete"],
        "activity_orphans": links["orphan_processes"],
        "activity_ambiguous": ambiguous,
        "activity_conflicts": [s["signal_id"] for s in signals if s["context"].get("conflict")],
        "activity_outside_window": links["outside_window"],
        "peers": peers[:20],
        "truncated": truncated or len(peers) > 20,
    }
