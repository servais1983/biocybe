"""Profil statistique fédéré facultatif, en lecture seule sur le modèle de détection."""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from statistics import median
from typing import Any

from ..nanocells.behavior import CAPACITY, FLOORS, WARMUP, Behavior, configured
from ..nanocells.profile import SHA, load, read_regular
from .trust import NODE, checked, digest, encode, save_new, signed

PURPOSE = "biocybe.nano.statistics"
LIFETIME = 86400
BOUNDS = {"processes": 10**8, "memory_percent": 100, "sent_kib_s": 10**12}


def local(config: dict, node: str, group: str) -> dict[str, Any]:
    if not NODE.fullmatch(node) or not NODE.fullmatch(group):
        raise ValueError("Identité ou groupe invalide")
    nano = config.get("nanocells")
    if not isinstance(nano, dict) or nano.get("enabled") is not True:
        raise ValueError("Activer le profil Nano local")
    load(nano)
    model = configured(nano, nano.get("interval", 5))
    if model is None:
        raise ValueError("Profil comportemental désactivé")
    return _snapshot(model, node, group, int(time.time()))


def _snapshot(model: Behavior, node: str, group: str, now: int) -> dict[str, Any]:
    if not model.path.is_file() or model.path.is_symlink():
        raise ValueError("Base locale absente ou indirecte")
    with closing(sqlite3.connect(model.path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        values = db.execute(
            "SELECT scope,processes,memory_percent,sent_kib_s FROM behavior_v1 ORDER BY seq DESC LIMIT ?",
            (CAPACITY,),
        ).fetchall()
        when = db.execute("SELECT at FROM behavior_update WHERE scope=?", (model.scope,)).fetchone()
    if not when or len(values) < WARMUP or not now - LIFETIME <= when[0] <= now:
        raise ValueError("Historique local insuffisant ou périmé")
    if any(
        row[0] != model.scope
        or not all(
            type(v) is int and 0 <= v <= bound
            for v, bound in zip(row[1:], BOUNDS.values(), strict=True)
        )
        for row in values
    ):
        raise ValueError("Historique hors profil ou invalide")
    stats = {}
    for i, metric in enumerate(BOUNDS, 1):
        history = [row[i] for row in values]
        center = median(history)
        stats[metric] = [center, median(abs(v - center) for v in history)]
    return {
        "node": node,
        "group": group,
        "issued": now,
        "trained": when[0],
        "samples": len(values),
        "model": stats,
    }


def publish(snapshot: dict, private: Path, out: Path) -> dict:
    save_new(out, encode(signed(private, PURPOSE, snapshot)))
    return {"ok": True, "samples": snapshot["samples"], "issued": snapshot["issued"]}


def _verify(path: Path, public: str, node: str, group: str, now: int) -> dict:
    body = checked(public, PURPOSE, json.loads(read_regular(path.absolute(), 8192)))
    if (
        set(body) != {"node", "group", "issued", "trained", "samples", "model"}
        or body["node"] != node
        or body["group"] != group
        or type(body["issued"]) is not int
        or type(body["trained"]) is not int
        or not now - LIFETIME <= body["trained"] <= body["issued"] <= now + 60
        or type(body["samples"]) is not int
        or not WARMUP <= body["samples"] <= CAPACITY
        or not isinstance(body["model"], dict)
        or set(body["model"]) != set(BOUNDS)
    ):
        raise ValueError("Profil de pair incorrect ou expiré")
    for metric, limit in BOUNDS.items():
        pair = body["model"][metric]
        if (
            not isinstance(pair, list)
            or len(pair) != 2
            or not all(type(x) in (int, float) and 0 <= x <= limit for x in pair)
        ):
            raise ValueError("Paramètre de modèle invalide")
    return body


def aggregate(snapshot: dict, registry: Path, inbox: Path, state: Path) -> dict[str, Any]:
    peers = json.loads(read_regular(registry.absolute(), 65536))
    node, group = snapshot["node"], snapshot["group"]
    if (
        not isinstance(peers, dict)
        or not 3 <= len(peers) <= 32
        or node in peers
        or any(
            not NODE.fullmatch(p) or not isinstance(k, str) or not SHA.fullmatch(k)
            for p, k in peers.items()
        )
        or len(set(peers.values())) != len(peers)
    ):
        raise ValueError("Inscrire 3 à 32 pairs distincts avec des clés publiques différentes")
    if (
        state.is_symlink()
        or state.absolute() != state.resolve()
        or (state.exists() and state.stat().st_nlink != 1)
    ):
        raise ValueError("Chemin direct requis pour les compteurs")
    if not state.exists():
        save_new(state, b"")
    now = int(time.time())
    accepted = []
    invalid = []
    with closing(sqlite3.connect(state, timeout=2)) as db, db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN IMMEDIATE")
        if db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name!='nano_peer_epochs' LIMIT 1"
        ).fetchone():
            raise ValueError("Utiliser une base dédiée aux compteurs de fédération")
        db.execute("""CREATE TABLE IF NOT EXISTS nano_peer_epochs(
            cohort TEXT, public TEXT, issued INTEGER, trained INTEGER, fingerprint TEXT,
            PRIMARY KEY(cohort,public))""")
        for peer, public in sorted(peers.items()):
            try:
                body = _verify(inbox / (peer + ".json"), public, peer, group, now)
                fp = digest(encode(body))
                last = db.execute(
                    "SELECT issued,trained,fingerprint FROM nano_peer_epochs WHERE cohort=? AND public=?",
                    (group, public),
                ).fetchone()
                if last and (
                    body["issued"] < last[0]
                    or body["trained"] < last[1]
                    or (body["issued"] == last[0] and fp != last[2])
                ):
                    raise ValueError("Régression de modèle")
            except (OSError, ValueError, TypeError, RuntimeError, OverflowError):
                invalid.append(peer)
                continue
            db.execute(
                "INSERT OR REPLACE INTO nano_peer_epochs VALUES(?,?,?,?,?)",
                (group, public, body["issued"], body["trained"], fp),
            )
            accepted.append(body["model"])
    quorum = max(3, len(peers) // 2 + 1)
    result: dict[str, Any] = {
        "ok": len(accepted) >= quorum,
        "group": group,
        "quorum": quorum,
        "accepted": len(accepted),
        "excluded": invalid,
        "advisory_only": True,
    }
    if not result["ok"]:
        return result
    model = {}
    differences = []
    for metric, floor in FLOORS.items():
        centers = [profile[metric][0] for profile in accepted]
        center = median(centers)
        within = median(profile[metric][1] for profile in accepted)
        between = median(abs(v - center) for v in centers)
        margin = max(floor, 6 * within, 6 * between)
        model[metric] = {"median": center, "margin": margin}
        if abs(snapshot["model"][metric][0] - center) > margin:
            differences.append(metric)
    return {**result, "model": model, "outliers": differences}
