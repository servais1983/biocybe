"""Liens Nano dans un seul incident. Les références restent opaques pour le collecteur."""

from __future__ import annotations

import re
from typing import Any

WINDOW = 300
FILE = "integrity_change"
PROCESS = "process_path_drift"
CONNECTION = "drift_connection"
SOURCES = {FILE: "nano.integrity", PROCESS: "nano.sentinel", CONNECTION: "nano.network"}
SIGNAL_ID = re.compile(r"[0-9a-f]{12}")
LIMIT = 20
CASE_LIMIT = 48  # Au plus 3 x 48 + 2 x 48 nœuds avant enrichissement
CAUTION = (
    "Le capteur associe un chemin à une instance de processus et à ses connexions TCP. "
    "Ces observations ne prouvent ni le chargement du contenu modifié ni une attaque."
)


def valid_context(kind: str, sid: str, ctx: Any) -> bool:
    if not isinstance(ctx, dict) or not SIGNAL_ID.fullmatch(sid):
        return False
    if kind == FILE:
        return set(ctx) == {"modified"} and ctx["modified"] is True
    return (
        kind in (PROCESS, CONNECTION)
        and set(ctx) == {"parent"}
        and isinstance(ctx["parent"], str)
        and bool(SIGNAL_ID.fullmatch(ctx["parent"]))
        and ctx["parent"] != sid
    )


def project(signal: dict) -> dict:
    """Liste fermée. Une référence invalide ne doit pas devenir un champ de texte libre."""
    kind = signal["kind"]
    details = signal.get("details")
    if (
        signal.get("observe_only") is not True
        or signal["source"] != SOURCES.get(kind)
        or not isinstance(details, dict)
    ):
        return {}
    if kind == FILE:
        ctx = {"modified": details.get("state") == "modified"}
    else:
        ctx = {"parent": details.get("parent_signal_id")}
    return ctx if valid_context(kind, signal["signal_id"], ctx) else {}


def resolve(facts: list[dict], *, limit: int = LIMIT) -> dict[str, Any]:
    """Rattacher les références dans les deux sens d'arrivée, jamais au plus proche voisin."""
    index = {f["signal_id"]: f for f in facts}
    chains: list[list[str]] = []
    pairs: list[list[str]] = []
    pairs_truncated = False
    truncated = False
    incomplete = outside = orphan_processes = 0
    for end in reversed(facts):
        if end["kind"] == PROCESS and end["context"].get("parent"):
            file = index.get(end["context"]["parent"])
            if (
                file
                and file["kind"] == FILE
                and file["context"].get("modified") is True
                and 0 <= end["occurred_ms"] - file["occurred_ms"] <= WINDOW * 1000
            ):
                if len(pairs) < limit:
                    pairs.append([file["signal_id"], end["signal_id"]])
                else:
                    pairs_truncated = True
            elif (
                not file
                or file["kind"] != FILE
                or not file["context"].get("modified")
                or file["occurred_ms"] > end["occurred_ms"]
            ):
                orphan_processes += 1
        if end["kind"] != CONNECTION or not end["context"]:
            continue
        proc = index.get(end["context"].get("parent"))
        start = index.get(proc["context"].get("parent")) if proc else None
        if (
            not proc
            or proc["kind"] != PROCESS
            or not start
            or start["kind"] != FILE
            or start["context"].get("modified") is not True
            or not start["occurred_ms"] <= proc["occurred_ms"] <= end["occurred_ms"]
        ):
            incomplete += 1
        elif end["occurred_ms"] - start["occurred_ms"] > WINDOW * 1000:
            outside += 1
        elif len(chains) >= limit:
            truncated = True
        else:
            chains.append([start["signal_id"], proc["signal_id"], end["signal_id"]])
    return {
        "chains": chains,
        "processes": pairs,
        "processes_truncated": pairs_truncated,
        "truncated": truncated,
        "incomplete": incomplete,
        "outside_window": outside,
        "orphan_processes": orphan_processes,
    }
