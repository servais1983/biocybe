"""Correspondances récentes entre postes inscrits. Aucune commande vers les agents."""

from __future__ import annotations

import hmac
import json
import re
import time
from contextlib import closing
from typing import TYPE_CHECKING, Any

from .trust import digest, encode

if TYPE_CHECKING:
    from .fleet import Fleet

HEX = re.compile("[a-f0-9]{64}")
LIMIT = 10000


def sightings(incidents: list[dict], secret: str) -> list[dict]:
    """Jetons d'égalité limités au parc. Les dates correspondent aux signaux d'origine."""
    if len(secret) < 32:
        raise ValueError("BIOCYBE_CORRELATION_KEY doit contenir au moins 32 caractères")
    rows = []
    for inc in incidents:
        for signal in inc.get("signals", []):
            details = signal.get("details") or {}
            sha = details.get("observed_sha256")
            if (
                signal.get("observe_only") is True
                and signal.get("source") in ("nano.integrity", "nano.decoy")
                and isinstance(sha, str)
                and HEX.fullmatch(sha)
            ):
                rows.append(
                    {
                        "id": signal["signal_id"],
                        "time": int(signal["timestamp"]),
                        "tag": hmac.digest(
                            secret.encode(), b"biocybe.file.v1\0" + bytes.fromhex(sha), "sha256"
                        ).hex(),
                    }
                )
    return sorted(rows, key=lambda row: row["time"], reverse=True)[:64]


def correlate(
    fleet: Fleet, window: int = 900, minimum: int = 2, *, as_of: int | None = None
) -> dict[str, Any]:
    """Fenêtre glissante. Une seule preuve récente par poste et par critère."""
    if not 60 <= window <= 86400 or not 2 <= minimum <= 100:
        raise ValueError("Fenêtre de 60 à 86 400 secondes et seuil de 2 à 100 postes")
    now = int(time.time()) if as_of is None else as_of
    groups: dict[tuple[str, str], dict[str, dict]] = {}
    truncated = False
    with closing(fleet.connect()) as db:
        db.execute("BEGIN")
        for query, file_match in (
            (
                """SELECT s.* FROM sightings s JOIN agents a ON a.node=s.node
                WHERE a.revoked=0 AND s.occurred BETWEEN ? AND ?
                ORDER BY s.occurred DESC,s.node,s.signal_id LIMIT ?""",
                True,
            ),
            (
                """SELECT s.* FROM alerts s JOIN agents a ON a.node=s.node
                WHERE a.revoked=0 AND s.occurred BETWEEN ? AND ? AND s.level!='resolved'
                AND s.techniques!='[]' ORDER BY s.occurred DESC,s.seq DESC LIMIT ?""",
                False,
            ),
        ):
            for i, row in enumerate(db.execute(query, (now - window, now, LIMIT + 1))):
                if i == LIMIT:
                    truncated = True
                    break
                keys = (
                    [("file", row["tag"])]
                    if file_match
                    else [
                        ("technique", row["kind"] + "/" + technique)
                        for technique in json.loads(row["techniques"])
                    ]
                )
                for key in keys:
                    groups.setdefault(key, {}).setdefault(
                        row["node"],
                        {
                            "node": row["node"],
                            "time": row["occurred"],
                            "reference": row["signal_id"] if file_match else row["event_id"],
                        },
                    )
    matches = []
    for (basis, value), members in groups.items():
        if len(members) < minimum:
            continue
        evidence = list(members.values())
        truncated |= len(evidence) > 100
        matches.append(
            {
                "id": digest(encode([basis, value])),
                "basis": basis,
                "criterion": "same_file" if basis == "file" else value,
                "hosts": len(evidence),
                "latest": evidence[0]["time"],
                "evidence": evidence[:100],
            }
        )
    matches.sort(key=lambda x: (-x["hosts"], -x["latest"], x["id"]))
    return {
        "as_of": now,
        "window": window,
        "minimum": minimum,
        "truncated": truncated or len(matches) > 50,
        "matches": matches[:50],
    }
