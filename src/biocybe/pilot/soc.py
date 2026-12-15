"""Enquêtes du parc. Les décisions humaines restent séparées de la télémétrie."""

from __future__ import annotations

import json
import re
import sqlite3
import time
from contextlib import closing
from typing import TYPE_CHECKING, Any

from . import sequences
from .dfir import label
from .trust import NODE, digest, encode

if TYPE_CHECKING:
    from .fleet import Fleet

ACTOR = re.compile("[a-z][a-z0-9-]{0,30}")
ROLES = ("viewer", "analyst", "lead")
STATES = {"new": "À traiter", "open": "En cours", "closed": "Clôturée"}
ACTIONS = {
    "take": "Prendre en charge",
    "note": "Ajouter une note",
    "close": "Clôturer",
    "reopen": "Rouvrir",
}
PAGE = 40
CHUNK = 16
SCHEMA = """
CREATE VIEW IF NOT EXISTS investigation_events AS
 SELECT a.*, CASE WHEN substr(event_id,-length(level)-1)='.'||level
 THEN substr(event_id,1,length(event_id)-length(level)-1) ELSE event_id END AS incident
 FROM alerts a JOIN agents g ON g.node=a.node AND g.revoked=0;
CREATE TABLE IF NOT EXISTS reviews(
 seq INTEGER PRIMARY KEY, node TEXT NOT NULL, incident TEXT NOT NULL,
 revision INTEGER NOT NULL, actor TEXT NOT NULL, role TEXT NOT NULL,
 action TEXT NOT NULL, note TEXT NOT NULL, at INTEGER NOT NULL,
 state TEXT NOT NULL, owner TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL,
 UNIQUE(node,incident,revision)
);
"""


class Conflict(ValueError):
    """La version, la transition ou la chaîne n'est plus celle attendue."""


def key(node: Any, incident: Any) -> tuple[str, str]:
    if not isinstance(node, str) or not NODE.fullmatch(node):
        raise ValueError("Poste incorrect")
    return node, label(incident)


def investigations(
    fleet: Fleet,
    node: str | None = None,
    incident: str | None = None,
    state: str = "",
    offset: int = 0,
) -> dict[str, Any]:
    if (state and state not in STATES) or not 0 <= offset <= 10**9:
        raise ValueError("Filtre incorrect")
    with closing(fleet.connect()) as db:
        db.execute("BEGIN")
        rows = db.execute(
            """
            WITH groups_ AS (
              SELECT node,incident,max(occurred) AS latest,count(*) AS transitions,
                     max(level='systemic') AS systemic
              FROM investigation_events GROUP BY node,incident
            )
            SELECT g.*,coalesce(r.state,'new') AS state,coalesce(r.owner,'') AS owner,
                   coalesce(r.revision,0) AS revision
            FROM groups_ g LEFT JOIN reviews r ON r.seq=(
              SELECT seq FROM reviews WHERE node=g.node AND incident=g.incident
              ORDER BY revision DESC LIMIT 1)
            WHERE ?='' OR coalesce(r.state,'new')=?
            ORDER BY latest DESC,node,incident LIMIT ? OFFSET ?
        """,
            (state, state, PAGE + 1, offset),
        ).fetchall()
        result: dict[str, Any] = {
            "tenant": fleet.tenant,
            "cases": [dict(r) for r in rows[:PAGE]],
            "more": len(rows) > PAGE,
            "offset": offset,
            "filter": state,
            "detail": None,
        }
        if node is None and incident is None:
            return result
        pair = key(node, incident)
        events = [
            {**dict(r), "techniques": json.loads(r["techniques"])}
            for r in db.execute(
                "SELECT * FROM investigation_events WHERE node=? AND incident=? ORDER BY occurred,seq",
                pair,
            )
        ]
        if not events:
            raise LookupError("Dossier inconnu")
        reviews = [
            dict(r)
            for r in db.execute(
                "SELECT * FROM reviews WHERE node=? AND incident=? ORDER BY revision DESC LIMIT 51",
                pair,
            )
        ]
        last = reviews[0] if reviews else {}
        result["detail"] = {
            "node": node,
            "incident": incident,
            "events": events,
            "reviews": reviews[:50],
            "earlier": len(reviews) > 50,
            "owner": last.get("owner", ""),
            "state": last.get("state", "new"),
            "revision": last.get("revision", 0),
            **sequences.analyze(db, *pair),
        }
        return result


def head(db: sqlite3.Connection, seq: int | None = None) -> dict[str, Any]:
    if seq is None:
        row = db.execute("SELECT seq,hash FROM reviews ORDER BY seq DESC LIMIT 1").fetchone()
    else:
        row = db.execute("SELECT seq,hash FROM reviews WHERE seq=?", (seq,)).fetchone()
        if seq and not row:
            raise Conflict("Le secours est en avance")
    return dict(row) if row else {"seq": 0, "hash": ""}


def _append(
    db: sqlite3.Connection, tenant: str | None, actor: str, role: str, at: int, change: dict
) -> dict[str, Any]:
    if set(change) != {"node", "incident", "revision", "action", "note"}:
        raise ValueError("Champs incorrects")
    pair = key(change["node"], change["incident"])
    action = change["action"]
    note = change["note"]
    if (
        not isinstance(actor, str)
        or not ACTOR.fullmatch(actor)
        or type(at) is not int
        or not 0 < at < 2**31 * 100
        or type(change["revision"]) is not int
        or not isinstance(action, str)
        or action not in ACTIONS
        or not isinstance(note, str)
        or len(note) > 512
        or any(ord(c) < 32 and c not in "\r\n\t" for c in note)
        or (action != "take" and not note.strip())
    ):
        raise ValueError("Action ou justification incorrecte")
    if role not in ("analyst", "lead") or (action in ("close", "reopen") and role != "lead"):
        raise PermissionError("Rôle insuffisant")
    last = db.execute(
        "SELECT * FROM reviews WHERE node=? AND incident=? ORDER BY revision DESC LIMIT 1", pair
    ).fetchone()
    revision, state, owner = (
        (last["revision"], last["state"], last["owner"]) if last else (0, "new", "")
    )
    if change["revision"] != revision or (state == "closed") != (action == "reopen"):
        raise Conflict("État ou révision périmés")
    if action == "take" and owner and owner != actor and role != "lead":
        raise PermissionError("Dossier déjà attribué")
    if action in ("take", "reopen"):
        state, owner = "open", actor
    elif action == "close":
        state = "closed"
    tip = head(db)
    row = {
        **change,
        "revision": revision + 1,
        "seq": tip["seq"] + 1,
        "previous": tip["hash"],
        "actor": actor,
        "role": role,
        "at": at,
        "state": state,
        "owner": owner,
    }
    row["hash"] = digest(encode(["reviews.v1", tenant, row]))
    db.execute(
        """INSERT INTO reviews VALUES(:seq,:node,:incident,:revision,:actor,:role,
               :action,:note,:at,:state,:owner,:previous,:hash)""",
        row,
    )
    return row


def review(fleet: Fleet, actor: str, role: str, change: dict) -> dict[str, Any]:
    with closing(fleet.connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        pair = key(change.get("node"), change.get("incident"))
        if not db.execute(
            "SELECT 1 FROM investigation_events WHERE node=? AND incident=? LIMIT 1", pair
        ).fetchone():
            raise LookupError("Dossier inconnu")
        return _append(db, fleet.tenant, actor, role, int(time.time()), change)


def receive(fleet: Fleet, payload: dict) -> dict[str, Any]:
    """Un lot atomique. Reconstruire les décisions même si la télémétrie arrive plus tard."""
    if (
        not fleet.tenant
        or payload.get("tenant") != fleet.tenant
        or set(payload) != {"tenant", "entries"}
    ):
        raise ValueError("Registre incorrect")
    entries = payload["entries"]
    if not isinstance(entries, list) or len(entries) > CHUNK:
        raise ValueError("Taille de lot incorrecte")
    with closing(fleet.connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        for entry in entries:
            if (
                not isinstance(entry, dict)
                or type(entry.get("seq")) is not int
                or type(entry.get("revision")) is not int
            ):
                raise ValueError("Entrée de réplication invalide")
            if entry["seq"] <= head(db)["seq"]:
                old = db.execute("SELECT * FROM reviews WHERE seq=?", (entry["seq"],)).fetchone()
                if not old or encode(dict(old)) != encode(entry):
                    raise Conflict("Historique divergent")
                continue
            change = {k: entry[k] for k in ("node", "incident", "action", "note")}
            change["revision"] = entry["revision"] - 1
            added = _append(db, fleet.tenant, entry["actor"], entry["role"], entry["at"], change)
            if encode(added) != encode(entry):
                raise Conflict("Chaîne divergente")
        return head(db)
