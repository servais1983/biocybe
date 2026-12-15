"""Reprise des transitions du journal. Un seul producteur planifié par poste."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any, BinaryIO

from . import forward, sequences
from .correlation import sightings
from .fleet import alert_record, valid_node, validate_events
from .trust import digest, encode, save_new

MAX_LINES = 512
MAX_LINE = 1024 * 1024
MAX_QUEUE = 10000
MAX_READ = 16 * 1024 * 1024
SCHEMA = """
CREATE TABLE IF NOT EXISTS cursor_v1(
 id INTEGER PRIMARY KEY CHECK(id=1), scope TEXT NOT NULL, position INTEGER NOT NULL,
 anchor TEXT NOT NULL, identity TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pending(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, payload BLOB NOT NULL
);
"""


def _anchor(stream: BinaryIO, position: int) -> str:
    size = min(position, 4096)
    stream.seek(position - size)
    raw = stream.read(size)
    if len(raw) != size:
        raise ValueError("Journal tronqué")
    return digest(raw)


class Relay:
    """Le curseur ne dépasse que des lignes déjà enregistrées en base."""

    def __init__(self, path: Path, journal: Path, node: str, url: str):
        valid_node(node)
        self.node = node
        self.journal = journal.absolute()
        self.path = path.absolute()
        self.url = forward.endpoint(url)
        self.scope = digest(encode([node, self.url, str(self.journal)]))
        if self.path == self.journal or self.path.is_symlink():
            raise ValueError("File d'attente invalide")
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        if not self.path.exists():
            save_new(self.path, b"")
            with closing(sqlite3.connect(self.path)) as db, db:
                db.executescript(SCHEMA)
                db.execute("INSERT INTO cursor_v1 VALUES (1,?,0,'','')", (self.scope,))
        with closing(self._connect()) as db:
            db.execute("SELECT seq FROM pending LIMIT 1")

    def _cursor(self, db: sqlite3.Connection) -> tuple[int, str, str]:
        row = db.execute(
            "SELECT scope,position,anchor,identity FROM cursor_v1 WHERE id=1"
        ).fetchone()
        if not row or row[0] != self.scope:
            raise ValueError("File liée à un autre poste, journal ou serveur")
        return row[1], row[2], row[3]

    def _connect(self) -> sqlite3.Connection:
        if not self.path.is_file() or self.path.is_symlink() or self.path.stat().st_nlink != 1:
            raise ValueError("File d'attente liée ou invalide")
        db = sqlite3.connect(self.path.resolve().as_uri() + "?mode=rw", uri=True, timeout=5)
        try:
            self._cursor(db)
        except Exception:
            db.close()
            raise
        return db

    def depth(self) -> int:
        with closing(self._connect()) as db:
            return int(db.execute("SELECT count(*) FROM pending").fetchone()[0])

    def stage(
        self, secret: str | None = None, *, context: bool = False, link_activity: bool = False
    ) -> dict[str, Any]:
        """Traite une page. Laisse la première ligne incomplète ou illisible à relire."""
        if secret is not None and len(secret) < 32:
            raise ValueError("Clé de rapprochement absente ou trop courte")
        if self.journal.is_symlink() or not self.journal.is_file():
            raise ValueError("Journal local absent ou indirect")
        with closing(self._connect()) as db, db, self.journal.open("rb") as stream:
            db.execute("BEGIN IMMEDIATE")
            start, anchor, identity = self._cursor(db)
            info = os.fstat(stream.fileno())
            file_id = f"{info.st_dev}.{info.st_ino}"
            if start and (identity != file_id or anchor != _anchor(stream, start)):
                raise ValueError("Journal remplacé ou modifié, vérifier la rotation avant reprise")
            position = start
            capacity = MAX_QUEUE - db.execute("SELECT count(*) FROM pending").fetchone()[0]
            count = 0
            status = "caught_up"
            now = int(time.time())
            while position < info.st_size:
                if count >= capacity:
                    status = "full"
                    break
                if count >= MAX_LINES or position - start >= MAX_READ:
                    status = "more"
                    break
                raw = stream.readline(MAX_LINE + 1)
                if len(raw) > MAX_LINE or not raw.endswith(b"\n"):
                    status = "oversized" if len(raw) > MAX_LINE else "partial"
                    break
                try:
                    inc = json.loads(raw)["incident"]
                    if (
                        inc["status"] not in ("open", "resolved", "merged")
                        or not isinstance(inc["kinds"], list)
                        or not isinstance(inc["mitre"], list)
                        or type(inc["updated_at"]) not in (int, float)
                    ):
                        raise ValueError("Transition incorrecte")
                    payload: dict[str, list] = {
                        "alerts": [alert_record(inc)],
                        "sightings": sightings([inc], secret) if secret else [],
                    }
                    if context or link_activity:
                        payload["facts"] = sequences.extract(inc, link_activity=link_activity)
                    validate_events(payload, now)
                    blob = encode(payload)
                except (
                    KeyError,
                    AttributeError,
                    IndexError,
                    ValueError,
                    TypeError,
                    OverflowError,
                    RecursionError,
                ):
                    status = "invalid"
                    break
                db.execute("INSERT INTO pending(payload) VALUES (?)", (blob,))
                position = stream.tell()
                count += 1
            if position != start:
                db.execute(
                    "UPDATE cursor_v1 SET position=?,anchor=?,identity=? WHERE id=1",
                    (position, _anchor(stream, position), file_id),
                )
            return {"status": status, "queued": count, "offset": position}

    def flush(self, token: str, ca: str | None = None, limit: int = 16) -> dict[str, int]:
        """L'acquittement lie le poste et le contenu. Aucun verrou durant le transport."""
        if len(token) < 40 or not 1 <= limit <= 100:
            raise ValueError("Jeton absent ou limite hors plage (1 à 100 lots)")
        sent = added = 0
        with closing(self._connect()) as db:
            for _ in range(limit):
                batch: dict[str, list] = {"alerts": [], "sightings": []}
                ids = []
                for seq, raw in db.execute(
                    "SELECT seq,payload FROM pending ORDER BY seq LIMIT 64"
                ).fetchall():
                    item = json.loads(raw)
                    if (
                        not isinstance(item, dict)
                        or set(item) - {"facts"} != {"alerts", "sightings"}
                        or not isinstance(item["alerts"], list)
                        or len(item["alerts"]) != 1
                    ):
                        raise ValueError("Entrée de file invalide")
                    validate_events(item, int(time.time()))
                    if len(batch.get("facts", [])) + len(item.get("facts", [])) > 64:
                        break
                    if len(batch["sightings"]) + len(item["sightings"]) > 64:
                        break
                    batch["alerts"].extend(item["alerts"])
                    batch["sightings"].extend(item["sightings"])
                    if item.get("facts"):
                        batch.setdefault("facts", []).extend(item["facts"])
                    ids.append(seq)
                if not ids:
                    break
                validate_events(batch, int(time.time()))
                ack = forward.post(
                    self.url + "/v1/agents/" + self.node + "/history",
                    {"Authorization": "Bearer " + token},
                    encode(batch),
                    ca,
                )
                if (
                    ack.get("receipt") != digest(encode([self.node, batch]))
                    or type(ack.get("accepted")) is not int
                    or not 0 <= ack["accepted"] <= len(ids)
                ):
                    raise ValueError("Acquittement de l'historique invalide")
                with db:
                    db.executemany("DELETE FROM pending WHERE seq=?", [(seq,) for seq in ids])
                sent += len(ids)
                added += ack["accepted"]
        return {"acknowledged": sent, "inserted": added, "pending": self.depth()}
