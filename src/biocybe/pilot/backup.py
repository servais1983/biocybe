"""Instantanés signés du parc. Reprise dans une base neuve, jetons révoqués."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from ..nanocells.profile import read_regular
from .fleet import Fleet
from .trust import checked, encode, save_new, signed

PURPOSE = "biocybe.fleet.backup"
IMAGE = "fleet.sqlite"
SEAL = "manifest.json"


def _hash(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _inspect(path: Path, tenant: str | None) -> dict[str, int]:
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("Instantané SQLite endommagé")
        scoped = db.execute("SELECT 1 FROM sqlite_master WHERE name='fleet_scope'").fetchone()
        if bool(scoped) != (tenant is not None) or (
            scoped and db.execute("SELECT tenant FROM fleet_scope").fetchall() != [(tenant,)]
        ):
            raise ValueError("Client de l'instantané incorrect")
        if db.execute("SELECT 1 FROM agents WHERE revoked!=1 OR credential!='' LIMIT 1").fetchone():
            raise ValueError("Identifiants actifs dans la sauvegarde")
        return {
            "agents": db.execute("SELECT count(*) FROM agents").fetchone()[0],
            "alerts": db.execute("SELECT count(*) FROM alerts").fetchone()[0],
            "sightings": db.execute("SELECT count(*) FROM sightings").fetchone()[0],
            "destinations": db.execute("SELECT count(*) FROM deliveries").fetchone()[0],
        }


def backup(fleet: Fleet, directory: Path, private: Path) -> dict[str, Any]:
    directory = directory.absolute()
    if directory.resolve() != directory:
        raise ValueError("Répertoire de sauvegarde indirect")
    directory.mkdir(mode=0o700, exist_ok=False)
    image = directory / IMAGE
    save_new(image, b"")
    with closing(fleet.connect()) as src, closing(sqlite3.connect(image)) as dst:
        src.backup(dst, pages=256)
        dst.execute("PRAGMA journal_mode=DELETE")
        dst.execute("PRAGMA secure_delete=ON")
        with dst:
            dst.execute("UPDATE agents SET credential='',revoked=1")
        dst.execute("VACUUM")
    stats = _inspect(image, fleet.tenant)
    body = {
        "tenant": fleet.tenant,
        "created": int(time.time()),
        "sha256": _hash(image),
        "counts": stats,
    }
    save_new(directory / SEAL, encode(signed(private, PURPOSE, body)))
    return body


def verify(directory: Path, public: Path) -> dict[str, Any]:
    directory = directory.absolute()
    if {p.name for p in directory.iterdir()} != {SEAL, IMAGE}:
        raise ValueError("Contenu de la sauvegarde inattendu")
    body = checked(
        public.read_text(encoding="ascii").strip(),
        PURPOSE,
        json.loads(read_regular(directory / SEAL, 65536)),
    )
    image = directory / IMAGE
    if (
        not image.is_file()
        or image.is_symlink()
        or image.stat().st_nlink != 1
        or _hash(image) != body["sha256"]
    ):
        raise ValueError("Empreinte de la sauvegarde incorrecte")
    if _inspect(image, body["tenant"]) != body["counts"]:
        raise ValueError("Inventaire de la sauvegarde incorrect")
    return body


def recover(directory: Path, public: Path, destination: Path, tenant: str | None) -> dict[str, Any]:
    """La publication par lien exclusif interdit de remplacer une base déjà en service."""
    body = verify(directory, public)
    if body["tenant"] != tenant:
        raise ValueError("La sauvegarde appartient à un autre client")
    destination = destination.absolute()
    if destination.resolve() != destination or any(
        os.path.lexists(str(destination) + suffix) for suffix in ("", "-wal", "-shm", "-journal")
    ):
        raise ValueError("Emplacement de reprise déjà occupé ou indirect")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        stage = Path(tmp) / IMAGE
        save_new(stage, b"")
        shutil.copyfile(directory / IMAGE, stage)
        if _hash(stage) != body["sha256"]:
            raise ValueError("Sauvegarde modifiée en cours de copie")
        os.link(stage, destination)
    return {**body, "recovered": True, "rotate_tokens": True}
