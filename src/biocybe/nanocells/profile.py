"""Préparation locale et approbation hors poste des références à observer."""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Any

from ..pilot.trust import checked, digest, encode, save_new, signed

PURPOSE = "biocybe.nanocells"
MAX_FILES = 32
MAX_FILE = 8 * 1024 * 1024
MAX_POLICY = 1024 * 1024
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+!-]{0,95}")
SHA = re.compile(r"[a-f0-9]{64}")


def read_regular(path: Path, limit: int = MAX_FILE) -> bytes:
    """Répertoires administrés, fichier final non lié, capture de taille bornée."""
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > limit:
        raise ValueError(f"Fichier lié, spécial ou trop grand : {path.name}")
    if path.resolve(strict=True) != path.absolute():
        raise ValueError(f"Chemin indirect : {path.name}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(before, opened) or not stat.S_ISREG(opened.st_mode):
            raise ValueError("Substitution du fichier")
        data = stream.read(before.st_size + 1)
        after = os.fstat(stream.fileno())
    if (
        len(data) > limit
        or len(data) != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
        or not os.path.samestat(after, path.lstat())
    ):
        raise ValueError("Modification pendant la lecture")
    return data


def validate(body: Any) -> dict[str, Any]:
    if not isinstance(body, dict) or set(body) != {"files", "advisories"}:
        raise ValueError("Structure du profil invalide")
    files, rules = body["files"], body["advisories"]
    if not isinstance(files, list) or len(files) > MAX_FILES:
        raise ValueError(f"Maximum {MAX_FILES} références")
    if not isinstance(rules, list) or len(rules) > 2000 or not (files or rules):
        raise ValueError("Profil vide ou liste d'avis incorrecte (maximum 2 000)")
    paths: set[Path] = set()
    for item in files:
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "sha256", "role"}
            or item["role"] not in ("decoy", "integrity")
            or not isinstance(item["sha256"], str)
            or not SHA.fullmatch(item["sha256"])
            or not isinstance(item["path"], str)
            or len(item["path"]) > 4096
            or any(ord(c) < 32 for c in item["path"])
        ):
            raise ValueError("Référence invalide")
        path = Path(item["path"])
        if (
            not path.is_absolute()
            or ".." in path.parts
            or path in paths
            or str(path).startswith(("//", "\\\\"))
        ):
            raise ValueError("Chemin local absolu et unique requis")
        paths.add(path)
    seen = set()
    for rule in rules:
        if (
            not isinstance(rule, dict)
            or set(rule) != {"id", "package", "version", "fixed"}
            or not all(isinstance(v, str) and TOKEN.fullmatch(v) for v in rule.values())
            or rule["fixed"] == rule["version"]
        ):
            raise ValueError("Avis PyPI invalide")
        key = (rule["id"], re.sub("[-_.]+", "-", rule["package"]).lower(), rule["version"])
        if key in seen:
            raise ValueError("Avis en double")
        seen.add(key)
    return body


def prepare(protected: list[Path], decoys: list[Path], advisories: Path | None, out: Path) -> dict:
    """Crée exclusivement de nouveaux leurres. Une deuxième capture n'est jamais implicite."""
    rules = json.loads(read_regular(advisories, MAX_POLICY)) if advisories else []
    paths = [p.absolute() for p in protected + decoys]
    files = [
        {
            "role": "integrity" if i < len(protected) else "decoy",
            "path": str(path),
            "sha256": "0" * 64,
        }
        for i, path in enumerate(paths)
    ]
    body = validate({"files": files, "advisories": rules})
    if out.absolute() in paths or os.path.lexists(out) or not out.parent.is_dir():
        raise ValueError("Destination du profil indisponible")
    if len(encode(body)) + 512 > MAX_POLICY:
        raise ValueError("Profil trop grand")
    for p in paths[len(protected) :]:
        if os.path.lexists(p) or p.parent.resolve(strict=True) != p.parent:
            raise ValueError(f"Destination du leurre indisponible : {p.name}")
    for item, path in zip(files, paths, strict=True):
        if item["role"] == "decoy":
            data = f"Document de contrôle BioCybe · {secrets.token_hex(24)}\n".encode()
            save_new(path, data)
        else:
            data = read_regular(path)
        item["sha256"] = digest(data)
    save_new(out, encode(body))
    return {"draft": str(out), "files": len(files), "advisories": len(rules)}


def approve(draft: Path, private: Path, out: Path) -> dict:
    body = validate(json.loads(read_regular(draft, MAX_POLICY)))
    data = encode(signed(private, PURPOSE, body))
    if len(data) > MAX_POLICY:
        raise ValueError("Profil signé trop grand")
    save_new(out, data)
    return {"profile": str(out), "sha256": digest(data)}


def load(config: dict) -> dict:
    data = read_regular(Path(config["profile"]), MAX_POLICY)
    if digest(data) != config["sha256"]:
        raise ValueError("Profil différent de la version approuvée")
    return validate(checked(config["publisher"], PURPOSE, json.loads(data)))


def configure(
    profile: Path,
    public: Path,
    out: Path,
    *,
    file_events: bool = False,
    cycle_log: Path | None = None,
    interval: int = 5,
) -> dict:
    """Crée une configuration indépendante sans changer le service installé."""
    import yaml

    raw = read_regular(profile, MAX_POLICY)
    publisher = read_regular(public, 256).decode("ascii").strip()
    policy = validate(checked(publisher, PURPOSE, json.loads(raw)))
    if type(interval) is not int or not 1 <= interval <= 3600:
        raise ValueError("Période comprise entre 1 et 3600 secondes requise")
    if type(file_events) is not bool or (file_events and not policy["files"]):
        raise ValueError("Les notifications nécessitent des fichiers de référence")
    options = {
        "enabled": True,
        "profile": str(profile.absolute()),
        "publisher": publisher,
        "sha256": digest(raw),
        "interval": interval,
    }
    store_path = "db/nano/incidents.jsonl"
    if file_events:
        options["file_events"] = True
    if cycle_log is not None:
        journal = cycle_log.with_name(cycle_log.name + ".incidents")
        for path in (cycle_log, journal):
            if os.path.lexists(path) or not path.parent.is_dir() or path.resolve() == out.resolve():
                raise ValueError(
                    "Prévoir des fichiers neufs et distincts pour la trace, le journal et la configuration"
                )
        options["cycle_log"] = str(cycle_log.absolute())
        store_path = str(journal.absolute())
    config = {
        "cells": {"autoload": False},
        "inflammation": {
            "enabled": True,
            "store_path": store_path,
            "focus_seconds": 60,
            "focus_max_updates": 20,
            "nk_on_systemic": False,
        },
        "nanocells": options,
    }
    save_new(out, yaml.safe_dump(config, allow_unicode=True, sort_keys=False).encode())
    return {"config": str(out), "sha256": options["sha256"], "observe_only": True}
