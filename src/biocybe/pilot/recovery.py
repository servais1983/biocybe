"""Reprise locale d'un seul fichier existant, dossier opérateur privé et stable."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml

from ..nanocells.profile import load, read_regular
from ..regeneration import SelfHealer
from . import guard
from .trust import digest, encode, save_new

TTL = 900


def _current(target: Path) -> tuple[dict[str, Any], bytes]:
    before = target.lstat()
    data = read_regular(target)
    after = target.lstat()
    if not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns:
        raise ValueError("Changement pendant le contrôle")
    mode = stat.S_IMODE(after.st_mode)
    if os.name == "posix":
        if after.st_uid != os.geteuid() or mode & 0o7111:
            raise ValueError("Fichier spécial, exécutable ou appartenant à un autre compte")
        if hasattr(os, "listxattr") and os.listxattr(target):
            raise ValueError("Métadonnées étendues à traiter manuellement")
    return {
        "sha256": digest(data),
        "mode": mode,
        "uid": after.st_uid,
        "gid": after.st_gid,
        "mtime_ns": after.st_mtime_ns,
        "inode": after.st_ino,
    }, data


def _replace(target: Path, state: dict, data: bytes) -> dict:
    fd, name = tempfile.mkstemp(dir=target.parent, prefix=".biocybe-")
    stage = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "posix":
            if stage.stat().st_gid != state["gid"]:
                os.chown(stage, -1, state["gid"])
            stage.chmod(state["mode"])
        if read_regular(stage) != data or _current(target)[0] != state:
            raise ValueError("Cible ou copie modifiée avant remplacement")
        if sys.platform == "win32":
            # Conserver les permissions de la cible. Aucun repli en cas d'échec.
            import ctypes
            from ctypes import wintypes

            replace = ctypes.WinDLL("kernel32", use_last_error=True).ReplaceFileW
            replace.argtypes = [wintypes.LPCWSTR] * 3 + [
                wintypes.DWORD,
                ctypes.c_void_p,
                ctypes.c_void_p,
            ]
            replace.restype = wintypes.BOOL
            if not replace(str(target), str(stage), None, 0, None, None):
                raise ctypes.WinError(ctypes.get_last_error())
        else:
            os.replace(stage, target)
        result, check = _current(target)
        if check != data:
            raise ValueError("Vérification après remplacement impossible, conserver le dossier")
        return result
    finally:
        stage.unlink(missing_ok=True)


def _reference(
    target: Path, seal: Path, public: Path, config: Path, manifest: Path, vault: Path
) -> tuple[dict, bytes]:
    raw = config.read_bytes()
    pin = guard.verify(seal, public, config, manifest, vault, full=False)
    if raw != config.read_bytes():
        raise ValueError("Configuration modifiée")
    healer = SelfHealer(vault, manifest, expected_digest=pin)
    entry = healer._entries.get(str(target))
    if not entry or healer.recovery_status(str(target), entry.sha256) != "verified":
        raise ValueError("Aucune copie conforme au manifeste signé")
    settings = yaml.safe_load(raw)
    if not isinstance(settings, dict) or not isinstance(settings.get("nanocells", {}), dict):
        raise ValueError("Configuration de récupération invalide")
    if (target.stat().st_mode & 0o777) != entry.mode:
        raise ValueError("Permissions différentes de la référence signée")
    options = settings.get("nanocells", {})
    if options.get("enabled"):
        files = load(options)["files"]
        if not any(
            item["path"] == str(target)
            and item["role"] == "integrity"
            and item["sha256"] == entry.sha256
            for item in files
        ):
            raise ValueError("Cible absente du profil Nano ou référence différente")
    data = read_regular(vault.absolute() / entry.sha256[:2] / entry.sha256)
    if digest(data) != entry.sha256:
        raise ValueError("Données du coffre altérées")
    return {
        "target": str(target),
        "manifest": pin,
        "config": digest(raw),
        "sha256": entry.sha256,
    }, data


def _save(path: Path, item: dict) -> str:
    raw = encode(item)
    save_new(path, raw)
    return digest(raw)


def run(
    action: str,
    target: Path,
    directory: Path,
    seal: Path,
    public: Path,
    config: Path,
    manifest: Path,
    vault: Path,
    approval: str | None = None,
) -> dict[str, Any]:
    target = target.absolute()
    directory = directory.absolute()
    if directory.resolve() != directory or directory.is_relative_to(vault.resolve()):
        raise ValueError("Dossier opérateur direct requis hors du coffre")
    if (
        target.is_relative_to(vault.resolve())
        or target.is_relative_to(directory)
        or target in {p.resolve() for p in (config, seal, public, manifest)}
    ):
        raise ValueError("Cible de récupération interdite")
    current, old = _current(target)
    reference, clean = _reference(target, seal, public, config, manifest, vault)
    now = int(time.time())
    plan_path = directory / "plan.json"
    backup = directory / "before.bin"
    receipt = directory / "restored.json"
    if action == "plan":
        if old == clean:
            raise ValueError("Aucune modification")
        plan = {"reference": reference, "before": current, "issued": now}
        directory.mkdir(mode=0o700, exist_ok=False)
        return {**plan, "approval": _save(plan_path, plan)}
    if os.name == "posix" and (
        directory.stat().st_uid != os.geteuid() or directory.stat().st_mode & 0o077
    ):
        raise ValueError("Dossier opérateur non privé")
    plan_raw = read_regular(plan_path, 65536)
    plan = json.loads(plan_raw)
    if plan["reference"] != reference:
        raise ValueError("Référence changée")
    if action == "restore":
        if approval != digest(plan_raw) or not 0 <= now - plan["issued"] <= TTL:
            raise ValueError("Approbation incorrecte ou plan expiré")
        if current != plan["before"] or old == clean or receipt.exists():
            raise ValueError("Cible différente du plan")
        save_new(backup, old)
        if read_regular(backup) != old:
            raise ValueError("Copie préalable non vérifiable")
        restored = _replace(target, current, clean)
        item = {"plan": approval, "after": restored, "time": int(time.time())}
        return {
            "restored": str(target),
            "sha256": restored["sha256"],
            "rollback_approval": _save(receipt, item),
        }
    if action not in ("rollback", "audit"):
        raise ValueError("Opération inconnue")
    raw = read_regular(receipt, 65536)
    record = json.loads(raw)
    if approval != digest(raw) or record["plan"] != digest(plan_raw):
        raise ValueError("Reçu ou cible différents de la restauration")
    previous = read_regular(backup)
    if digest(previous) != plan["before"]["sha256"]:
        raise ValueError("Copie de retour altérée")
    if action == "audit":
        request = directory / "rollback-request.json"
        reverted = directory / "reverted.json"
        if os.path.lexists(request) or os.path.lexists(reverted):
            operation = json.loads(read_regular(request, 65536))
            if (
                not isinstance(operation, dict)
                or set(operation) != {"receipt", "time"}
                or operation["receipt"] != approval
                or type(operation["time"]) is not int
                or not record["time"] <= operation["time"] <= now
                or json.loads(read_regular(reverted, 65536)) != current
                or old != previous
            ):
                raise ValueError("Retour incomplet ou cible modifiée depuis le retour")
            state = "reverted"
        elif current == record["after"] and old == clean:
            state = "restored"
        else:
            raise ValueError("La cible a changé depuis la restauration")
        return {
            "ok": True,
            "state": state,
            "reference_matches": old == clean,
            "backup_verified": True,
            "sha256": current["sha256"],
        }
    if current != record["after"] or old != clean:
        raise ValueError("Reçu ou cible différents de la restauration")
    _save(directory / "rollback-request.json", {"receipt": approval, "time": now})
    result = _replace(target, current, previous)
    _save(directory / "reverted.json", result)
    return {"reverted": str(target), "sha256": result["sha256"]}
