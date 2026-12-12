"""Scellé détaché du moteur Python, de la configuration et de la référence."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from ..regeneration import ManifestError, SelfHealer
from .trust import checked, digest, encode, save_new, signed

PACKAGE = Path(__file__).resolve().parents[1]
PURPOSE = "biocybe.engine"
SEAL_ENV = "BIOCYBE_GUARD_SEAL"
PUBLIC_ENV = "BIOCYBE_GUARD_PUBLIC"


def inventory(root: Path) -> dict[str, str]:
    files = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"Lien symbolique dans le moteur : {path.name}")
        if path.suffix.lower() in {".py", ".pyd", ".so", ".dll", ".html", ".js", ".css"}:
            files[path.relative_to(root).as_posix()] = digest(path.read_bytes())
    if not files:
        raise ValueError("Moteur vide")
    return files


def ensure_vault(healer: SelfHealer) -> dict[str, Any]:
    report = healer.verify()
    if not report["ok"]:
        raise ManifestError("Coffre incomplet ou référence vide")
    return report


def seal(private: Path, output: Path, config: Path, manifest: Path, vault: Path) -> dict[str, Any]:
    """À exécuter uniquement sur une référence déjà examinée."""
    content = manifest.read_bytes()
    ensure_vault(SelfHealer(vault, manifest, expected_digest=digest(content)))
    if content != manifest.read_bytes():
        raise ManifestError("Manifeste modifié pendant le contrôle")
    body = {
        "files": inventory(PACKAGE),
        "config": digest(config.read_bytes()),
        "manifest": digest(content),
    }
    save_new(output, encode(signed(private, PURPOSE, body)))
    return {"ok": True, "files": len(body["files"]), "seal": str(output)}


def verify(
    seal_path: Path, public: Path, config: Path, manifest: Path, vault: Path, *, full: bool = True
) -> str:
    body = checked(
        public.read_text(encoding="ascii").strip(), PURPOSE, json.loads(seal_path.read_bytes())
    )
    if body.get("files") != inventory(PACKAGE):
        raise ManifestError("Le moteur diffère du scellé")
    if body.get("config") != digest(config.read_bytes()):
        raise ManifestError("Configuration non conforme au scellé")
    expected = digest(manifest.read_bytes())
    if expected != body.get("manifest"):
        raise ManifestError("Manifeste non conforme au scellé")
    if full:
        ensure_vault(SelfHealer(vault, manifest, expected_digest=expected))
    return expected


def enforced(config: Path, manifest: Path, vault: Path, *, full: bool = True) -> str | None:
    seal_path, public = os.getenv(SEAL_ENV), os.getenv(PUBLIC_ENV)
    if seal_path is None and public is None:
        return None
    if not seal_path or not public:
        raise ManifestError("Le scellé et la clé publique sont tous deux requis")
    try:
        return verify(Path(seal_path), Path(public), config, manifest, vault, full=full)
    except (ValueError, OSError, RecursionError) as exc:
        raise ManifestError(f"Vérification du scellé impossible : {exc}") from exc


def snapshot(
    seal_path: Path, public: Path, config: Path, manifest: Path, vault: Path, destination: Path
) -> dict[str, Any]:
    """Copie hors ligne des objets référencés, revérifiés avant publication."""
    pinned = verify(seal_path, public, config, manifest, vault)
    if (
        destination.exists()
        or destination.is_symlink()
        or destination.resolve().is_relative_to(vault.resolve())
    ):
        raise ValueError("Indiquez une nouvelle destination hors du coffre")
    destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    try:
        with tempfile.TemporaryDirectory(dir=destination) as folder:
            root = Path(folder)
            for path, name in [
                (manifest, "baseline.json"),
                (config, "config.yaml"),
                (seal_path, "seal.json"),
            ]:
                shutil.copyfile(path, root / name)
            healer = SelfHealer(vault, root / "baseline.json", expected_digest=pinned)
            hashes = {entry.sha256 for entry in healer._entries.values()}
            for value in hashes:
                path = Path("vault") / value[:2] / value
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(vault / value[:2] / value, root / path)
            if (
                verify(
                    root / "seal.json",
                    public,
                    root / "config.yaml",
                    root / "baseline.json",
                    root / "vault",
                )
                != pinned
            ):
                raise ManifestError("Scellé modifié pendant la copie")
            root.rename(destination / "snapshot")
    except Exception:
        if not any(destination.iterdir()):
            destination.rmdir()
        raise
    return {"ok": True, "snapshot": str(destination / "snapshot"), "objects": len(hashes)}
