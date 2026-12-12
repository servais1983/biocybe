"""Signatures de l'éditeur et des pairs, avec clés Ed25519 distinctes."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

NODE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encode(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode()


def save_new(path: Path, data: bytes) -> None:
    """Ne remplace jamais une clé ou une pièce existante."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def generate(directory: Path) -> dict[str, str]:
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    key = Ed25519PrivateKey.generate()
    save_new(directory / "private.key", key.private_bytes_raw())
    public = key.public_key().public_bytes_raw().hex()
    save_new(directory / "public.hex", (public + "\n").encode())
    return {"public": public}


def signed(private: Path, purpose: str, body: dict[str, Any]) -> dict[str, Any]:
    key = Ed25519PrivateKey.from_private_bytes(private.read_bytes())
    payload = {"purpose": purpose, "version": 1, "body": body}
    return {**payload, "signature": key.sign(encode(payload)).hex()}


def checked(public: str, purpose: str, envelope: Any) -> dict[str, Any]:
    """Valide le domaine, la version et les octets signés avant utilisation."""
    if not isinstance(envelope, dict) or set(envelope) != {
        "purpose",
        "version",
        "body",
        "signature",
    }:
        raise ValueError("Enveloppe non reconnue")
    payload = envelope.copy()
    signature = payload.pop("signature")
    body = payload["body"]
    if payload["purpose"] != purpose or payload["version"] != 1 or not isinstance(body, dict):
        raise ValueError("Domaine ou version de signature incorrect")
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
        key.verify(bytes.fromhex(signature), encode(payload))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise ValueError("Signature Ed25519 invalide") from exc
    return body
