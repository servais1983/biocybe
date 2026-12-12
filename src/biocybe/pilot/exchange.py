"""Partage authentifié entre pairs explicitement approuvés. Transport par fichiers."""

from __future__ import annotations

import json
import re
import secrets
import time
from pathlib import Path
from typing import Any

from ..memory import VERDICT_MALICIOUS, ImmuneMemory
from .trust import NODE, checked, encode, save_new, signed

PURPOSE = "biocybe.peer.iocs"
LIMIT = 10000


def publish(memory: ImmuneMemory, node: str, key: Path, destination: Path) -> dict[str, Any]:
    if not NODE.fullmatch(node):
        raise ValueError("Identifiant de pair invalide")
    hashes = sorted(
        {
            r.indicator
            for r in memory.iter_shareable()
            if r.indicator_type == "sha256"
            and r.is_confirmed_malicious
            and not (r.source or "").startswith("peer:")
            and re.fullmatch("[a-f0-9]{64}", r.indicator)
        }
    )
    if len(hashes) > LIMIT:
        raise ValueError("Trop d'empreintes pour un lot")
    body = {
        "origin": node,
        "issued": int(time.time()),
        "nonce": secrets.token_hex(16),
        "hashes": hashes,
    }
    save_new(destination, encode(signed(key, PURPOSE, body)))
    return {"published": len(hashes), "origin": node}


def receive(memory: ImmuneMemory, node: str, registry: Path, bundle: Path) -> dict[str, Any]:
    """Clés publiques épinglées par nom, validité 24 h, déduplication transactionnelle."""
    if not NODE.fullmatch(node):
        raise ValueError("Identifiant local invalide")
    trust = json.loads(registry.read_bytes())
    with bundle.open("rb") as stream:
        raw = stream.read(1_000_001)
    if len(raw) > 1_000_000:
        raise ValueError("Lot trop volumineux")
    envelope = json.loads(raw)
    if not isinstance(envelope, dict) or not isinstance(envelope.get("body"), dict):
        raise ValueError("Enveloppe invalide")
    peer = envelope["body"].get("origin")
    if (
        not isinstance(peer, str)
        or not NODE.fullmatch(peer)
        or peer == node
        or not isinstance(trust, dict)
        or peer not in trust
    ):
        raise ValueError("Pair inconnu ou boucle")
    body = checked(trust[peer], PURPOSE, envelope)
    now = int(time.time())
    issued = body.get("issued")
    if type(issued) is not int or not now - 86400 <= issued <= now + 60:
        raise ValueError("Lot périmé ou daté dans le futur")
    hashes = body.get("hashes")
    nonce = body.get("nonce")
    if (
        not isinstance(nonce, str)
        or not re.fullmatch("[a-f0-9]{32}", nonce)
        or not isinstance(hashes, list)
        or len(hashes) > LIMIT
        or not all(isinstance(h, str) and re.fullmatch("[a-f0-9]{64}", h) for h in hashes)
        or len(set(hashes)) != len(hashes)
    ):
        raise ValueError("Contenu du lot invalide")
    count = memory.import_peer_hashes(peer, nonce, issued, hashes, now)
    return {
        "origin": peer,
        "imported": count,
        "preserved": len(hashes) - count,
        "verdict": VERDICT_MALICIOUS,
    }
