"""Partage authentifié entre pairs explicitement approuvés. Transport par fichiers."""

from __future__ import annotations

import json
import re
import secrets
import time
from pathlib import Path
from typing import Any

from ..memory import VERDICT_MALICIOUS, ImmuneMemory
from ..nanocells.profile import read_regular
from .trust import NODE, checked, digest, encode, save_new, signed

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
    body = _read(node, trust, bundle, int(time.time()))
    peer, hashes = body["origin"], body["hashes"]
    count = memory.import_peer_hashes(peer, body["nonce"], body["issued"], hashes, int(time.time()))
    return {
        "origin": peer,
        "imported": count,
        "preserved": len(hashes) - count,
        "verdict": VERDICT_MALICIOUS,
    }


def _read(node: str, trust: dict, bundle: Path, now: int) -> dict[str, Any]:
    raw = read_regular(bundle.absolute(), 1_000_000)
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
    return body


def sync(memory: ImmuneMemory, node: str, registry: Path, inbox: Path) -> dict:
    """Instantanés signés par clé distincte. Un lot rejeté retire ses avis du bilan."""
    trust = json.loads(read_regular(registry.absolute(), 65536))
    if not NODE.fullmatch(node) or not isinstance(trust, dict) or len(trust) > 32:
        raise ValueError("Identité ou registre invalide (maximum 32 pairs)")
    now = int(time.time())
    snapshots = {}
    owners: dict[str, str] = {}
    errors = []
    for peer, public in trust.items():
        if (
            not NODE.fullmatch(peer)
            or peer == node
            or not isinstance(public, str)
            or not re.fullmatch("[a-f0-9]{64}", public)
            or public in owners
        ):
            raise ValueError("Un nom et une clé distincte par pair sont requis")
        owners[public] = peer
        try:
            body = _read(node, trust, inbox / (peer + ".json"), now)
            if body["origin"] != peer:
                raise ValueError("Origine incorrecte")
            snapshots[public] = (body["issued"], digest(encode(body)), body["hashes"])
        except (OSError, ValueError, TypeError, RuntimeError):
            errors.append(peer)
    result = memory.sync_opinions(snapshots, now)
    errors.extend(owners[key] for key in result["rejected"])
    return {
        "ok": not errors,
        "active_peers": len(trust) - len(errors),
        "corroborated": result["corroborated"],
        "unavailable": sorted(errors),
    }
