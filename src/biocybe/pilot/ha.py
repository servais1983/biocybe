"""Deux collecteurs indépendants et un seul journal de décisions modifiable."""

from __future__ import annotations

import json
import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests

from . import forward, soc
from .fleet import Fleet, local_report, valid_node
from .relay import Relay
from .trust import encode


def _tenant(url: str) -> str | None:
    path = urlsplit(forward.endpoint(url)).path
    if not path:
        return None
    if not re.fullmatch("/t/[a-z][a-z0-9-]{0,30}", path):
        raise ValueError("Adresse de parc incorrecte")
    return path[3:]


def _pair(url: str, secondary: str, token: str, backup: str) -> str | None:
    first, second = urlsplit(url), urlsplit(secondary)
    tenant = _tenant(url)
    if (
        tenant != _tenant(secondary)
        or (first.hostname, first.port or 443) == (second.hostname, second.port or 443)
        or min(len(token), len(backup)) < 40
        or token == backup
    ):
        raise ValueError("Deux serveurs et deux jetons distincts du même parc sont requis")
    return tenant


def mirror(
    journal: Path,
    heartbeat: Path,
    outbox: Path,
    node: str,
    url: str,
    secondary: str,
    token: str,
    backup: str,
    *,
    ca: str | None = None,
    secondary_ca: str | None = None,
    batches: int = 16,
    secret: str | None = None,
    context: bool = False,
    link_activity: bool = False,
) -> dict[str, Any]:
    _pair(url, secondary, token, backup)
    valid_node(node)
    if not 1 <= batches <= 100 or (secret is not None and len(secret) < 32):
        raise ValueError("Limite de lots ou clé de rapprochement incorrecte")
    if outbox.is_symlink() or journal.is_symlink():
        raise ValueError("Chemin indirect")
    outbox.mkdir(parents=True, mode=0o700, exist_ok=True)
    # La santé est datée du cycle courant. Seul le relais transporte les transitions.
    try:
        report = local_report(journal, heartbeat)
        report["alerts"] = []
    except (
        ValueError,
        TypeError,
        KeyError,
        OSError,
        AttributeError,
        RecursionError,
        OverflowError,
    ):
        report = None

    def send(name: str, base: str, bearer: str, trust: str | None) -> dict[str, Any]:
        result: dict[str, Any] = {
            "status": "unavailable",
            "pending": None,
            "history": False,
            "health": False,
        }
        queue: Relay | None = None
        try:
            queue = Relay(outbox / (name + ".sqlite"), journal, node, base)
            try:
                result.update(queue.stage(secret, context=context, link_activity=link_activity))
            except (OSError, ValueError, sqlite3.Error):
                result["status"] = "stage_failed"
            result["pending"] = queue.depth()
            result.update(queue.flush(bearer, trust, batches))
            result["history"] = True
        except (ValueError, sqlite3.Error, OSError):
            if queue is None:
                return {**result, "ok": False}
            # Certains lots peuvent déjà être acquittés quand le transport tombe.
            try:
                result["pending"] = queue.depth()
            except (OSError, ValueError, sqlite3.Error):
                result["pending"] = None
        if report is not None:
            try:
                forward.submit(base, node, bearer, report, trust)
                result["health"] = True
            except ValueError:
                pass
        result["ok"] = (
            result["history"]
            and result["health"]
            and not result["pending"]
            and result["status"] == "caught_up"
        )
        return result

    with ThreadPoolExecutor(max_workers=2) as pool:
        a = pool.submit(send, "primary", url, token, ca)
        b = pool.submit(send, "secondary", secondary, backup, secondary_ca)
        destinations = {"primary": a.result(), "secondary": b.result()}
    active = next((k for k, v in destinations.items() if v["ok"]), None)
    return {"ok": all(v["ok"] for v in destinations.values()), "active": active, **destinations}


def watch(
    url: str,
    secondary: str,
    token: str,
    backup: str,
    *,
    ca: str | None = None,
    secondary_ca: str | None = None,
    node: str | None = None,
    incident: str | None = None,
    state: str = "",
    offset: int = 0,
) -> dict[str, Any]:
    """Bascule de lecture uniquement sur panne réseau ou erreur serveur."""
    tenant = _pair(url, secondary, token, backup)
    if tenant is None:
        raise ValueError("Un parc nommé est requis pour la lecture SOC")
    if node is not None or incident is not None:
        soc.key(node, incident)
    for name, base, bearer, trust in (
        ("primary", url, token, ca),
        ("secondary", secondary, backup, secondary_ca),
    ):
        try:
            with requests.Session() as session:
                session.trust_env = False
                with session.get(
                    forward.endpoint(base) + "/v1/investigations",
                    headers={"Authorization": "Bearer " + bearer},
                    verify=trust or True,
                    params={
                        "node": node,
                        "incident": incident,
                        "state": state,
                        "offset": str(offset),
                    },
                    timeout=(4, 10),
                    allow_redirects=False,
                    stream=True,
                ) as response:
                    if 500 <= response.status_code < 600:
                        continue
                    if response.status_code != 200:
                        raise ValueError(f"Lecture refusée (HTTP {response.status_code})")
                    content = bytearray()
                    for block in response.iter_content(16384):
                        content.extend(block)
                        if len(content) > 1024 * 1024:
                            raise ValueError("Réponse trop grande")
                    result = json.loads(content)
                    if (
                        not isinstance(result, dict)
                        or result.get("tenant") != tenant
                        or not isinstance(result.get("cases"), list)
                        or result.get("replica") != (name == "secondary")
                    ):
                        raise ValueError("Réponse de parc incorrecte")
                    return {"active": name, "result": result}
        except requests.exceptions.SSLError as exc:
            raise ValueError("Échec du contrôle TLS") from exc
        except (
            requests.Timeout,
            requests.ConnectionError,
            requests.exceptions.ChunkedEncodingError,
        ):
            continue
        except (OSError, requests.RequestException, RecursionError) as exc:
            raise ValueError("Lecture SOC impossible") from exc
    raise ValueError("Les deux serveurs sont indisponibles")


def sync_reviews(
    fleet: Fleet, url: str, token: str, ca: str | None = None, batches: int = 16
) -> dict[str, Any]:
    if (
        not fleet.tenant
        or _tenant(url) != fleet.tenant
        or len(token) < 40
        or not 1 <= batches <= 100
    ):
        raise ValueError("Client, destination, jeton ou limite invalide")

    def send(rows: list[dict]) -> dict[str, Any]:
        return forward.post(
            forward.endpoint(url) + "/v1/replica/reviews",
            {"Authorization": "Bearer " + token},
            encode({"tenant": fleet.tenant, "entries": rows}),
            ca,
        )

    ack = send([])
    if type(ack.get("seq")) is not int or not 0 <= ack["seq"] < 2**63:
        raise ValueError("Position de réplication incorrecte")
    with closing(fleet.connect()) as db:
        if soc.head(db, ack["seq"]) != ack:
            raise soc.Conflict("Le secours a divergé")
        sent = 0
        for _ in range(batches):
            rows = [
                dict(r)
                for r in db.execute(
                    "SELECT * FROM reviews WHERE seq>? ORDER BY seq LIMIT ?",
                    (ack["seq"], soc.CHUNK),
                )
            ]
            if not rows:
                break
            ack = send(rows)
            if ack != {"seq": rows[-1]["seq"], "hash": rows[-1]["hash"]}:
                raise soc.Conflict("Acquittement de réplication incorrect")
            sent += len(rows)
        remaining = soc.head(db)["seq"] - ack["seq"]
        return {"ok": remaining == 0, "sent": sent, "pending": remaining, "seq": ack["seq"]}
