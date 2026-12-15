"""Rapports HTTPS et export vers des collecteurs approuvés par l'opérateur."""

from __future__ import annotations

import hmac
import json
import time
from contextlib import closing
from typing import Any
from urllib.parse import urlsplit

import requests

from .dfir import utc
from .fleet import Fleet, valid_node
from .trust import digest, encode


def endpoint(url: str) -> str:
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.query
        or parsed.fragment
        or any(c.isspace() or c == "\\" for c in url)
    ):
        raise ValueError("URL HTTPS requise, sans identifiants, paramètres ni fragment")
    return url.rstrip("/")


def post(
    url: str, headers: dict[str, str], body: bytes, ca: str | None = None, *, json_ack: bool = True
) -> dict[str, Any]:
    try:
        with requests.Session() as session:
            session.trust_env = False
            with session.post(
                endpoint(url),
                headers={"Content-Type": "application/json", **headers},
                data=body,
                timeout=(4, 10),
                allow_redirects=False,
                verify=ca or True,
                stream=True,
            ) as response:
                if not 200 <= response.status_code < 300:
                    raise ValueError(f"Envoi refusé (HTTP {response.status_code})")
                if not json_ack:
                    return {}
                # iter_content traduit aussi les coupures après les en-têtes HTTP
                # en erreurs de transport requests. Ne valider aucun préfixe isolé.
                content = bytearray()
                for block in response.iter_content(4096):
                    content.extend(block)
                    if len(content) > 16384:
                        raise ValueError("Accusé de réception trop volumineux")
                data = json.loads(content)
                if not isinstance(data, dict):
                    raise ValueError("Accusé de réception invalide")
                return data
    except (requests.RequestException, OSError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Échec du transport ou de la réponse du collecteur") from exc


def submit(
    url: str, node: str, token: str, data: dict[str, Any], ca: str | None = None
) -> dict[str, Any]:
    valid_node(node)
    if len(token) < 40:
        raise ValueError("BIOCYBE_AGENT_TOKEN absent ou trop court")
    result = post(
        f"{endpoint(url)}/v1/agents/{node}/report",
        {"Authorization": "Bearer " + token},
        encode(data),
        ca,
    )
    if type(result.get("accepted")) is not int:
        raise ValueError("Réponse du serveur invalide")
    return {"accepted": result["accepted"]}


def ecs(row: dict[str, Any], tenant: str | None = None) -> dict[str, Any]:
    identity = [row["node"], row["event_id"]]
    if tenant:
        identity.insert(0, tenant)
    key = digest(encode(identity))
    return {
        **({"organization": {"id": tenant}} if tenant else {}),
        "@timestamp": utc(row["occurred"]),
        "event": {"id": key, "kind": "alert", "module": "biocybe", "action": row["kind"]},
        "agent": {"id": row["node"], "type": "biocybe"},
        "biocybe": {"level": row["level"], "reference": row["event_id"]},
        "threat": {"technique": {"id": row["techniques"]}},
    }


def batch(
    fleet: Fleet, destination: str, limit: int, after: int | None = None
) -> list[dict[str, Any]]:
    if not 1 <= limit <= 500 or (after is not None and after < 0):
        raise ValueError("Pagination incorrecte")
    with closing(fleet.connect()) as db:
        if after is None:
            pos = db.execute(
                "SELECT position FROM deliveries WHERE destination=?", (destination,)
            ).fetchone()
            after = pos[0] if pos else 0
        rows = db.execute("SELECT * FROM alerts WHERE seq>? ORDER BY seq LIMIT ?", (after, limit))
        return [{**dict(r), "techniques": json.loads(r["techniques"])} for r in rows]


def forward(
    fleet: Fleet, target: str, url: str, secret: str, limit: int = 100, ca: str | None = None
) -> dict[str, Any]:
    if target not in ("splunk", "soar") or not secret or (target == "soar" and len(secret) < 32):
        raise ValueError("Vérifiez la cible et son secret")
    url = endpoint(url)
    destination = digest(encode([target, url]))
    sent = 0
    for row in batch(fleet, destination, limit):
        event = ecs(row, fleet.tenant)
        key = event["event"]["id"]
        if target == "splunk":
            body = encode(
                {
                    "time": row["occurred"],
                    "host": row["node"],
                    "sourcetype": "biocybe:alert",
                    "event": event,
                }
            )
            ack = post(url, {"Authorization": "Splunk " + secret, "Idempotency-Key": key}, body, ca)
            if type(ack.get("code")) is not int or ack["code"] != 0:
                raise ValueError("Accusé HEC invalide")
        else:
            body = encode(event)
            stamp = str(int(time.time()))
            signature = hmac.digest(secret.encode(), stamp.encode() + b"." + body, "sha256").hex()
            post(
                url,
                {"Idempotency-Key": key, "X-BioCybe-Time": stamp, "X-BioCybe-Signature": signature},
                body,
                ca,
                json_ack=False,
            )
        with closing(fleet.connect()) as db, db:
            db.execute(
                """INSERT INTO deliveries VALUES (?,?) ON CONFLICT(destination)
                        DO UPDATE SET position=max(position,excluded.position)""",
                (destination, row["seq"]),
            )
        sent += 1
    return {"sent": sent, "target": target}
