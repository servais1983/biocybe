"""Paquets de détection déclaratifs, approbation par deux rôles et retrait."""

from __future__ import annotations

from contextlib import closing

from ..inflammation.thymus import evaluate, rule_id, thresholds, valid_pair
from . import case
from .decisions import DAY, DOMAIN, fields, fingerprint, integer, read, require, token, verify
from .dfir import Journal
from .trust import checked, digest, encode, signed


def scope(policy):
    return {k: policy.scope[k] for k in ("tenant", "cohort")}


def registry(policy):
    cfg = fields(
        policy.body["vaccination"],
        "catalog bulletin publisher origins minimum withdrawal_min analyst lead",
    )
    require(token(cfg["analyst"]) != token(cfg["lead"]), "Séparer les personnes")
    integer(cfg["minimum"], 1)
    integer(cfg["withdrawal_min"], 1)
    require(isinstance(cfg["origins"], dict) and 1 <= len(cfg["origins"]) <= 256)
    for node in cfg["origins"]:
        token(node)
    keys = [policy.issuer, *policy.keys.values(), cfg["publisher"], *cfg["origins"].values()]
    require(
        len(set(map(fingerprint, keys))) == len(keys), "Clé de publication ou d'origine partagée"
    )
    return cfg


def attest(policy, origin, rule, directory, public, journal, events, private, *, fleet=None):
    """Le contrôleur indépendant vérifie les deux sources originales avant de signer."""
    cfg = registry(policy)
    require(public.read_text(encoding="ascii").strip() == cfg["origins"][origin])
    if fleet is not None:
        require(fleet.tenant == policy.scope["tenant"])
        with closing(fleet.connect()) as db:
            require(
                db.execute("SELECT 1 FROM agents WHERE node=? AND revoked=0", (origin,)).fetchone(),
                "Origine révoquée ou inconnue",
            )
    result = case.verify(directory, public, journal, events=events, policy=policy)
    require(result["events_checked"] and result["journal_checked"] and not result["gaps_detected"])
    require(result["tenant"] in (None, policy.scope["tenant"]))
    data = Journal(journal)
    require(data.sha256 == result["journal_sha256"])
    ids = set()
    for entry in data.rows[result["incident"]]:
        require(str(entry["host"]).removeprefix("host:") == origin, "Hôte différent de l'origine")
        for signal in entry["signals"]:
            detail = signal.get("details", {})
            if (
                signal.get("observe_only") is True
                and signal["source"] == "nano." + rule["role"]
                and detail.get("observed_sha256") == rule["sha256"]
                and detail.get("state") == rule["state"]
            ):
                ids.add(token(signal["signal_id"]))
    require(ids, "Le dossier ne contient pas la dérive annoncée")
    manifest = read(directory / "manifest.json", 65536)
    body = checked(cfg["origins"][origin], case.PURPOSE, manifest)
    require(all(result.get(k) == v for k, v in body.items()))
    proof = dict(
        scope=scope(policy),
        origin=origin,
        rule=rule_id(rule),
        manifest=manifest,
        signal=sorted(ids)[0],
        journal=result["journal_sha256"],
        events=result["events_sha256"],
    )
    return signed(private, DOMAIN + "evidence", proof)


def validate_package(policy, packet, now):
    require(len(encode(packet)) <= 65536, "Paquet trop volumineux")
    fields(packet, "body analyst lead")
    body = fields(
        packet["body"], "scope origin issued expires serial withdrawal rule evidence quality"
    )
    cfg = registry(policy)
    require(body["scope"] == scope(policy))
    target = digest(encode(body))
    for role in ("analyst", "lead"):
        auth = policy.check(role, "approve." + role, packet[role])
        require(
            auth == dict(scope=scope(policy), person=cfg[role], package=target),
            "Approbation inadéquate",
        )
    issued = integer(body["issued"], 1, now + 60)
    expires = integer(body["expires"], issued + 1, issued + 7 * DAY)
    require(now < expires, "Règle périmée")
    integer(body["serial"], 1)
    integer(body["withdrawal"], 1)
    origin = token(body["origin"])
    require(origin in cfg["origins"])
    rid = rule_id(body["rule"])
    proof = fields(
        policy.check("audit", "evidence", body["evidence"]),
        "scope origin rule manifest signal journal events",
    )
    dfir = checked(cfg["origins"][origin], case.PURPOSE, proof["manifest"])
    require(dfir["tenant"] in (None, policy.scope["tenant"]) and dfir["gaps_detected"] is False)
    require(dfir["journal_sha256"] == proof["journal"] and dfir["events_sha256"] == proof["events"])
    for k in ("journal", "events"):
        fingerprint(proof[k])
    token(proof["signal"])
    require(proof["scope"] == scope(policy) and proof["origin"] == origin and proof["rule"] == rid)
    quality = fields(policy.check("lab", "quality", body["quality"]), "scope rule windows")
    require(quality["scope"] == scope(policy) and quality["rule"] == rid)
    require(isinstance(quality["windows"], list) and len(quality["windows"]) == 2)
    limits = thresholds({})
    history = [evaluate(w, limits, issued) for w in quality["windows"]]
    require(valid_pair(history, "good", now, limits), "Validation indépendante insuffisante")
    return body


def approve(policy, body, role, key):
    require(role in ("analyst", "lead"))
    request = dict(scope=scope(policy), person=registry(policy)[role], package=digest(encode(body)))
    approval = signed(key, DOMAIN + "approve." + role, request)
    policy.check(role, "approve." + role, approval)
    return approval


def inspect_catalog(policy, envelope, now):
    cfg = registry(policy)
    body = fields(verify(cfg["publisher"], "catalog", envelope), "scope seq issued packets")
    require(body["scope"] == scope(policy))
    integer(body["seq"], cfg["minimum"])
    integer(body["issued"], now - 7 * DAY, now + 60)
    require(isinstance(body["packets"], list) and len(body["packets"]) <= 500)
    seen = set()
    for packet in body["packets"]:
        item = validate_package(policy, packet, now)
        name = item["rule"]["id"]
        require(
            name not in seen and item["serial"] <= body["seq"] and item["issued"] <= body["issued"]
        )
        seen.add(name)
    return body


def publish(policy, body, key, now, fleet=None):
    envelope = signed(key, DOMAIN + "catalog", body)
    require(len(encode(envelope)) <= 4 * 1024 * 1024)
    inspect_catalog(policy, envelope, now)
    if fleet is not None:
        require(fleet.tenant == policy.scope["tenant"])
        with closing(fleet.connect()) as db:
            for p in body["packets"]:
                require(
                    db.execute(
                        "SELECT 1 FROM agents WHERE node=? AND revoked=0", (p["body"]["origin"],)
                    ).fetchone(),
                    "Origine révoquée",
                )
    return envelope


def withdrawals(policy, envelope, now):
    cfg = registry(policy)
    body = fields(
        policy.check("withdrawal", "withdraw", envelope), "scope seq issued rules origins keys"
    )
    require(body["scope"] == scope(policy))
    integer(body["seq"], cfg["withdrawal_min"])
    integer(body["issued"], now - 900, now + 60)
    for kind in ("rules", "origins", "keys"):
        require(isinstance(body[kind], list) and len(body[kind]) <= 4096)
        for v in body[kind]:
            if kind == "rules":
                fields(v, "id revision")
                token(v["id"])
                integer(v["revision"], 1)
            elif kind == "origins":
                token(v)
            else:
                fingerprint(v)
    return body
