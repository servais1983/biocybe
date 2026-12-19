"""A, B, C et clone témoin sous profils Nano indépendants, sur fichiers jetables."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from biocybe.inflammation import IncidentStore, InflammationEngine
from biocybe.inflammation.thymus import rule_id
from biocybe.nanocells import profile
from biocybe.nanocells.service import NanoService
from biocybe.pilot import case, vaccination
from biocybe.pilot.decisions import DAY, require
from biocybe.pilot.dfir import utc
from biocybe.pilot.trust import encode, generate, save_new

if __package__:
    from .defense_lab import GOOD, Lab, results
else:
    from defense_lab import GOOD, Lab, results

RULE = GOOD


def endpoint(root):
    root.mkdir(exist_ok=True, parents=True)
    key = generate(root / "profile_key")
    save_new(root / "witness", b"normal")
    profile.prepare([root / "witness"], [], None, root / "draft")
    cfg = profile.approve(root / "draft", root / "profile_key/private.key", root / "profile")
    cfg["publisher"] = key["public"]
    return cfg


def source(root):
    cfg = endpoint(root)
    journal = root / "journal"
    engine = InflammationEngine(host="A", store=IncidentStore(journal))
    sensor = NanoService(cfg, engine)
    (root / "witness").write_bytes(b"fixture")
    signals = sensor.poll()
    require(len(signals) == 1 and "memory" not in signals[0].details)
    sig = signals[0]
    # Le fichier est réellement observé. Seul le contexte processus est rejoué.
    from biocybe.inflammation import DangerSignal

    engine.ingest_nano(
        [
            DangerSignal(
                "process_path_drift",
                "nano.sentinel",
                45,
                (sig.entities[0],),
                observe_only=True,
                host_factor=0,
                details=dict(
                    pid=100, process_created_at=sig.timestamp - 1, parent_signal_id=sig.signal_id
                ),
            )
        ]
    )
    events = root / "events"
    save_new(
        events,
        encode(
            {
                "@timestamp": utc(sig.timestamp - 1),
                "host": {"name": "A", "os": {"type": "linux"}},
                "event": {"category": "process", "type": "start"},
                "process": {"pid": 100, "entity_id": "lab"},
            }
        ),
    )
    origin = generate(root / "origin")
    pub = generate(root / "publisher")
    case.build(
        journal,
        engine.open_incidents()[0].incident_id,
        root / "case",
        root / "origin/private.key",
        events=events,
    )
    vc = dict(
        catalog=str(root / "catalog"),
        bulletin=str(root / "bulletin"),
        publisher=pub["public"],
        origins={"A": origin["public"]},
        minimum=1,
        withdrawal_min=1,
        analyst="anne",
        lead="leo",
    )
    lab = Lab(root / "admin", profile=cfg["sha256"], vaccination=vc)
    proof = vaccination.attest(
        lab.policy,
        "A",
        RULE,
        root / "case",
        root / "origin/public.hex",
        journal,
        events,
        lab.root / "audit/private.key",
    )
    scope = vaccination.scope(lab.policy)
    head = dict(scope=scope, seq=1, issued=lab.now)
    quality = lab.sign(
        "lab",
        "quality",
        dict(scope=scope, rule=rule_id(RULE), windows=[results(lab.now - DAY), results(lab.now)]),
    )
    body = dict(
        scope=scope,
        origin="A",
        issued=lab.now,
        expires=lab.now + DAY,
        serial=1,
        withdrawal=1,
        rule=RULE,
        evidence=proof,
        quality=quality,
    )
    packet = dict(body=body)
    for role in ("analyst", "lead"):
        packet[role] = vaccination.approve(lab.policy, body, role, lab.root / role / "private.key")
    catalog = vaccination.publish(
        lab.policy, dict(**head, packets=[packet]), root / "publisher/private.key", lab.now
    )
    withdraw = lab.sign("withdrawal", "withdraw", dict(**head, rules=[], origins=[], keys=[]))
    save_new(root / "catalog", encode(catalog))
    save_new(root / "bulletin", encode(withdraw))
    return lab, catalog, withdraw


def test_post(root, lab, name):
    cfg = endpoint(root)
    keys = {**lab.keys, "service": generate(root / "service")["public"]}
    local = Lab(
        root,
        node=name,
        rules=[],
        keys=keys,
        profile=cfg["sha256"],
        vaccination=lab.body["vaccination"] if name != "control" else {},
        signer=lab.root,
    )
    service = NanoService(dict(**cfg, defense=local.config), InflammationEngine(host=name))
    protection = service.defense
    require(protection is not None)
    if name == "B":
        require(not service.poll())
    (root / "witness").write_bytes(b"fixture")
    first = service.poll()
    require(len(first) == 1 and service.memory is None)
    while not protection.queue.empty():
        protection.handle(*protection.queue.get_nowait())
    require(not service.poll())
    records = protection.log.export()
    return [
        r["body"]["data"]
        for r in records
        if r["body"]["kind"] == "vaccine_match"
        and r["body"]["data"]["signal"] == first[0].signal_id
    ]


def run(root, rounds=20):
    lab, _, _ = source(root / "source")
    stats = {}
    for name in ("B", "C", "control"):
        groups = [test_post(root / f"{name}{i}", lab, name) for i in range(rounds)]
        require(all(len(g) == (0 if name == "control" else 1) for g in groups))
        stats[name] = sum(len(g) for g in groups)
    return dict(ok=True, trials=rounds, matches=stats)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root:
        print(json.dumps(run(Path(root).resolve())))
