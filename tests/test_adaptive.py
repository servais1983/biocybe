"""Parcours défensif du pilote sur données et connexions locales jetables."""

from __future__ import annotations

import json
import time
from contextlib import closing
from types import SimpleNamespace

import pytest
import yaml

from biocybe.cli import main
from biocybe.inflammation import IncidentStore, InflammationEngine
from biocybe.memory import ImmuneMemory
from biocybe.nanocells import behavior, profile, service
from biocybe.pilot import dfir, exchange, fleet, guard, recovery, trust
from biocybe.regeneration import SelfHealer


@pytest.fixture
def lab(tmp_path):
    root = tmp_path.resolve()
    target = root / "app.conf"
    target.write_bytes(b"mode=pilot")
    public = trust.generate(root / "issuer")["public"]
    key = root / "issuer/private.key"
    profile.prepare([target], [], None, root / "draft")
    metadata = profile.approve(root / "draft", key, root / "signed")
    options = {**metadata, "publisher": public, "enabled": True}
    config = root / "config.yml"
    config.write_text(yaml.safe_dump({"nanocells": options}), encoding="utf-8")
    vault, manifest = root / "vault", root / "baseline"
    SelfHealer(vault, manifest, audit_fn=lambda *a, **k: None).baseline([target])
    guard.seal(key, root / "seal", config, manifest, vault)
    return SimpleNamespace(
        root=root,
        target=target,
        options=options,
        key=key,
        public=root / "issuer/public.hex",
        config=config,
        transaction=root / "transaction",
        vault=vault,
        manifest=manifest,
        args=(
            target,
            root / "transaction",
            root / "seal",
            root / "issuer/public.hex",
            config,
            manifest,
            vault,
        ),
    )


def test_disabled_and_invalid_config():
    assert behavior.configured({}, 5) is None
    with pytest.raises(ValueError):
        behavior.configured({"behavior": {"enabled": 1}}, 5)


def test_behavior_persistent_bounded_robust(tmp_path):
    path = tmp_path / "db"
    model = behavior.Behavior(path, "alpha", 5)
    normal = (100, 30, 50)
    for _ in range(10):
        assert not model.observe(normal, learn=False)
    assert model.samples == 0
    for _ in range(behavior.CAPACITY + 1):
        assert not model.observe(normal, learn=True)
    assert model.samples == behavior.CAPACITY
    model = behavior.Behavior(path, "alpha", 5)
    peak = (130, 60, 1600)
    assert not model.observe(peak, learn=True)
    assert not model.observe(peak, learn=True)
    assert {f["metric"] for f in model.observe(peak, learn=True)} == set(behavior.FLOORS)
    assert not model.observe(normal, learn=True)
    assert not model.observe(peak, learn=True)
    with pytest.raises(ValueError):
        behavior.Behavior(path, "beta", 5).observe(normal, learn=True)


def test_behavior_sampling_gap_reset_and_noisy_values(monkeypatch, tmp_path):
    m = behavior.Behavior(tmp_path / "db", "alpha", 5)
    counters = SimpleNamespace(bytes_sent=0)
    monkeypatch.setattr(behavior.psutil, "net_io_counters", lambda: counters)
    monkeypatch.setattr(behavior.psutil, "pids", lambda: [1])
    monkeypatch.setattr(behavior.psutil, "virtual_memory", lambda: SimpleNamespace(percent=30))
    for i in range(31):
        assert not m.sample(i * 60, learn=True)
    assert m.samples == 30
    for i in range(31, 34):
        counters.bytes_sent += 2048 * 1024 * 60
        result = m.sample(i * 60, learn=True)
    assert result[0]["metric"] == "sent_kib_s" and m.samples == 30
    assert m.sample(33 * 60 + 2, learn=True) == result
    assert not m.sample(36 * 60, learn=True)
    counters.bytes_sent = 0
    assert not m.sample(37 * 60, learn=True)


def test_behavior_in_engine_without_response(lab, monkeypatch):
    pytest.importorskip("biocybe_nanocells")
    engine = InflammationEngine(store=IncidentStore(lab.root / "log"))
    monitor = service.NanoService(
        {**lab.options, "behavior": {"enabled": True, "db": str(lab.root / "stats")}}, engine
    )
    facts = [{"metric": "processes", "value": 70, "threshold": 50, "samples": 40, "median": 30}]
    monkeypatch.setattr(monitor.behavior, "sample", lambda now, learn: facts)
    assert not monitor.inspect()
    (signal,) = monitor.poll()
    assert signal.observe_only and signal.kind == "behavior_surge" and not monitor.poll()
    (incident,) = engine.open_incidents()
    assert incident.observe_only and engine.host_level == 0
    report = dfir.Journal(lab.root / "log").timeline(incident.incident_id)
    (event,) = [e for e in report["events"] if e["type"] == "signal"]
    assert event["nano"]["behavior"] == facts[0]
    dfir.html_report(report, lab.root / "page.html")
    assert "Processus 70" in (lab.root / "page.html").read_text(encoding="utf8")
    monkeypatch.setattr(monitor.behavior, "sample", lambda *a, **kw: 1 / 0)
    lab.target.write_bytes(b"changed")
    assert monitor.poll()[0].kind == "integrity_change" and monitor.snapshot()["errors"] == 1


def snapshots(root, sha, now):
    keys = {}
    for peer in ("a", "b"):
        keys[peer] = trust.generate(root / peer)["public"]
        body = {"issued": now, "origin": peer, "hashes": [sha], "nonce": "1" * 32}
        (root / (peer + ".json")).write_bytes(
            trust.encode(trust.signed(root / peer / "private.key", exchange.PURPOSE, body))
        )
    (root / "peers").write_bytes(trust.encode(keys))
    return keys


def test_collective_lifecycle_and_provenance(tmp_path):
    root = tmp_path.resolve()
    now = int(time.time())
    sha = "a" * 64
    keys = snapshots(root, sha, now)
    registry = root / "peers"
    with closing(ImmuneMemory(root / "db")) as m:
        for _ in range(2):
            assert exchange.sync(m, "here", registry, root) == {
                "active_peers": 2,
                "corroborated": 1,
                "ok": True,
                "unavailable": [],
            }
        assert m.peer_count(sha, now) == 2 and not m.peer_count(sha, now + 86401)
        assert not m.recall(sha, "sha256")
        registry.write_bytes(trust.encode({"b": keys["a"], "a": keys["a"]}))
        with pytest.raises(ValueError):
            exchange.sync(m, "here", registry, root)
        registry.write_bytes(trust.encode({"b": keys["b"]}))
        assert exchange.sync(m, "here", registry, root)["ok"] and m.peer_count(sha, now) == 1
        (root / "b.json").write_bytes(b"{}")
        assert exchange.sync(m, "here", registry, root)["unavailable"] == ["b"]
        assert not m.peer_count(sha, now)
        body = {"issued": now - 20, "origin": "b", "hashes": [sha], "nonce": "2" * 32}
        (root / "b.json").write_bytes(
            trust.encode(trust.signed(root / "b/private.key", exchange.PURPOSE, body))
        )
        assert exchange.sync(m, "here", registry, root)["unavailable"] == ["b"]
        assert not m.peer_count(sha, now)


def test_collective_nano_observe_only_and_local_priority(lab):
    pytest.importorskip("biocybe_nanocells")
    sha = trust.digest(b"changed")
    snapshots(lab.root, sha, int(time.time()))
    path = lab.root / "memory"
    assert (
        main(
            [
                "exchange",
                "sync",
                "--node",
                "here",
                "--db",
                str(path),
                "--registry",
                str(lab.root / "peers"),
                str(lab.root),
            ]
        )
        == 0
    )
    with closing(ImmuneMemory(path)) as m:
        monitor = service.NanoService(lab.options, InflammationEngine(), memory=m)
        lab.target.write_bytes(b"changed")
        (sig,) = monitor.poll()
        assert (
            sig.details["memory"] == "peer_corroborated" and sig.weight == 50 and sig.observe_only
        )
        m.remember(sha, indicator_type="sha256", verdict="benign")
        m.set_disposition(sha, "sha256", "confirmed_benign")
        (sig,) = monitor.inspect()
        monitor._recall(sig)
        assert sig.details["memory"] == "confirmed_benign"
        assert not monitor.poll()


def test_restore_cli_reversible_approval(lab, capsys):
    lab.target.write_bytes(b"modified")
    args = [
        str(lab.target),
        "--transaction",
        str(lab.transaction),
        "--public",
        str(lab.public),
        "--manifest",
        str(lab.manifest),
        "--vault",
        str(lab.vault),
        "--seal",
        str(lab.root / "seal"),
    ]

    def execute(action, *extra):
        return main(["-c", str(lab.config), "guard", action, *args, *extra])

    assert execute("plan") == 0
    approval = json.loads(capsys.readouterr().out)["approval"]
    assert lab.target.read_bytes() == b"modified"
    assert (
        execute("restore", "--approve", "no") == 2 and not (lab.transaction / "before.bin").exists()
    )
    assert execute("restore", "--approve", approval) == 0
    receipt = json.loads(capsys.readouterr().out)["rollback_approval"]
    assert lab.target.read_bytes() == b"mode=pilot"
    assert execute("audit", "--receipt", approval) == 2
    assert execute("audit", "--receipt", receipt) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "restored"
    assert execute("rollback", "--approve", approval) == 2
    assert execute("rollback", "--approve", receipt) == 0
    capsys.readouterr()
    assert execute("audit", "--receipt", receipt) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "reverted" and not result["reference_matches"]
    assert lab.target.read_bytes() == b"modified"
    assert execute("restore", "--approve", approval) == 2


@pytest.mark.parametrize(
    "bad", ["target", "config", "vault", "plan", "expired", "manifest", "profile", "seal", "linked"]
)
def test_restore_must_fail_closed(lab, monkeypatch, bad):
    lab.target.write_bytes(b"modified")
    approval = recovery.run("plan", *lab.args)["approval"]
    if bad == "expired":
        now = time.time()
        monkeypatch.setattr(time, "time", lambda: now + 1000)
    elif bad == "linked":
        (lab.root / "other").hardlink_to(lab.target)
    else:
        paths = {
            "target": lab.target,
            "config": lab.config,
            "plan": lab.transaction / "plan.json",
            "manifest": lab.manifest,
            "profile": lab.root / "signed",
            "seal": lab.root / "seal",
            "vault": next(lab.vault.glob("*/*")),
        }
        paths[bad].write_bytes(b"{}")
    before = lab.target.read_bytes()
    with pytest.raises((ValueError, KeyError)):
        recovery.run("restore", *lab.args, approval)
    assert lab.target.read_bytes() == before


@pytest.mark.parametrize("bad", ["target", "before.bin", "restored.json", "plan.json"])
def test_rollback_integrity(lab, bad):
    lab.target.write_bytes(b"modified")
    approval = recovery.run("plan", *lab.args)["approval"]
    receipt = recovery.run("restore", *lab.args, approval)["rollback_approval"]
    (lab.target if bad == "target" else lab.transaction / bad).write_bytes(b"{}")
    before = lab.target.read_bytes()
    with pytest.raises((ValueError, KeyError)):
        recovery.run("rollback", *lab.args, receipt)
    assert lab.target.read_bytes() == before


def incident(lab):
    log = lab.root / "journal"
    engine = InflammationEngine(store=IncidentStore(log))
    sig = service._signal(
        "integrity_change",
        "integrity",
        50,
        ("file:secret",),
        "hidden",
        state="modified",
        observed_sha256="b" * 64,
        path="/private/file",
    )
    inc = engine.ingest(sig)
    return log, inc.incident_id


def test_correlations_cli_api_and_signed_case(lab, capsys):
    log, ident = incident(lab)
    registry = fleet.Fleet(lab.root / "fleet")
    heartbeat = lab.root / "hb"
    assert "sightings" not in fleet.local_report(log, heartbeat)
    with pytest.raises(ValueError):
        fleet.local_report(log, heartbeat, correlation_key="bad")
    report = fleet.local_report(log, heartbeat, correlation_key="c" * 32)
    assert all(v not in json.dumps(report) for v in ("b" * 64, "private", "secret", "hidden"))
    tag = report["sightings"][0]["tag"]
    other = fleet.local_report(log, heartbeat, correlation_key="d" * 32)
    assert tag != other["sightings"][0]["tag"]
    for node in ("one", "two", "three"):
        registry.ingest(node, registry.enroll(node), other if node == "three" else report)
    assert main(["fleet", "correlate", "--db", str(registry.path)]) == 0
    links = json.loads(capsys.readouterr().out)
    (match,) = links["matches"]
    assert match["hosts"] == 2 and match["basis"] == "file" and tag not in json.dumps(links)
    assert not fleet.correlate(registry, minimum=3)["matches"]
    assert not fleet.correlate(registry, as_of=report["observed"] + 901)["matches"]
    key = trust.generate(lab.root / "dfir")
    dest = lab.root / "case"
    assert (
        main(
            [
                "dfir",
                "case",
                ident,
                "--journal",
                str(log),
                "--private",
                str(lab.root / "dfir/private.key"),
                "--out",
                str(dest),
                "--node",
                "one",
                "--fleet-db",
                str(registry.path),
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "dfir",
                "verify",
                str(dest),
                "--public",
                str(lab.root / "dfir/public.hex"),
                "--journal",
                str(log),
            ]
        )
        == 0
    )
    result = json.loads((dest / "timeline.json").read_bytes())
    assert result["fleet"]["matches"] == [match] and "private" not in str(result)
    page = (dest / "report.html").read_text(encoding="utf-8")
    assert "Même contenu" in page and "two" in page and tag not in page
    assert key["public"] not in page
    registry.revoke("two")
    assert not fleet.correlate(registry)["matches"]


def test_correlations_per_host_and_technique(lab):
    registry = fleet.Fleet(lab.root / "fleet")
    log, _ = incident(lab)
    data = fleet.local_report(log, lab.root / "hb")
    alert = data["alerts"][0]
    alert["techniques"] = ["T1486", "T1486"]
    data["alerts"].append({**alert, "id": "second"})
    registry.ingest("one", registry.enroll("one"), data)
    assert not fleet.correlate(registry)["matches"]
    registry.ingest("two", registry.enroll("two"), data)
    (match,) = fleet.correlate(registry)["matches"]
    assert match["criterion"] == "integrity_change/T1486" and len(match["evidence"]) == 2
    with pytest.raises(ValueError):
        fleet.correlate(registry, window=0)


def test_authenticated_correlation_view(lab):
    pytest.importorskip("flask")
    registry = fleet.Fleet(lab.root / "fleet")
    log, _ = incident(lab)
    data = fleet.local_report(log, lab.root / "hb", correlation_key="f" * 32)
    client = fleet.create_app(registry, "s" * 45).test_client()
    for node in ("one", "two"):
        token = registry.enroll(node)
        assert (
            client.post(
                "/v1/agents/" + node + "/report",
                json=data,
                headers={"Authorization": "Bearer " + token},
            ).status_code
            == 200
        )
    assert (
        client.get("/v1/correlations", headers={"Authorization": "Bearer " + token}).status_code
        == 401
    )
    headers = {"Authorization": "Bearer " + "s" * 45}
    assert client.get("/v1/correlations", headers=headers).json["matches"][0]["hosts"] == 2
    assert client.get("/v1/correlations?minimum=1", headers=headers).status_code == 400
    assert "Même contenu" in client.get("/", headers=headers).get_data(as_text=True)


@pytest.mark.parametrize("bad", [None, [{}], [{}] * 65, [{"id": "id", "time": 1, "tag": "x" * 64}]])
def test_bad_observations_are_atomic(lab, bad):
    registry = fleet.Fleet(lab.root / "fleet")
    log, _ = incident(lab)
    data = fleet.local_report(log, lab.root / "hb")
    with pytest.raises(ValueError):
        registry.ingest("agent", registry.enroll("agent"), {**data, "sightings": bad})
    assert not registry.events()


@pytest.mark.parametrize(
    "bad", ["report.html", "timeline.json", "manifest.json", "new", "journal", "key"]
)
def test_case_tamper_and_gaps(lab, bad):
    from biocybe.pilot import case

    log, ident = incident(lab)
    with log.open("ab") as stream:
        stream.write(b"{broken\n")
    dest = lab.root / "case"
    assert case.build(log, ident, dest, lab.key)["gaps_detected"]
    assert case.verify(dest, lab.public, log)["journal_checked"]
    with pytest.raises(FileExistsError):
        case.build(log, ident, dest, lab.key)
    if bad == "journal":
        log.write_bytes(b"")
    elif bad == "key":
        trust.generate(lab.root / "other")
        lab.public = lab.root / "other/public.hex"
    else:
        (dest / bad).write_bytes(b"{}")
    with pytest.raises(ValueError):
        case.verify(dest, lab.public, log)


def test_pilot_report_and_analyst_verdict(lab, capsys):
    from biocybe.inflammation import FeedbackStore, feedback_path_for
    from biocybe.nanocells.measurement import Meter, report

    log, ident = incident(lab)
    path = lab.root / "meter.db"
    with pytest.raises(ValueError):
        report(path, log)
    meter = Meter(path)
    meter.record(123, 1)
    assert not path.exists()
    meter.start -= 61
    meter.record(1.2, 2)
    assert report(path, log)["unreviewed"] == 1
    FeedbackStore(feedback_path_for(log)).mark(ident, "false_positive", analyst="test")
    assert main(["nano", "pilot-report", "--db", str(path), "--journal", str(log)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["samples"] == 1 and data["sampled_scan_ms_p95"] == 1.2 and data["rss_bytes_p95"] > 0
    assert data["false_positive"] == 1 and not data["unreviewed"] and data["recorded_errors"] == 2
    assert "test" not in str(data) and "secret" not in str(data)
