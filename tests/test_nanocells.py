"""Profils signés, réponse passive et intégration des observations locales."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml

from biocybe import cli
from biocybe.inflammation import (
    DangerSignal,
    IncidentStore,
    InflammationConfig,
    InflammationEngine,
)
from biocybe.metrics_daemon import DaemonMetricsServer
from biocybe.nanocells import profile, service
from biocybe.pilot import dfir, fleet, trust


@pytest.fixture
def prepared(tmp_path):
    root = tmp_path.resolve()
    target, decoy = root / "example", root / "decoy.txt"
    target.write_bytes(b"baseline")
    draft, output = root / "draft.json", root / "signed.json"
    publisher = trust.generate(root / "issuer")["public"]
    profile.prepare([target], [decoy], None, draft)
    manifest = profile.approve(draft, root / "issuer/private.key", output)
    return {**manifest, "publisher": publisher, "enabled": True}, target, decoy


def test_signature_hash_and_domain_are_independent(prepared):
    config, target, _ = prepared
    body = profile.load(config)
    assert body["files"][0]["sha256"] == trust.digest(target.read_bytes())
    path = Path(config["profile"])
    envelope = json.loads(path.read_bytes())
    envelope["body"]["files"][0]["role"] = "decoy"
    path.write_bytes(trust.encode(envelope))
    with pytest.raises(ValueError, match="approuvée"):
        profile.load(config)
    config["sha256"] = trust.digest(path.read_bytes())
    with pytest.raises(ValueError, match="Signature"):
        profile.load(config)
    path.write_bytes(
        trust.encode(trust.signed(target.parent / "issuer/private.key", "biocybe.engine", body))
    )
    config["sha256"] = trust.digest(path.read_bytes())
    with pytest.raises(ValueError, match="Domaine"):
        profile.load(config)


def test_refuses_existing_decoy_and_duplicate_paths(tmp_path):
    root = tmp_path.resolve()
    target = root / "untouched"
    target.write_text("before")
    out = root / "new.json"
    with pytest.raises(ValueError):
        profile.prepare([], [root / "first", target], None, out)
    assert not (root / "first").exists()
    with pytest.raises(ValueError):
        profile.prepare([target], [target], None, out)
    with pytest.raises(ValueError):
        profile.prepare([], [], None, out)
    with pytest.raises(ValueError):
        profile.read_regular(target, 1)
    assert not out.exists() and target.read_text() == "before"


def test_reference_reopens_the_file_after_each_replacement(tmp_path):
    root = tmp_path.resolve()
    path = root / "witness"
    ref = profile.ReferenceFile(path)
    with pytest.raises(FileNotFoundError):
        ref.read()
    for data in (b"", b"first", b"other", bytes(range(256)) * 300):
        replacement = root / "new"
        replacement.write_bytes(data)
        replacement.replace(path)
        assert ref.read() == data
    with path.open("wb") as stream:
        stream.truncate(profile.MAX_FILE + 1)
    with pytest.raises(ValueError):
        ref.read()


@pytest.mark.skipif(os.name != "posix", reason="Liens POSIX")
def test_reference_rechecks_all_links_after_a_healthy_cycle(tmp_path):
    root = tmp_path.resolve()
    parent = root / "watched"
    path = parent / "nested" / "file"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"ok")
    ref = profile.ReferenceFile(path)
    assert ref.read() == b"ok"
    moved = parent.rename(root / "moved")
    parent.symlink_to(moved, target_is_directory=True)
    with pytest.raises(ValueError):
        ref.read()
    parent.unlink()
    moved.rename(parent)
    second = root / "other"
    second.hardlink_to(path)
    with pytest.raises(ValueError):
        ref.read()
    path.unlink()
    path.symlink_to(second)
    with pytest.raises(ValueError):
        ref.read()


def test_short_read_never_yields_a_partial_fingerprint(tmp_path, monkeypatch):
    target = tmp_path.resolve() / "data"
    target.write_bytes(b"complete")
    ref = profile.ReferenceFile(target)
    with monkeypatch.context() as m:
        m.setattr(os, "read", lambda fd, size: b"part")
        with pytest.raises(ValueError, match="Modification"):
            ref.read()
    assert ref.read() == b"complete"


@pytest.mark.parametrize(
    "bad_path", ["relative", "../other", "/tmp/../other", "//host/share", "/file\n"]
)
def test_profile_rejects_nonlocal_or_ambiguous_path(bad_path):
    with pytest.raises(ValueError):
        profile.validate(
            {"files": [{"role": "decoy", "sha256": "0" * 64, "path": bad_path}], "advisories": []}
        )


def test_optional_or_invalid_profile(tmp_path):
    assert service.configured({}, None) is None
    assert service.configured({"nanocells": {"enabled": False}}, None) is None
    with pytest.raises(ValueError):
        service.configured({"nanocells": {"enabled": "false"}}, None)
    with pytest.raises(ValueError, match="inflammatoire"):
        service.configured({"nanocells": {"enabled": True}}, None)
    with pytest.raises(ValueError, match="Intervalle"):
        service.NanoService({"interval": False}, InflammationEngine())
    assert cli.main(["-c", str(tmp_path / "absent"), "nano", "check"]) == 2
    assert cli.main(["nano", "self-test", "--cycles", "0"]) == 2


def test_precursor_cannot_enable_nk_after_truncation_or_merge(tmp_path, monkeypatch):
    nk = Mock()
    monkeypatch.setattr(cli, "_build_nk_cell_from_config", lambda c: nk)
    engine = cli._build_inflammation_from_config(
        {
            "inflammation": {
                "store_path": str(tmp_path / "events"),
                "nk_on_systemic": True,
                "max_signals_per_incident": 1,
            }
        },
        None,
    )
    earlier = engine.ingest(DangerSignal("first", "a", 50, ("pid:4",), host_factor=0))
    assert (
        engine.ingest(
            DangerSignal(
                "nano", "nano.integrity", 30, ("file:b",), observe_only=True, host_factor=0
            )
        )
        is None
    )
    other = engine.ingest(DangerSignal("second", "b", 50, ("file:b",), host_factor=0))
    assert other.observe_only and other.signals[0].kind == "second"
    engine.config.max_signals_per_incident = 10
    merged = engine.ingest(DangerSignal("linked", "c", 85, ("pid:4", "file:b"), host_factor=0))
    assert merged is earlier and merged.observe_only and len(merged.kinds) >= 2
    assert merged.severity == "systemic" and engine.host_level == 0
    nk.evaluate.assert_not_called()
    nk.respond.assert_not_called()


@pytest.mark.parametrize(
    ("duration", "cap", "times", "expected"),
    [(10, 2, [1, 2, 3], 2), (10, 10, [1, 10, 11], 1), (0, 10, [1, 2], 0)],
)
def test_focus_is_time_and_count_bounded_without_callbacks(
    tmp_path, duration, cap, times, expected
):
    now = [100.0]
    path = tmp_path / "journal.jsonl"
    engine = InflammationEngine(
        InflammationConfig(focus_seconds=duration, focus_max_updates=cap),
        clock=lambda: now[0],
        store=IncidentStore(path),
    )
    cb = Mock()
    engine.subscribe(cb)
    incident = engine.ingest(
        DangerSignal("decoy_tamper", "nano.decoy", 70, ("file:a",), observe_only=True)
    )
    for delta in times:
        now[0] = 100.0 + delta
        engine.ingest(DangerSignal("extra", "source", 1, ("file:a",)))
    assert cb.call_count == 1
    assert len(path.read_bytes().splitlines()) == expected + 1
    assert engine.snapshot()["focus_updates"] == expected
    assert engine.snapshot()["focus_active"] == 0
    assert dfir.Journal(path).timeline(incident.incident_id)["signals"] == expected + 1


def test_isolated_native_exercise(capsys):
    pytest.importorskip("biocybe_nanocells")
    assert cli.main(["nano", "self-test"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert all(payload["checks"].values()) and payload["metrics"]["emitted"] == 3


def test_native_cli_rearm_and_symlink(prepared, capsys):
    pytest.importorskip("biocybe_nanocells")
    config, target, decoy = prepared
    settings = target.parent / "nano.yaml"
    settings.write_text(yaml.safe_dump({"nanocells": config}), encoding="utf-8")
    args = ["-c", str(settings), "nano", "check"]
    assert cli.main(args) == 0
    engine = InflammationEngine()
    monitor = service.configured({"nanocells": config}, engine)
    initial = decoy.read_bytes()
    decoy.unlink()
    assert cli.main(args) == 1
    assert monitor.poll()[0].details["state"] == "missing"
    assert monitor.poll() == []
    decoy.write_bytes(initial)
    assert monitor.poll() == []
    decoy.unlink()
    assert monitor.poll()[0].kind == "decoy_tamper"
    if os.name != "nt":
        decoy.symlink_to(target)
        event = monitor.poll()[0]
        assert event.kind == "reference_unavailable" and event.details["observed_sha256"] is None
    assert target.read_bytes() == b"baseline"
    assert "baseline" not in capsys.readouterr().out


def test_selective_process_and_network_context(prepared, monkeypatch):
    pytest.importorskip("biocybe_nanocells")
    config, target, decoy = prepared
    path = os.path.normcase(str(target))
    unrelated = os.path.normcase(str(decoy))
    processes = Mock(return_value=[(34, path), (35, unrelated)])
    connections = Mock(return_value=(123.0, ["::1", "192.0.2.1"]))
    monkeypatch.setattr(service, "_processes", processes)
    monkeypatch.setattr(service, "_process_sample", connections)
    engine = InflammationEngine()
    monitor = service.NanoService(config, engine)
    assert monitor.poll() == []
    processes.assert_not_called()
    target.write_bytes(b"change")
    signals = monitor.poll()
    assert [s.kind for s in signals] == [
        "integrity_change",
        "process_path_drift",
        "drift_connection",
    ]
    connections.assert_called_once_with(34, path)
    assert signals[1].details["parent_signal_id"] == signals[0].signal_id
    assert signals[-1].details == {
        "pid": 34,
        "connections": 1,
        "process_created_at": 123.0,
        "parent_signal_id": signals[1].signal_id,
    }
    incident = engine.open_incidents()[0]
    assert incident.observe_only and incident.pids == []
    assert "192.0.2.1" not in json.dumps(incident.to_dict())
    assert monitor.poll() == []
    connections.return_value = (123.0, None)
    assert monitor.poll() == [] and monitor.snapshot()["errors"] == 1


def test_process_sample_checks_instance_and_path_on_both_sides(monkeypatch):
    path = os.path.normcase(os.path.abspath("example"))
    proc = Mock()
    proc.create_time.return_value = 120.0
    proc.exe.return_value = path
    proc.net_connections.return_value = []
    after = Mock()
    after.create_time.return_value = 121.0
    after.exe.return_value = path
    monkeypatch.setattr(service.psutil, "Process", Mock(side_effect=[proc, after] * 4))
    assert service._process_sample(34, path) is None
    after.create_time.return_value = 120.0
    after.exe.return_value = path + ".new"
    assert service._process_sample(34, path) is None
    after.exe.return_value = path
    assert service._process_sample(34, path) == (120.0, [])
    proc.net_connections.side_effect = service.psutil.AccessDenied(34)
    assert service._process_sample(34, path) == (120.0, None)


def test_delayed_connection_pid_reuse_and_new_content(prepared, monkeypatch):
    pytest.importorskip("biocybe_nanocells")
    config, target, _ = prepared
    path = os.path.normcase(str(target))
    monkeypatch.setattr(service, "_processes", lambda: [(34, path), (35, path)])
    samples = {34: (120.0, []), 35: (111.0, [])}
    monkeypatch.setattr(service, "_process_sample", lambda pid, path: samples[pid])
    journal = target.parent / "evidence.jsonl"
    engine = InflammationEngine(InflammationConfig(focus_seconds=60), store=IncidentStore(journal))
    monitor = service.NanoService(config, engine)
    target.write_bytes(b"change")
    file, first, second = monitor.poll()
    samples[34] = (120.0, ["192.0.2.1"])
    (net,) = monitor.poll()
    assert net.details["parent_signal_id"] == first.signal_id != second.signal_id
    assert not monitor.poll()
    samples[34] = (121.0, ["192.0.2.1"])
    new, net = monitor.poll()
    assert net.details["parent_signal_id"] == new.signal_id != first.signal_id
    assert new.details["parent_signal_id"] == file.signal_id
    target.write_bytes(b"second change")
    changed, proc, net, other = monitor.poll()
    assert (
        proc.details["parent_signal_id"] == other.details["parent_signal_id"] == changed.signal_id
    )
    assert net.details["parent_signal_id"] == proc.signal_id != new.signal_id
    assert not monitor.poll()
    (incident,) = engine.open_incidents()
    assert incident.observe_only
    report = dfir.Journal(journal).timeline(incident.incident_id)
    assert len(report["activity"]["chains"]) == 3
    assert [changed.signal_id, proc.signal_id, net.signal_id] in report["activity"]["chains"]
    assert all(value not in str(report) for value in (path, "192.0.2.1", "process_created_at"))


def test_signed_inventory_exact_versions_and_cache(tmp_path, monkeypatch):
    pytest.importorskip("biocybe_nanocells")
    root = tmp_path.resolve()
    public = trust.generate(root / "keys")["public"]
    rules, draft, out = root / "rules.json", root / "draft", root / "profile"
    rule = {"package": "Demo_project", "id": "LAB-01", "version": "1.0", "fixed": "1.1"}
    rules.write_bytes(trust.encode([rule, {**rule, "version": "1.00"}]))
    profile.prepare([], [], rules, draft)
    config = profile.approve(draft, root / "keys/private.key", out)
    inventory = Mock(return_value=[("demo-project", "1.0")])
    monkeypatch.setattr(service, "_inventory", inventory)
    monitor = service.NanoService({**config, "publisher": public}, InflammationEngine())
    assert [s.details for s in monitor.poll()] == [rule]
    assert not monitor.poll() and inventory.call_count == 1
    inventory.return_value = [("demo-project", "1.1")]
    assert monitor._packages(time.monotonic() + 301) == []
    with pytest.raises(ValueError):
        profile.validate({"files": [], "advisories": [rule, rule]})


def test_real_worker_journal_fleet_and_metrics(prepared):
    pytest.importorskip("biocybe_nanocells")
    config, target, decoy = prepared
    path = target.parent / "events"
    engine = InflammationEngine(store=IncidentStore(path))
    monitor = service.NanoService({**config, "interval": 1}, engine)
    decoy.write_bytes(b"confidential detail")
    monitor.start()
    try:
        until = time.monotonic() + 5
        while not monitor.snapshot()["scans"] and time.monotonic() < until:
            time.sleep(0.02)
    finally:
        monitor.stop()
    assert not monitor._thread.is_alive()
    summary = fleet.local_report(path, target.parent / "heartbeat")
    assert summary["alerts"][0]["kind"] == "decoy_tamper"
    assert str(decoy) not in json.dumps(summary)
    assert "confidential detail" not in path.read_text(encoding="utf-8")
    prom = DaemonMetricsServer(nano_fn=monitor.snapshot)
    readings = {m.name: m.samples[0].value for m in prom.build_collector().collect()}
    assert readings["biocybe_nano_active"] == 1 and readings["biocybe_nano_emitted"] == 1


def test_replacement_during_drift_rechecks_memory_and_vault(prepared):
    pytest.importorskip("biocybe_nanocells")
    from contextlib import closing

    from biocybe.memory import DISPOSITION_CONFIRMED_MALICIOUS, VERDICT_MALICIOUS, ImmuneMemory
    from biocybe.regeneration import SelfHealer

    config, target, _ = prepared
    root = target.parent
    engine = InflammationEngine(store=IncidentStore(root / "incidents"))
    healer = SelfHealer(root / "vault", root / "manifest.json", audit_fn=lambda *a, **k: None)
    healer.baseline([target])
    malicious = trust.digest(b"second observation")
    with closing(ImmuneMemory(root / "memory.sqlite")) as memory:
        memory.remember(malicious, indicator_type="sha256", verdict=VERDICT_MALICIOUS)
        memory.set_disposition(malicious, "sha256", DISPOSITION_CONFIRMED_MALICIOUS)
        monitor = service.configured({"nanocells": config}, engine, memory=memory, healer=healer)
        target.write_bytes(b"first observation")
        (first,) = monitor.poll()
        assert first.details["recovery"] == "verified"
        assert first.weight == 50 and "memory" not in first.details
        assert monitor.poll() == []
        # The second version arrives without a return to the approved digest.
        target.write_bytes(b"second observation")
        (second,) = monitor.poll()
        assert second.details["memory"] == "confirmed_malicious" and second.weight == 95
        assert second.details["observed_sha256"] == malicious
        assert second.details["recovery"] == "verified"
        assert not monitor.poll()
        assert memory.stats()["total"] == 1
        assert memory.recall(malicious, "sha256").times_seen == 1
    (incident,) = engine.open_incidents()
    assert incident.observe_only and incident.severity == "systemic"
    assert target.read_bytes() == b"second observation"


def test_peer_is_not_a_local_verdict(prepared):
    pytest.importorskip("biocybe_nanocells")
    from contextlib import closing

    from biocybe.memory import DISPOSITION_CONFIRMED_BENIGN, ImmuneMemory
    from biocybe.pilot import exchange

    config, target, _ = prepared
    root = target.parent
    sha = trust.digest(b"test data")
    now = int(time.time())
    registry = root / "registry.json"
    registry.write_bytes(trust.encode({"trusted": config["publisher"]}))
    bundle = root / "bundle.json"
    bundle.write_bytes(
        trust.encode(
            trust.signed(
                root / "issuer/private.key",
                exchange.PURPOSE,
                {"origin": "trusted", "issued": now, "nonce": "a" * 32, "hashes": [sha]},
            )
        )
    )
    with closing(ImmuneMemory(root / "local.sqlite")) as memory:
        assert exchange.receive(memory, "recipient", registry, bundle)["imported"] == 1
        target.write_bytes(b"test data")
        for expected in ("peer_unreviewed", "confirmed_benign"):
            engine = InflammationEngine()
            monitor = service.NanoService(config, engine, memory=memory)
            (signal,) = monitor.poll()
            assert signal.details["memory"] == expected
            assert signal.weight == 50 and engine.open_incidents()[0].severity == "local"
            assert signal.observe_only and not monitor.poll()
            memory.set_disposition(sha, "sha256", DISPOSITION_CONFIRMED_BENIGN)


def test_vault_checks_are_read_only_and_fail_closed(prepared):
    from biocybe.regeneration import ManifestError, SelfHealer

    _, target, decoy = prepared
    vault, manifest = target.parent / "vault", target.parent / "manifest.json"
    healer = SelfHealer(vault, manifest, audit_fn=lambda *a, **k: None)
    healer.baseline([target])
    pinned = SelfHealer(vault, manifest, expected_digest=trust.digest(manifest.read_bytes()))
    expected = trust.digest(target.read_bytes())
    target.unlink()
    assert pinned.recovery_status(str(target), expected) == "verified"
    assert pinned.recovery_status(str(decoy), expected) == "absent"
    assert pinned.recovery_status(str(target), "0" * 64) == "mismatch"
    copy = vault / expected[:2] / expected
    copy.write_bytes(b"damaged!")
    assert pinned.recovery_status(str(target), expected) == "invalid"
    copy.unlink()
    assert pinned.recovery_status(str(target), expected) == "invalid"
    manifest.write_bytes(b"{}")
    with pytest.raises(ManifestError):
        pinned.recovery_status(str(target), expected)
    assert not target.exists()


def test_html_exercise_readable_and_does_not_replace(tmp_path, capsys):
    pytest.importorskip("biocybe_nanocells")
    out = tmp_path / "demo.html"
    args = ["nano", "self-test", "--html", str(out)]
    assert cli.main(args) == 0
    data = json.loads(capsys.readouterr().out)
    assert all(data["checks"][k] for k in ("memory", "recovery", "observation", "dfir"))
    html = out.read_text(encoding="utf-8")
    assert "Exercice Nano" in html and "Copie du coffre vérifiée" in html
    assert "Empreinte malveillante confirmée localement" in html and "Fichier absent" in html
    assert not any(s in html for s in ("mode=changed", "service.conf", "temoin.txt"))
    assert cli.main(args) == 2
    assert out.read_text(encoding="utf-8") == html


def test_outgoing_alerts_and_dfir_filter_local_details(tmp_path, monkeypatch):
    notices = Mock()
    monkeypatch.setattr("biocybe.audit.audit", lambda *a, **k: None)
    path = tmp_path / "events"
    engine = cli._build_inflammation_from_config(
        {"inflammation": {"store_path": str(path)}}, notices
    )
    signal = DangerSignal(
        "decoy_tamper",
        "nano.decoy",
        75,
        ("file:secret-filename",),
        summary="secret-summary",
        observe_only=True,
        details={
            "memory": "peer_unreviewed",
            "state": "<secret-value>",
            "path": "secret-path",
            "recovery": ["verified"],
            "decoy_corroborated": "not-a-bool",
        },
    )
    incident = engine.ingest(signal)
    notice = notices.notify.call_args.args[0]
    assert "secret" not in notice.message + json.dumps(notice.payload)
    timeline = dfir.Journal(path).timeline(incident.incident_id)
    assert "secret" not in json.dumps(timeline)
    (event,) = [e for e in timeline["events"] if e["type"] == "signal"]
    assert event["nano"] == {"observe_only": True, "memory": "peer_unreviewed"}
    assert "secret-filename" in path.read_text(encoding="utf-8")


def test_local_confirmation_after_change_is_seen_once(prepared):
    pytest.importorskip("biocybe_nanocells")
    from contextlib import closing

    from biocybe.memory import DISPOSITION_CONFIRMED_MALICIOUS, VERDICT_SUSPICIOUS, ImmuneMemory

    config, target, _ = prepared
    target.write_bytes(b"modified")
    sha = trust.digest(target.read_bytes())
    with closing(ImmuneMemory(target.parent / "memory.sqlite")) as memory:
        monitor = service.NanoService(config, InflammationEngine(), memory=memory)
        memory.remember(sha, indicator_type="sha256", verdict=VERDICT_SUSPICIOUS)
        assert monitor.poll()[0].weight == 50
        assert not monitor.poll()
        memory.set_disposition(sha, "sha256", DISPOSITION_CONFIRMED_MALICIOUS)
        (signal,) = monitor.poll()
        assert signal.weight == 95 and signal.observe_only
        assert monitor.poll() == []


def test_persistent_drift_stays_visible_without_renewing_focus(prepared):
    pytest.importorskip("biocybe_nanocells")
    config, target, _ = prepared
    now = [100.0]
    engine = InflammationEngine(
        InflammationConfig(focus_seconds=3, half_life_seconds=1), clock=lambda: now[0]
    )
    monitor = service.NanoService({**config, "interval": 2}, engine)
    target.write_bytes(b"drift")
    monitor.poll()
    for _ in range(10):
        now[0] += 2
        assert not monitor.poll()
        assert engine.tick() == []
    assert engine.snapshot()["focus_active"] == 0 and engine.snapshot()["signals_received"] == 1
    assert engine.open_incidents()[0].current_level < engine.config.resolve_threshold
    target.write_bytes(b"baseline")
    assert monitor.poll() == [] and monitor.snapshot()["active"] == 0
    now[0] += 6
    assert len(engine.tick()) == 1


def test_configure_checks_issuer_and_separates_pilot(prepared, capsys):
    config, target, _ = prepared
    root = target.parent
    trust.generate(root / "second")
    out = root / "pilot.yaml"
    args = ["nano", "configure", config["profile"], "--out", str(out), "--public"]
    assert cli.main([*args, str(root / "second/public.hex")]) == 2
    assert not out.exists()
    assert cli.main([*args, str(root / "issuer/public.hex")]) == 0
    data = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert profile.load(data["nanocells"]) == profile.load(config)
    assert not data["cells"]["autoload"] and not data["inflammation"]["nk_on_systemic"]
    assert data["inflammation"]["store_path"] == "db/nano/incidents.jsonl"
    assert json.loads(capsys.readouterr().out)["observe_only"] is True
    assert cli.main([*args, str(root / "issuer/public.hex")]) == 2
