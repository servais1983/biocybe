"""Non-régression des notifications, de la mesure et des pertes de collecte."""

import json
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from biocybe.cli import main
from biocybe.inflammation import IncidentStore, InflammationEngine
from biocybe.nanocells import benchmark, cycles, evaluation, notifications, profile, service
from biocybe.pilot import trust


@pytest.fixture
def observed(tmp_path):
    root = tmp_path.resolve()
    keys = trust.generate(root / "issuer")
    target = root / "witness"
    profile.prepare([], [target], None, root / "draft")
    options = profile.approve(root / "draft", root / "issuer/private.key", root / "signed")
    options.update(
        publisher=keys["public"], file_events=True, interval=60, cycle_log=str(root / "trace")
    )
    return options, target


def test_filter_ignores_reads_and_neighbors(tmp_path):
    path = str(tmp_path / "file")
    wake = threading.Event()
    changes = notifications.Changes([path], wake)
    try:
        for kind, name, directory in [
            ("opened", path, False),
            ("closed_no_write", path, False),
            ("modified", path + "2", False),
            ("modified", path, True),
        ]:
            changes.on_any_event(
                SimpleNamespace(event_type=kind, src_path=name, is_directory=directory)
            )
            assert not wake.is_set()
        for kind, src, dst in [
            ("created", path, ""),
            ("deleted", path, ""),
            ("modified", path, ""),
            ("moved", path, "old"),
            ("moved", "else", path),
        ]:
            changes.on_any_event(
                SimpleNamespace(event_type=kind, src_path=src, dest_path=dst, is_directory=False)
            )
            assert wake.is_set()
            wake.clear()
    finally:
        changes.stop()


def wait_until(check):
    deadline = time.monotonic() + 7
    while not check() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert check()


def test_event_rechecks_signed_profile_before_periodic_cycle(observed):
    pytest.importorskip("biocybe_nanocells")
    config, target = observed
    path = target.parent / "journal"
    monitor = service.NanoService(config, InflammationEngine(store=IncidentStore(path)))
    monitor.start()
    try:
        wait_until(lambda: monitor.snapshot()["scans"] > 0)
        assert monitor.snapshot()["events_active"]
        target.write_bytes(b"change")
        wait_until(lambda: monitor.snapshot()["emitted"] > 0)
        assert monitor.snapshot()["event_scans"] > 0
        assert target.read_bytes() == b"change"
    finally:
        monitor.stop()
    assert not monitor.snapshot()["events_active"]
    assert not monitor._thread.is_alive()
    assert json.loads(path.read_bytes().splitlines()[0])["incident"]["signals"][0]["observe_only"]
    raw = (target.parent / "trace").read_text(encoding="utf-8")
    assert str(target) not in raw and "decoy_tamper" in raw


@pytest.mark.parametrize("reason", ["unavailable", "stopped", "health_error"])
def test_periodic_fallback_invalidates_trace(observed, monkeypatch, reason):
    config, target = observed
    monkeypatch.setattr(service, "native", lambda: Mock())
    observer = Mock()
    monkeypatch.setattr(service, "Changes", lambda *a: observer)
    if reason == "unavailable":
        observer.start.side_effect = OSError()
    elif reason == "stopped":
        observer.healthy.return_value = False
    else:
        observer.healthy.side_effect = RuntimeError()
    monitor = service.NanoService(config, InflammationEngine())
    monitor.inspect = lambda: []
    monitor.start()
    try:
        wait_until(lambda: monitor.snapshot()["errors"] > 0 and monitor.snapshot()["scans"] > 0)
        assert not monitor.snapshot()["events_active"]
        assert monitor._thread.is_alive()
    finally:
        monitor.stop()
    observer.stop.assert_called_once()
    raw = (target.parent / "trace").read_bytes().splitlines()
    assert json.loads(raw[1])[3] is False


def test_trace_never_overwrites_or_stops_collection(observed, monkeypatch):
    config, target = observed
    config["file_events"] = False
    trace = target.parent / "trace"
    trace.write_bytes(b"previous")
    monkeypatch.setattr(service, "native", lambda: Mock())
    monitor = service.NanoService(config, InflammationEngine())
    monitor.inspect = lambda: []
    monitor.start()
    try:
        wait_until(lambda: monitor.snapshot()["scans"] > 0)
        assert monitor.snapshot()["trace_errors"] == 1
    finally:
        monitor.stop()
    assert trace.read_bytes() == b"previous"


def test_trace_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(cycles, "MAX_CYCLES", 1)
    log = cycles.CycleLog(tmp_path / "log", "host:test", "0" * 64, False)
    try:
        log.record([], True)
        with pytest.raises(ValueError):
            log.record([], True)
    finally:
        log.close()


@pytest.fixture
def session(tmp_path):
    root = tmp_path.resolve()
    journal, truth, trace = root / "journal", root / "truth", root / "trace"
    journal.write_bytes(b"")
    rows = [
        dict(id="control", start_ms=1000, end_ms=2000, positive=False),
        dict(id="changed", start_ms=2000, end_ms=3000, positive=True),
    ]
    truth.write_bytes(trust.encode(rows))
    return journal, truth, trace


def record(trace, times, *, failed=None):
    records = [{"v": 1, "profile": "a" * 64, "host": trust.digest(b"host:lab"), "events": True}]
    records.extend([i, t, t + 500, t != failed, []] for i, t in enumerate(times, 1))
    trace.write_bytes(b"".join(trust.encode(row) + b"\n" for row in records))


def test_scoring_without_and_with_cycles(session, capsys):
    journal, truth, trace = session
    legacy = evaluation.evaluate(journal, truth)
    assert not legacy["validated"] and legacy["coverage"]["status"] == "unverified"
    args = [
        "nano",
        "evaluate",
        "--journal",
        str(journal),
        "--truth",
        str(truth),
        "--cycles",
        str(trace),
    ]
    assert main(args) == 2
    record(trace, [500, 1500, 2500, 3500])
    assert main([*args, "--max-gap-ms", "1000"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["validated"] and data["tn"] == data["fn"] == 1
    assert data["coverage"]["status"] == "complete"
    record(trace, [500, 1500])
    assert main([*args, "--max-gap-ms", "1000"]) == 1
    score = json.loads(capsys.readouterr().out)
    assert not score["validated"] and score["tn"] == score["fn"] == 0
    assert score["false_positive_rate"] is score["recall"] is None
    assert score["failed_targets"] == ["coverage"]


@pytest.mark.parametrize(
    ("times", "failed", "reason"),
    [
        ([1100, 1500, 2100, 2500, 3000], None, "unbracketed"),
        ([999, 2000, 2700, 3100], None, "no_scan"),
        ([700, 1900, 2100, 2700, 3100], None, "collection_gap"),
        ([750, 1200, 1800, 2100, 2700, 3100], 1200, "sensor_error"),
    ],
)
def test_unobserved_windows_never_count_as_clean(session, times, failed, reason):
    journal, truth, trace = session
    record(trace, times, failed=failed)
    score = evaluation.evaluate(journal, truth, cycles=trace, max_gap_ms=1000)
    assert not score["ok"] and not score["validated"]
    assert score["coverage"]["unobserved"] == 1
    assert score["windows"][0]["reason"] == reason
    assert score["tn"] == 0 and score["fn"] == 1


@pytest.mark.parametrize(
    "fail",
    [
        "extra_signal",
        "truncated",
        "missing",
        "clock",
        "duplicate",
        "reversed",
        "bool",
        "header",
        "error_type",
    ],
)
def test_invalid_cycles_never_pass(session, fail):
    journal, truth, trace = session
    record(trace, [500, 1500, 2500, 3500])
    rows = [json.loads(line) for line in trace.read_bytes().splitlines()]
    if fail == "extra_signal":
        rows[1][4] = [["112233445566", "decoy_tamper"]]
    elif fail == "missing":
        rows.pop(1)
    elif fail == "clock":
        rows[2][2] += 110
    elif fail == "duplicate":
        rows[2][0] = 1
    elif fail == "reversed":
        rows[2][1] = 100
    elif fail == "bool":
        rows[1][0] = True
    elif fail == "header":
        rows[0]["events"] = "active"
    elif fail == "error_type":
        rows[1][3] = 1
    contents = b"".join(trust.encode(row) + b"\n" for row in rows)
    trace.write_bytes(contents[:-1] if fail == "truncated" else contents)
    with pytest.raises(ValueError):
        evaluation.evaluate(journal, truth, cycles=trace, max_gap_ms=1000)


def test_wrong_host_and_missing_signal(session):
    _journal, _truth, trace = session
    record(trace, [500, 1500, 2500, 3500])
    with pytest.raises(ValueError, match="hôte"):
        cycles.assess(trace, [], {"host:other"}, {}, None, 1000)
    with pytest.raises(ValueError, match="correspondent"):
        cycles.assess(trace, [], {"host:lab"}, {"a" * 12: "decoy_tamper"}, None, 1000)


def test_benchmark_precommits_schedule_and_checks_identity(session):
    journal, _truth, trace = session
    rows = benchmark._schedule(0, 4)
    assert [r["id"].split("-")[0] for r in rows if r["positive"]] == ["short"] * 3 + ["long"]
    signal = {
        "signal_id": "a" * 12,
        "kind": "decoy_tamper",
        "source": "nano.decoy",
        "observe_only": True,
        "timestamp": 1.5,
        "details": {"path": "target", "observed_sha256": "a" * 64},
    }
    journal.write_bytes(trust.encode({"incident": {"signals": [signal]}}))
    assert benchmark._matched(journal, rows, {"short-00": ("target", "a" * 64)})
    assert not benchmark._matched(journal, rows, {"short-00": ("other", "a" * 64)})
    assert not benchmark._matched(journal, rows, {"short-00": ("target", "b" * 64)})
    assert main(["nano", "benchmark", "--rounds", "3", "--out", str(trace)]) == 2
    assert main(["nano", "benchmark", "--out", str(journal)]) == 2


def test_compose_new_session_without_overwriting(observed):
    import yaml

    options, target = observed
    root = target.parent
    args = [
        "nano",
        "configure",
        options["profile"],
        "--public",
        str(root / "issuer/public.hex"),
        "--file-events",
        "--cycle-log",
        str(root / "cycles"),
        "--out",
        str(root / "new.yml"),
    ]
    assert main([*args, "--interval", "0"]) == 2
    assert main([*args, "--interval", "1"]) == 0
    data = yaml.safe_load((root / "new.yml").read_text(encoding="utf-8"))
    assert data["nanocells"]["file_events"] and data["nanocells"]["interval"] == 1
    assert data["nanocells"]["cycle_log"] == str(root / "cycles")
    assert data["inflammation"]["store_path"] == str(root / "cycles.incidents")
    (root / "cycles.incidents").write_bytes(b"old")
    assert main([*args[:-1], str(root / "other.yml")]) == 2
    assert not (root / "other.yml").exists()


def test_thymus_replay_never_labels_missing_coverage(session, tmp_path):
    from scripts.defense_lab import GOOD, Lab

    from biocybe.inflammation.thymus import prepare_window

    journal, truth, trace = session
    lab = Lab(tmp_path / "local")
    spec = dict(
        end=86400,
        baseline="f" * 64,
        training=["training"],
        rule=GOOD,
        sessions={
            "test": dict(
                journal=str(journal), truth=str(truth), cycles=str(trace), profile="a" * 64
            )
        },
    )
    record(trace, [500, 1500, 2500, 3500])
    assert prepare_window(lab.policy, spec)["window"]["hosts"] == {"test": "NM"}
    record(trace, [500, 1500])
    assert prepare_window(lab.policy, spec)["window"]["hosts"] == {"test": "??"}
    spec["sessions"]["copy"] = spec["sessions"]["test"]
    with pytest.raises(ValueError, match="déjà utilisée"):
        prepare_window(lab.policy, spec)
