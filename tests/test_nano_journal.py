"""Rejeu local à partir de processus indépendants et fidélité des chronologies."""

import json
import subprocess
import sys
import time
from unittest.mock import Mock

import pytest

from biocybe.inflammation import (
    DangerSignal,
    IncidentStore,
    InflammationConfig,
    InflammationEngine,
    durable,
)
from biocybe.nanocells import profile, service
from biocybe.pilot import dfir, trust


def signal(n):
    return DangerSignal(
        "decoy_tamper",
        "nano.decoy",
        75,
        (f"file:{n}", "dir:lab"),
        observe_only=True,
        host_factor=0,
        signal_id=f"{n:012x}",
        details={"state": "modified", "observed_sha256": f"{n:064x}"},
    )


def test_confirm_batch_and_rebuild_from_rolling_windows(tmp_path):
    path = tmp_path / "events"
    store = IncidentStore(path, max_signals=7)
    engine = InflammationEngine(
        InflammationConfig(focus_seconds=60, focus_max_updates=1),
        store=store,
    )
    transitions = []

    def notice(inc, kind):
        assert not store.log.pending.exists()
        transitions.append((inc.signals_total, kind))

    engine.subscribe(notice)
    for start in [0, 32]:
        assert engine.ingest_nano([signal(n) for n in range(start, start + 32)]) == 0
    (inc,) = engine.open_incidents()
    report = dfir.Journal(path).timeline(inc.incident_id)
    assert report["signals"] == 64 and not report["missing_signals"] and not report["conflicts"]
    assert [kind for _, kind in transitions] == ["opened", "escalated"]
    assert transitions == [
        (r["incident"]["signals_total"], r["transition"])
        for r in map(json.loads, path.read_bytes().splitlines())
        if r["transition"] != "updated"
    ]
    assert transitions[0][0] == 1 and transitions[1][0] < 32
    assert store.log.commits == 2 and len(path.read_bytes().splitlines()) < 16
    with pytest.raises(ValueError):
        engine.ingest_nano([DangerSignal("test", "unknown", 50)])
    assert engine.snapshot()["signals_received"] == 64


def test_one_batch_for_32_files_even_after_focus_expiry(tmp_path):
    path = tmp_path / "events"
    engine = InflammationEngine(InflammationConfig(focus_seconds=1), store=IncidentStore(path))
    engine.ingest_nano([signal(n) for n in range(32)])
    lines = [json.loads(row) for row in path.read_bytes().splitlines()]
    assert [row["transition"] for row in lines] == ["opened", "escalated", "updated"]
    assert len(lines[-1]["incident"]["signals"]) == 32
    (incident,) = engine.open_incidents()
    incident.focus_until = 0.1
    engine.ingest_nano([signal(32)])
    assert dfir.Journal(path).timeline(incident.incident_id)["signals"] == 33


CHILD = """
import os,sys
from pathlib import Path
from biocybe.inflammation import DangerSignal,IncidentStore,InflammationEngine
from biocybe.inflammation.durable import DurableLog
path=Path(sys.argv[1])
phase=sys.argv[2]
def interrupt(log):
    data=log.pending.read_bytes().split(b'\\n',2)[2]
    n={'prepared':0,'partial':len(data)//2,'complete':len(data)}[phase]
    if n:
        with path.open('ab') as stream:
            stream.write(data[:n])
            stream.flush()
            os.fsync(stream.fileno())
    os._exit(47)
DurableLog._apply=interrupt
signals=[DangerSignal("decoy_tamper","nano.decoy",75,(f"file:{n}","dir:lab"),
                      observe_only=True,host_factor=0,signal_id=f"{n:012x}")
         for n in range(32)]
InflammationEngine(store=IncidentStore(path)).ingest_nano(signals)
"""


@pytest.mark.parametrize("phase", ["prepared", "partial", "complete"])
def test_crash_recovers_exact_suffix_and_no_duplicates(tmp_path, phase):
    path = tmp_path / "events"
    prefix = b'{"previous":true}\n'
    path.write_bytes(prefix)
    proc = subprocess.run([sys.executable, "-c", CHILD, str(path), phase], timeout=30, check=False)
    assert proc.returncode == 47
    store = IncidentStore(path)
    expected = prefix + store.log.pending.read_bytes().split(b"\n", 2)[2]
    engine = InflammationEngine(store=store)
    engine.ingest_nano([])
    assert path.read_bytes() == expected
    assert not store.log.pending.exists() and engine.journal_status()["journal_replays"] == 1
    assert len(json.loads(expected.splitlines()[-1])["incident"]["signals"]) == 32
    engine.ingest_nano([])
    assert path.read_bytes() == expected


@pytest.mark.parametrize(
    "problem", ["bad_digest", "different_anchor", "different_suffix", "rotation"]
)
def test_refuse_divergence_and_preserve_sources(tmp_path, problem):
    path = tmp_path / "events"
    path.write_bytes(b"old\n")
    log = durable.DurableLog(path)
    log._stage(b"new\n")
    if problem == "bad_digest":
        log.pending.write_bytes(log.pending.read_bytes()[:-3] + b"xx\n")
    elif problem == "different_anchor":
        path.write_bytes(b"BAD\n")
    elif problem == "different_suffix":
        path.write_bytes(b"old\nX")
    else:
        path.rename(tmp_path / "rotated")
        path.write_bytes(b"old\n")
    before = path.read_bytes(), log.pending.read_bytes()
    with pytest.raises(ValueError):
        log.commit()
    assert before == (path.read_bytes(), log.pending.read_bytes())
    assert log.degraded and log.failures == 1 and not log.commits


def test_retry_after_io_failure_without_double_scoring(tmp_path, monkeypatch):
    store = IncidentStore(tmp_path / "journal")
    engine = InflammationEngine(store=store)
    cb = Mock()
    engine.subscribe(cb)
    with monkeypatch.context() as m:
        m.setattr(store.log, "_stage", Mock(side_effect=OSError("disk")))
        engine.ingest_nano([signal(1)])
        assert engine.journal_status()["journal_degraded"] == 1
        assert engine.journal_status()["journal_buffered_bytes"] > 0
    engine.ingest_nano([])
    assert engine.snapshot()["signals_received"] == cb.call_count == 1
    assert not engine.journal_status()["journal_degraded"]
    assert engine.journal_status()["journal_failures"] == 1
    assert len(store.load_latest()) == 1


def test_buffer_is_bounded_and_loss_is_counted(tmp_path, monkeypatch):
    log = durable.DurableLog(tmp_path / "events")
    monkeypatch.setattr(durable, "LIMIT", 5)
    log.commit(b"12345\n")
    assert log.discarded == 1 and not log.path.exists() and not log.queue


def test_failed_journal_marks_live_coverage(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    issuer = trust.generate(root / "keys")
    path = root / "decoy"
    profile.prepare([], [path], None, root / "draft")
    config = profile.approve(root / "draft", root / "keys/private.key", root / "signed")
    store = IncidentStore(root / "journal")
    monkeypatch.setattr(service, "native", Mock())
    sensor = service.NanoService(
        {**config, "publisher": issuer["public"], "interval": 1, "cycle_log": str(root / "cycles")},
        InflammationEngine(store=store),
    )
    sensor.inspect = lambda: [signal(1)]
    with monkeypatch.context() as m:
        m.setattr(store.log, "_stage", Mock(side_effect=OSError("disk")))
        sensor.start()
        try:
            until = time.monotonic() + 6
            while not sensor.snapshot()["visibility_gaps"] and time.monotonic() < until:
                time.sleep(0.01)
            stats = sensor.snapshot()
            assert stats["visibility_gaps"] and stats["journal_degraded"]
            assert not stats["last_healthy"]
        finally:
            sensor.stop()
    assert not json.loads((root / "cycles").read_bytes().splitlines()[1])[3]
    assert not sensor.poll()
    assert sensor.snapshot()["journal_batches"] == 1
    assert sensor.snapshot()["emitted"] == 1
