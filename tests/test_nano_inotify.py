"""Vérification de la file partagée, de la continuité et du coût par processus."""

import errno
import json
import os
import struct
import sys
import threading
import time
from unittest.mock import Mock

import pytest

from biocybe.cli import main
from biocybe.inflammation import IncidentStore, InflammationEngine
from biocybe.nanocells import benchmark, inotify, profile, service, trial
from biocybe.pilot import trust

linux = pytest.mark.skipif(sys.platform != "linux", reason="Notifications inotify sous Linux")


def packet(wd, mask, name=b""):
    return struct.pack("=iIII", wd, mask, 0, len(name)) + name


def test_filter_directory_and_exact_basename():
    watches = {4: {b"file"}, 6: {b"name"}}
    neighbor = packet(6, inotify._MODIFY, b"file\0")
    assert not inotify._matches(neighbor, watches)
    assert not inotify._matches(packet(4, inotify._MODIFY, b"file.old\0"), watches)
    for mask in [
        inotify._CREATE,
        inotify._FROM,
        inotify._TO,
        inotify._CLOSE_WRITE,
        inotify._MODIFY,
        inotify._ATTRIB,
        inotify._DELETE,
    ]:
        assert inotify._matches(neighbor + packet(4, mask, b"file\0\0\0\0"), watches)


@linux
def test_overflow_after_match_is_never_silent():
    data = packet(1, inotify._MODIFY, b"file\0") + packet(-1, inotify._OVERFLOW)
    with pytest.raises(OSError) as exc:
        inotify._matches(data, {1: {b"file"}})
    assert exc.value.errno == errno.ENOBUFS


@pytest.mark.parametrize(
    "data",
    [
        b"a",
        packet(1, inotify._MODIFY, b"abc")[:-1],
        packet(2, inotify._MODIFY, b"file"),
        packet(1, inotify._IGNORED),
        packet(1, inotify._UNMOUNT),
        packet(1, inotify._SELF_DELETE),
        packet(1, inotify._SELF_MOVE),
    ],
)
@linux
def test_directory_loss_or_malformed_batch(data):
    with pytest.raises(OSError):
        inotify._matches(data, {1: {b"file"}})


@linux
def test_one_fd_for_32_directories_and_no_threads(tmp_path):
    root = tmp_path.resolve()
    files = [root / str(i) / "témoin" for i in range(32)]
    for p in files:
        p.parent.mkdir()
        p.write_bytes(b"ok")
    original = set(threading.enumerate())
    wake = threading.Event()
    changes = inotify.LinuxChanges(frozenset(map(str, files)), wake)
    changes.start()
    fd = changes._fd
    try:
        assert len(changes._watches) == 32
        assert not os.get_inheritable(fd) and not os.get_blocking(fd)
        assert not set(threading.enumerate()) - original
        files[0].read_bytes()
        (files[-1].parent / "ignored").write_bytes(b"unchanged")
        assert not changes.wait(0.06)
        (root / "temp").write_bytes(b"new")
        (root / "temp").replace(files[-1])
        assert changes.wait(2)
        files[0].unlink()
        assert changes.wait(2)
        wake.set()
        assert not changes.wait(60)
    finally:
        changes.stop()
        changes.stop()
    assert not changes.healthy()
    with pytest.raises(OSError):
        os.fstat(fd)


@linux
def test_incomplete_subscription_is_closed(tmp_path):
    root = tmp_path.resolve()
    changes = inotify.LinuxChanges(
        frozenset((str(root / "a"), str(root / "missing/b"))), threading.Event()
    )
    with pytest.raises(FileNotFoundError):
        changes.start()
    assert not changes.healthy() and changes._fd == -1 and not changes._watches
    (root / "missing").mkdir()
    try:
        changes.start()
        assert changes.healthy()
    finally:
        changes.stop()


def wait(predicate):
    until = time.monotonic() + 7
    while not predicate() and time.monotonic() < until:
        time.sleep(0.02)
    assert predicate()


@pytest.fixture
def lab(tmp_path):
    root = tmp_path.resolve()
    target = root / "folder" / "witness"
    target.parent.mkdir()
    key = trust.generate(root / "issuer")
    profile.prepare([], [target], None, root / "draft")
    config = profile.approve(root / "draft", root / "issuer/private.key", root / "signed")
    config.update(
        publisher=key["public"], interval=60, file_events=True, cycle_log=str(root / "trace")
    )
    return root, target, config


@linux
def test_move_and_return_rearms_same_profile_without_restart(lab):
    pytest.importorskip("biocybe_nanocells")
    root, target, config = lab
    sensor = service.NanoService(config, InflammationEngine(store=IncidentStore(root / "journal")))
    sensor.start()
    try:
        wait(lambda: sensor.snapshot()["scans"] >= 1)
        target.parent.rename(root / "old")
        wait(lambda: sensor.snapshot()["event_failures"] > 0)
        wait(lambda: sensor.snapshot()["emitted"] == 1)
        (root / "old").rename(target.parent)
        wait(lambda: sensor.snapshot()["event_recoveries"] > 0 and sensor.snapshot()["active"] == 0)
        assert sensor.snapshot()["events_active"] == 1
        (root / "change").write_bytes(b"new")
        (root / "change").replace(target)
        wait(lambda: sensor.snapshot()["emitted"] == 2)
    finally:
        sensor.stop()
    assert not sensor._thread.is_alive()
    trace = [json.loads(line) for line in (root / "trace").read_bytes().splitlines()[1:]]
    assert any(not item[3] for item in trace)
    assert trace[-1][3]
    assert target.read_bytes() == b"new"


@linux
def test_overflow_triggers_recheck_and_trace_gap(monkeypatch, lab):
    root, _, options = lab
    monkeypatch.setattr(service, "native", Mock())
    observer = Mock()
    observer.wait.side_effect = OSError(errno.ENOBUFS, "overflow")
    monkeypatch.setattr(service, "Changes", lambda *a: observer)
    monitor = service.NanoService(options, InflammationEngine())
    monitor.inspect = lambda: []
    monitor.start()
    try:
        wait(lambda: monitor.snapshot()["scans"] >= 2)
        assert monitor.snapshot()["event_overflows"] == 1
        assert monitor.snapshot()["events_active"] == 0
    finally:
        monitor.stop()
    assert json.loads((root / "trace").read_bytes().splitlines()[2])[3] is False


def test_retry_delay_is_bounded_and_reset_on_recovery(monkeypatch, lab):
    _, _, options = lab
    monkeypatch.setattr(service, "native", Mock())
    monkeypatch.setattr(service, "Changes", lambda *a: Mock())
    monitor = service.NanoService(options, InflammationEngine())
    for backoff in (2, 4, 8, 16, 32, 60, 60):
        monitor._watch_failed(RuntimeError())
        assert monitor._backoff == backoff
    monitor._subscribe()
    assert monitor.snapshot()["event_recoveries"] == 1
    assert monitor._backoff == 1 and monitor._retry_at == 0
    monitor._stop_watch()


def test_resource_measurement_handles_early_exit():
    conn = Mock()
    conn.poll.return_value = False
    with pytest.raises(TimeoutError):
        trial._receive(conn)
    conn.poll.return_value = True
    conn.recv.side_effect = EOFError()
    with pytest.raises(ValueError):
        trial._receive(conn)


def test_resource_flag_off_by_default(monkeypatch, tmp_path):
    run = Mock(return_value={"ok": True})
    monkeypatch.setattr(benchmark, "run", run)
    out = tmp_path / "test.json"
    args = ["nano", "benchmark", "--rounds", "8", "--out", str(out)]
    assert main(args) == 0
    run.assert_called_with(out, 8, resources=False)
    assert main([*args, "--resources"]) == 0
    run.assert_called_with(out, 8, resources=True)
