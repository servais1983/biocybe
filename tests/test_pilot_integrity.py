"""Scellés, sauvegardes, approbation des pairs et cycle de vie de la sonde."""

from __future__ import annotations

import json
import sys
import time
from contextlib import closing
from types import SimpleNamespace

import pytest

from biocybe.cli import main
from biocybe.memory import (
    DISPOSITION_CONFIRMED_BENIGN,
    DISPOSITION_CONFIRMED_MALICIOUS,
    ImmuneMemory,
)
from biocybe.pilot import exchange, guard, trust
from biocybe.process_sources import SourceUnavailable, build_source
from biocybe.regeneration import ManifestError, SelfHealer


@pytest.fixture
def sealed(tmp_path, monkeypatch):
    engine = tmp_path / "package"
    engine.mkdir()
    (engine / "app.py").write_text("answer=42")
    monkeypatch.setattr(guard, "PACKAGE", engine)
    config, manifest, vault = tmp_path / "app.yaml", tmp_path / "manifest", tmp_path / "vault"
    config.write_text("test: true")
    files = [tmp_path / f"file{i}" for i in range(3)]
    for f in files:
        f.write_bytes(b"healthy")
    healer = SelfHealer(vault, manifest)
    healer.baseline(files)
    keys = tmp_path / "keys"
    trust.generate(keys)
    seal = tmp_path / "reference"
    guard.seal(keys / "private.key", seal, config, manifest, vault)
    public = keys / "public.hex"
    monkeypatch.setenv(guard.SEAL_ENV, str(seal))
    monkeypatch.setenv(guard.PUBLIC_ENV, str(public))
    return seal, public, config, manifest, vault


def test_snapshot_independent_copy(sealed, tmp_path):
    _seal, public, config, manifest, vault = sealed
    pin = guard.enforced(config, manifest, vault)
    assert pin == trust.digest(manifest.read_bytes())
    folder = tmp_path / "backup"
    assert guard.snapshot(*sealed, folder)["objects"] == 1
    root = folder / "snapshot"
    next(vault.glob("*/*")).write_bytes(b"changed")
    with pytest.raises(ManifestError):
        guard.verify(*sealed)
    assert (
        guard.verify(
            root / "seal.json", public, root / "config.yaml", root / "baseline.json", root / "vault"
        )
        == pin
    )
    assert not list(root.rglob("*.key"))


@pytest.mark.parametrize(
    "target", ["engine", "config", "signature", "public", "manifest", "missing_public"]
)
def test_seal_fail_closed(sealed, target, tmp_path, monkeypatch):
    seal, public, config, manifest, vault = sealed
    if target == "missing_public":
        monkeypatch.delenv(guard.PUBLIC_ENV)
    elif target == "engine":
        (guard.PACKAGE / "new.py").write_text("added")
    elif target == "signature":
        envelope = json.loads(seal.read_bytes())
        envelope["signature"] = "00" * 64
        seal.write_bytes(trust.encode(envelope))
    elif target == "public":
        public.write_text(trust.generate(tmp_path / "other")["public"])
    else:
        path = config if target == "config" else manifest
        path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(ManifestError):
        guard.enforced(config, manifest, vault)


def test_pinned_heal_and_cli(sealed, tmp_path):
    from biocybe.watcher import FileSystemWatcher

    seal, public, config, manifest, vault = sealed
    paths = ["--manifest", str(manifest), "--vault", str(vault)]
    assert (
        main(
            [
                "--config",
                str(config),
                "guard",
                "verify",
                "--seal",
                str(seal),
                "--public",
                str(public),
                *paths,
            ]
        )
        == 0
    )
    healer = SelfHealer(vault, manifest, expected_digest=guard.verify(*sealed))
    with pytest.raises(ManifestError):
        healer.baseline([tmp_path / "file0"])
    w = FileSystemWatcher(
        [tmp_path], regen_healer=healer, regen_auto_heal=True, regen_burst_threshold=2
    )
    files = [tmp_path / f"file{i}" for i in range(3)]
    for f in files:
        f.write_bytes(b"modified")
    for f in files[:2]:
        w._check_regeneration(str(f))
    assert [f.read_bytes() for f in files] == [b"healthy", b"healthy", b"modified"]
    manifest.write_bytes(manifest.read_bytes() + b" ")
    with pytest.raises(ManifestError):
        healer.heal(dry_run=False)
    assert files[2].read_bytes() == b"modified"
    assert main(["--config", str(config), "regen", "verify", *paths]) != 0


def test_trust_domains_and_no_overwrite(tmp_path):
    keys = tmp_path / "keys"
    public = trust.generate(keys)["public"]
    envelope = trust.signed(keys / "private.key", "one", {})
    with pytest.raises(ValueError):
        trust.checked(public, "two", envelope)
    with pytest.raises(FileExistsError):
        trust.generate(keys)
    with pytest.raises(FileExistsError):
        trust.save_new(keys / "private.key", b"")


def test_peer_preserves_local_verdict_and_blocks_replay(tmp_path):
    keys = tmp_path / "keys"
    public = trust.generate(keys)["public"]
    registry, bundle = tmp_path / "registry", tmp_path / "bundle"
    registry.write_bytes(trust.encode({"alice": public}))
    with (
        closing(ImmuneMemory(tmp_path / "local")) as local,
        closing(ImmuneMemory(tmp_path / "remote")) as peer,
    ):
        for h in ["a" * 64, "b" * 64, "c" * 64]:
            peer.remember(h, indicator_type="sha256", verdict="malicious", confidence=99)
            if h[0] != "c":
                peer.set_disposition(h, "sha256", DISPOSITION_CONFIRMED_MALICIOUS)
        local.remember("a" * 64, indicator_type="sha256", verdict="benign")
        local.set_disposition("a" * 64, "sha256", DISPOSITION_CONFIRMED_BENIGN)
        assert exchange.publish(peer, "alice", keys / "private.key", bundle)["published"] == 2
        assert exchange.receive(local, "bob", registry, bundle)["imported"] == 1
        assert local.recall("a" * 64).is_confirmed_benign
        assert local.recall("b" * 64).source == "peer:alice"
        assert not local.recall("b" * 64).is_confirmed_malicious
        assert local.recall("c" * 64) is None
        with pytest.raises(ValueError, match="déjà"):
            exchange.receive(local, "bob", registry, bundle)
        assert (
            exchange.publish(local, "bob", keys / "private.key", tmp_path / "out")["published"] == 0
        )


@pytest.mark.parametrize("case", ["expired", "unknown", "self", "forged", "malformed", "future"])
def test_peer_rejects_bad_bundle(tmp_path, case):
    keys = tmp_path / "keys"
    public = trust.generate(keys)["public"]
    registry, bundle = tmp_path / "registry", tmp_path / "bundle"
    registry.write_bytes(trust.encode({"alice": public} if case != "unknown" else {}))
    body = {
        "origin": "alice",
        "nonce": "a" * 32,
        "hashes": ["b" * 64],
        "issued": int(time.time()) + {"expired": -90000, "future": 3600}.get(case, 0),
    }
    if case == "malformed":
        body["hashes"] = ["invalid"]
    envelope = trust.signed(keys / "private.key", exchange.PURPOSE, body)
    if case == "forged":
        envelope["body"]["hashes"] = ["d" * 64]
    bundle.write_bytes(trust.encode(envelope))
    with closing(ImmuneMemory(tmp_path / "local")) as local, pytest.raises(ValueError):
        exchange.receive(local, "alice" if case == "self" else "bob", registry, bundle)


def test_ebpf_receives_and_stops(tmp_path, monkeypatch):
    from biocybe.pilot import ebpf

    seen = []
    stopped = []

    class BPF:
        def __init__(self, text):
            assert "sched_process_exec" in text

        def __getitem__(self, key):
            assert key == "events"
            return self

        def open_perf_buffer(self, cb, lost_cb):
            cb(0, None, 0)
            lost_cb(3)

        def event(self, data):
            return SimpleNamespace(pid=12345, uid=1000, comm=b"app")

        def perf_buffer_poll(self, timeout):
            time.sleep(0.005)

        def cleanup(self):
            stopped.append(True)

    monkeypatch.setattr(ebpf.sys, "platform", "linux")
    monkeypatch.setitem(sys.modules, "bcc", SimpleNamespace(BPF=BPF))
    src = build_source("ebpf", seen.append)
    src.proc_root = tmp_path
    proc = tmp_path / "12345"
    proc.mkdir()
    (proc / "comm").write_text("app")
    (proc / "status").write_text("Uid: 1000\nPPid: 42\n")
    (proc / "cmdline").write_bytes(b"app\0--test\0")
    src.start()
    src.emit(12345, 1001, "app")
    src.stop()
    assert seen[0].cmdline == "app --test" and seen[0].ppid == 42
    assert seen[1].cmdline == ""
    assert src.stats == {"lost": 3, "events": 2, "errors": 0, "partial_events": 1}
    assert stopped == [True]
    monkeypatch.setitem(sys.modules, "bcc", None)
    with pytest.raises(SourceUnavailable):
        src.start()
