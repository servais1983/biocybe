"""Recette indépendante, santé des sondes et profils agrégés."""

import json
import sqlite3
import time
from contextlib import closing

import pytest
import yaml

from biocybe.cli import main
from biocybe.nanocells import behavior, evaluation
from biocybe.pilot import federation, trust
from tests.test_nano_activity import _incident
from tests.test_pilot_continuity import _line


@pytest.fixture
def windows(tmp_path):
    root = tmp_path.resolve()
    data = {**json.loads(_line(1)), "incident": {**_incident(), "host": "host:example"}}
    for i, signal in enumerate(data["incident"]["signals"]):
        signal["timestamp"] = (1.25, 2, 7)[i]
    journal = root / "journal"
    journal.write_bytes((trust.encode(data) + b"\n") * 2)
    truth = root / "truth"
    truth.write_bytes(
        trust.encode(
            [
                {"id": f"s{i}", "positive": flag, "start_ms": 1000 * i, "end_ms": 1000 * (i + 1)}
                for i, flag in enumerate([False, True, False, True])
            ]
        )
    )
    return journal, truth


def test_independent_windows(windows, capsys):
    journal, truth = windows
    args = ["nano", "evaluate", "--journal", str(journal), "--truth", str(truth)]
    assert (
        main([*args, "--min-precision", "0.6", "--min-recall", "0.6", "--max-delay-ms", "200"]) == 1
    )
    r = json.loads(capsys.readouterr().out)
    assert r["tp"] == r["tn"] == r["fp"] == r["fn"] == r["outside_windows"] == 1
    assert r["precision"] == r["recall"] == r["false_positive_rate"] == 0.5
    assert r["delay_p95_ms"] == 250 and len(r["failed_targets"]) == 3
    assert main([*args, "--kind", "integrity_change", "--min-precision", "1"]) == 0
    assert main([*args, "--min-recall", "nan"]) == 2
    assert evaluation.evaluate(journal, truth, kind="decoy_tamper")["precision"] is None
    with journal.open("ab") as stream:
        stream.write(b"bad")
    with pytest.raises(ValueError):
        evaluation.evaluate(*windows)


@pytest.mark.parametrize(
    "bad", [{"positive": 1}, {"end_ms": 2001}, {"id": "s2"}, {"start_ms": True}, {"extra": 2}]
)
def test_bad_windows(windows, bad):
    _, truth = windows
    rows = json.loads(truth.read_bytes())
    rows[0].update(bad)
    truth.write_bytes(trust.encode(rows))
    with pytest.raises(ValueError):
        evaluation.evaluate(*windows)


def test_diagnostics_detect_stall_gap_and_errors(tmp_path, capsys):
    db = tmp_path / "metrics"
    args = ["nano", "doctor", "--db", str(db)]
    assert main(args) == 2 and not db.exists()
    now = int(time.time())
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("CREATE TABLE samples(at INTEGER PRIMARY KEY, errors INTEGER)")
        conn.executemany("INSERT INTO samples VALUES(?,?)", [(now - 600, 0), (now - 240, 1)])
    assert main(args) == 1
    assert set(json.loads(capsys.readouterr().out)["issues"]) == {
        "stale",
        "collection_gap",
        "sensor_errors",
    }
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("DELETE FROM samples")
        conn.executemany("INSERT INTO samples VALUES(?,?)", [(now - 60, 0), (now, 0)])
    assert main(args) == 0


@pytest.fixture
def group(tmp_path):
    root = tmp_path.resolve()
    inbox = root / "inbox"
    inbox.mkdir()
    registry = {}
    for i, name in enumerate(("east", "west", "north", "south")):
        registry[name] = trust.generate(root / name)["public"]
        model = behavior.Behavior(root / (name + ".sqlite"), "local", 60)
        for _ in range(30):
            model.observe((100 + i if i < 3 else 90000, 45, 20), learn=True)
        body = federation._snapshot(model, name, "clients", int(time.time()))
        federation.publish(body, root / name / "private.key", inbox / (name + ".json"))
    (root / "peers").write_bytes(trust.encode(registry))
    local_model = behavior.Behavior(root / "local.sqlite", "local", 60)
    for _ in range(30):
        local_model.observe((200, 45, 20), learn=True)
    return (
        federation._snapshot(local_model, "here", "clients", int(time.time())),
        root / "peers",
        inbox,
        root / "counter",
    )


def test_quorum_outlier_and_idempotence(group):
    result = federation.aggregate(*group)
    assert result == federation.aggregate(*group)
    assert result["ok"] and result["advisory_only"] and result["accepted"] == 4
    assert result["model"]["processes"]["median"] == 101.5
    assert result["outliers"] == ["processes"]
    _, _, inbox, state = group
    (inbox / "east.json").unlink()
    assert federation.aggregate(*group)["accepted"] == 3
    (inbox / "west.json").write_bytes(b"{}")
    result = federation.aggregate(*group)
    assert not result["ok"] and "model" not in result and result["excluded"] == ["east", "west"]
    with pytest.raises(ValueError):
        federation.aggregate(*group[:3], state.parent / "local.sqlite")


@pytest.mark.parametrize(
    "change", ["stale", "other_group", "replay", "fork", "bool", "tamper", "domain"]
)
def test_profile_rejection(group, change):
    assert federation.aggregate(*group)["ok"]
    _, _, inbox, state = group
    path = inbox / "north.json"
    envelope = json.loads(path.read_bytes())
    body = envelope["body"]
    purpose = federation.PURPOSE
    if change == "stale":
        body["trained"] -= 90000
    elif change == "other_group":
        body["group"] = "other"
    elif change == "replay":
        body["issued"] -= 5
        body["trained"] -= 5
    elif change == "fork":
        body["model"]["memory_percent"] = [30, 2]
    elif change == "bool":
        body["model"]["memory_percent"] = [True, 0]
        body["issued"] += 1
    elif change == "domain":
        purpose = "biocybe.peer.iocs"
    envelope = trust.signed(state.parent / "north/private.key", purpose, body)
    if change == "tamper":
        envelope["body"]["samples"] = 47
    path.write_bytes(trust.encode(envelope))
    assert federation.aggregate(*group)["excluded"] == ["north"]


def test_repeated_public_keys(group):
    registry = group[1]
    peers = json.loads(registry.read_bytes())
    peers["north"] = peers["east"]
    registry.write_bytes(trust.encode(peers))
    with pytest.raises(ValueError):
        federation.aggregate(*group)


def test_train_cli_and_aggregate(group, capsys):
    from biocybe.nanocells import profile

    _, registry, inbox, state = group
    root = state.parent
    target = root / "sample"
    target.write_bytes(b"sample")
    profile.prepare([target], [], None, root / "draft")
    publisher = trust.generate(root / "publisher")["public"]
    options = profile.approve(root / "draft", root / "publisher/private.key", root / "signed")
    options.update(
        publisher=publisher, enabled=True, behavior={"enabled": True, "db": str(root / "observed")}
    )
    config = root / "profile.yml"
    config.write_text(yaml.safe_dump({"nanocells": options}), encoding="utf-8")
    alias = behavior.configured(options, 5)
    keys = trust.generate(root / "here")
    out = root / "model.json"
    common = ["--node", "here", "--group", "clients"]
    prefix = ["-c", str(config), "exchange"]
    train = [
        *prefix,
        "train",
        *common,
        "--private",
        str(root / "here/private.key"),
        "--out",
        str(out),
    ]
    assert main(train) == 2
    for _ in range(30):
        alias.observe((150, 40, 90), learn=True)
    assert main(train) == 0
    body = trust.checked(keys["public"], federation.PURPOSE, json.loads(out.read_bytes()))
    assert set(body) == {"node", "group", "issued", "trained", "samples", "model"}
    assert "observed" not in str(body) and "scope" not in str(body)
    assert (
        main(
            [
                *prefix,
                "aggregate",
                *common,
                "--registry",
                str(registry),
                "--inbox",
                str(inbox),
                "--state",
                str(state),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out.splitlines()[-1])["outliers"] == ["processes"]
