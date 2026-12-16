"""Reconstituer les liens par poste avant de les comparer dans le parc."""

from __future__ import annotations

import json
import time

from biocybe.pilot import activity, case, dfir, fleet, sequences, trust
from biocybe.pilot.correlation import sightings
from tests.test_nano_activity import _batch, _incident, _signal


def linked():
    inc = _incident()
    data = _batch(sequences.extract(inc, link_activity=True))
    data["alerts"][0]["techniques"] = []
    data["sightings"] = sightings([inc], "s" * 32)
    return data


def measurements(metric="processes", age=15):
    facts = [
        {
            "kind": "behavior_surge",
            "id": "ref01",
            "incident": "INC-1",
            "ms": (int(time.time()) - age) * 1000,
            "context": {
                "metric": metric,
                "median": 100,
                "samples": 40,
                "threshold": 120,
                "value": 182,
                "joint": False,
            },
        }
    ]
    data = _batch(facts)
    data["alerts"][0]["techniques"] = []
    return data


def matches(registry, basis):
    return [m for m in fleet.correlate(registry)["matches"] if m["basis"] == basis]


def test_two_hosts_require_two_local_chains_and_same_content(tmp_path):
    registry = fleet.Fleet(tmp_path / "hosts")
    t = {n: registry.enroll(n) for n in ("pc01", "pc02", "pc03")}
    a = linked()
    tag = a["sightings"][0]["tag"]
    registry.ingest_history("pc01", t["pc01"], a)
    b = linked()
    file, proc, end = b["facts"]
    registry.ingest_history("pc02", t["pc02"], {**b, "facts": [end, file]})
    other = linked()
    other["sightings"][0]["tag"] = "a" * 64
    registry.ingest_history("pc03", t["pc03"], other)
    assert not matches(registry, "activity") and matches(registry, "file")
    for _ in range(2):
        registry.ingest_history("pc02", t["pc02"], {**b, "facts": [proc]})
    (match,) = matches(registry, "activity")
    assert match["hosts"] == 2 and {e["node"] for e in match["evidence"]} == {"pc01", "pc02"}
    assert all(e["chain"] == [file["id"], proc["id"], end["id"]] for e in match["evidence"])
    assert tag not in json.dumps(match) and "/private/" not in json.dumps(match)
    assert not fleet.correlate(registry, minimum=3)["matches"]
    assert not fleet.correlate(registry, as_of=int(time.time()) + 901)["matches"]
    registry.ingest_history(
        "pc02", t["pc02"], {**b, "facts": [{**proc, "context": {"parent": "c" * 12}}]}
    )
    assert not matches(registry, "activity")


def test_behavior_same_metric_window_dedup_revocation_and_conflicts(tmp_path):
    registry = fleet.Fleet(tmp_path / "hosts")
    t = {n: registry.enroll(n) for n in ("n1", "n2", "n3", "n4")}
    first = measurements()
    for _ in range(2):
        registry.ingest_history("n1", t["n1"], first)
    registry.ingest_history("n3", t["n3"], measurements("memory_percent"))
    registry.ingest_history("n4", t["n4"], measurements(age=2000))
    assert not matches(registry, "behavior")
    registry.ingest_history("n2", t["n2"], measurements())
    (m,) = matches(registry, "behavior")
    assert m["criterion"] == "processes" and m["hosts"] == 2
    assert "threshold" not in json.dumps(m) and "value" not in json.dumps(m)
    registry.revoke("n2")
    assert not matches(registry, "behavior")
    registry.ingest_history("n1", t["n1"], measurements("memory_percent"))
    registry.ingest_history("n1", t["n1"], first)
    registry.ingest_history("n5", registry.enroll("n5"), measurements())
    assert not matches(registry, "behavior")


def test_case_scoped_to_its_chain(tmp_path):
    registry = fleet.Fleet(tmp_path / "hosts")
    inc = _incident()
    data = _batch(sequences.extract(inc, link_activity=True))
    data["alerts"][0]["techniques"] = []
    data["sightings"] = sightings([inc], "s" * 32)
    for n in ("n1", "n2"):
        registry.ingest_history(n, registry.enroll(n), data)
    report = {
        "incident": "INC-1",
        "events": [{"type": "signal", "id": s["signal_id"]} for s in inc["signals"]],
    }
    assert {m["basis"] for m in case._links(report, "n1", registry.path, None)["matches"]} == {
        "file",
        "activity",
    }
    report["events"].pop(1)
    assert {m["basis"] for m in case._links(report, "n1", registry.path, None)["matches"]} == {
        "file"
    }
    report["events"].pop(0)
    assert not case._links(report, "n1", registry.path, None)["matches"]


def test_rebuild_32_chains_without_splicing_across_snapshots(tmp_path):
    inc = _incident()
    stamp = int(time.time()) - 20
    lines = []
    for n in range(32):
        file_id = 10 + n * 3
        chain = [
            _signal(file_id, activity.FILE, stamp),
            _signal(file_id + 1, activity.PROCESS, stamp + 1, file_id),
            _signal(file_id + 2, activity.CONNECTION, stamp + 2, file_id + 1),
        ]
        inc.update(signals=list(reversed(chain)), signals_total=(n + 1) * 3)
        lines.append(trust.encode({"incident": inc, "transition": "updated", "ts": stamp + 2}))
    path = tmp_path / "log"
    path.write_bytes(b"\n".join(lines) + b"\n")
    report = dfir.Journal(path).reconstruct("INC-1")
    assert len(report["activity"]["chains"]) == 32 and not report["missing_signals"]
    assert len(report["graph"]["nodes"]) == 96 and not report["graph"]["truncated"]
    assert "/private" not in json.dumps(report)


def test_unresolved_process_parent_marks_case_incomplete(tmp_path):
    inc = _incident()
    inc.update(signals=inc["signals"][1:2], signals_total=1)
    path = tmp_path / "log"
    path.write_bytes(
        trust.encode({"incident": inc, "transition": "opened", "ts": time.time()}) + b"\n"
    )
    report = dfir.Journal(path).reconstruct("INC-1")
    assert report["activity"]["orphan_processes"] == 1
    assert report["graph"]["summary"]["has_gaps"] and not report["activity"]["chains"]
