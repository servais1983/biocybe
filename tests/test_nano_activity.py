"""Attribution des observations Nano sur un parc de test entièrement local."""

from __future__ import annotations

import json
import time
from contextlib import closing
from itertools import permutations, product

import pytest

from biocybe.pilot import activity, case, dfir, fleet, sequences, soc, trust
from tests.test_pilot_continuity import _alert, _line
from tests.test_pilot_soc import PAIR, WEB, _auth, _client, _seed, _site


def _signal(identifier, kind, when, parent=None):
    info = {"path": "/private/bin", "pid": 555, "process_created_at": 123.25}
    if parent is None:
        info.update(state="modified", observed_sha256="b" * 64)
    else:
        info["parent_signal_id"] = f"{parent:012x}"
    return {
        "signal_id": f"{identifier:012x}",
        "source": activity.SOURCES[kind],
        "kind": kind,
        "timestamp": when,
        "observe_only": True,
        "details": info,
    }


def _incident(files=(1,), procs=(1,), connected=1):
    stamp = int(time.time()) - 25
    signals = [_signal(i, activity.FILE, stamp + j) for j, i in enumerate(files)]
    signals.extend(_signal(i + 10, activity.PROCESS, stamp + j + 4, i) for j, i in enumerate(procs))
    signals.append(_signal(20, activity.CONNECTION, stamp + 9, connected + 10))
    return {**json.loads(_line(1))["incident"], "signals": signals, "signals_total": len(signals)}


def _batch(facts):
    return {"alerts": [_alert("INC-1.local")], "facts": facts, "sightings": []}


def scenarios():
    """Les six ordres de chaque groupe et les trois propriétaires possibles."""
    for files, procs, owner in product(permutations((1, 2, 3)), permutations((1, 2, 3)), (1, 2, 3)):
        yield _incident(files, procs, owner), [f"{i:012x}" for i in (owner, owner + 10, 20)]


def test_interleaved_paths_matrix(tmp_path):
    store = fleet.Fleet(tmp_path / "demo.sqlite")
    correct = 0
    with closing(store.connect()) as db, db:
        for inc, expected in scenarios():
            for linked in (False, True):
                db.execute("DELETE FROM nano_facts")
                facts = sequences.extract(inc, link_activity=linked)
                sequences.validate(_batch(facts), int(time.time()))
                sequences.persist(db, "pc01", facts)
                d = sequences.analyze(db, "pc01", "INC-1")
                if not linked:
                    assert not d["sequences"] and d["activity_ambiguous"] == 1
                    continue
                (match,) = d["sequences"]
                assert match["basis"] == "sensor_links"
                assert [s["signal_id"] for s in match["steps"]] == expected
                correct += 1
    assert correct == 108


def test_out_of_order_replay_scoping_and_console(tmp_path, monkeypatch):
    site = _site(tmp_path / "main", monkeypatch)
    db, token = _seed(site)
    other = db.enroll("pc02")
    inc = _incident()
    start, proc, end = sequences.extract(inc, link_activity=True)
    for fact in (end, proc):
        db.ingest_history("pc01", token, _batch([fact]))
    db.ingest_history("pc02", other, _batch([start]))
    db.ingest_history(
        "pc01",
        token,
        {**_batch([{**start, "incident": "INC-2"}]), "alerts": [_alert("INC-2.local")]},
    )
    detail = soc.investigations(db, **PAIR)["detail"]
    assert detail["activity_incomplete"] == 1 and not detail["sequences"]
    db.ingest_history("pc01", token, _batch([start]))
    db.ingest_history("pc01", token, _batch(sequences.extract(inc)))
    detail = soc.investigations(db, **PAIR)["detail"]
    assert len(detail["signals"]) == 3 and detail["sequences"][0]["basis"] == "sensor_links"
    page = _client(site).get(WEB, headers=_auth(), query_string=PAIR)
    assert page.status_code == 200 and "Même chemin" in page.text and "médiane" not in page.text
    for private in ("/private", '"pid"', "123.25", "b" * 64):
        assert private not in str(detail) and private not in page.text


@pytest.mark.parametrize(
    "bad",
    [
        {"parent": True},
        {"parent": "x" * 12},
        {"parent": "00000000000b"},
        {"parent": "000000000001", "pid": 6},
        {"parent": "/private/path"},
        {"modified": True},
        None,
        [],
    ],
)
def test_bad_parent_rejected(bad):
    _, proc, _ = sequences.extract(_incident(), link_activity=True)
    with pytest.raises(ValueError):
        sequences.validate(_batch([{**proc, "context": bad}]), int(time.time()))


def test_boundary_equal_times_and_inconsistent_links(tmp_path):
    db = fleet.Fleet(tmp_path / "test")
    start, proc, end = sequences.extract(_incident(), link_activity=True)
    with closing(db.connect()) as conn, conn:

        def resolve(d1, d2, parent=proc["id"]):
            conn.execute("DELETE FROM nano_facts")
            facts = [
                start,
                {**proc, "ms": start["ms"] + d1},
                {**end, "ms": start["ms"] + d2, "context": {"parent": parent}},
            ]
            sequences.persist(conn, "pc01", facts)
            return sequences.analyze(conn, "pc01", "INC-1")

        assert resolve(0, 0)["sequences"]
        assert resolve(1, 300000)["sequences"]
        assert resolve(1, 300001)["activity_outside_window"] == 1
        assert resolve(2, 1)["activity_incomplete"] == 1
        for parent in (start["id"], "cccccccccccc"):
            d = resolve(1, 2, parent)
            assert not d["sequences"] and d["activity_incomplete"] == 1


def test_signed_report_preserves_links_and_excludes_conflicting_signals(tmp_path):
    journal = tmp_path / "source"
    record = {**json.loads(_line(1)), "incident": _incident((1, 2), (1, 2))}
    journal.write_bytes(trust.encode(record) + b"\n")
    keys = tmp_path / "keys"
    trust.generate(keys)
    out = tmp_path / "export"
    case.build(journal, "INC-1", out, keys / "private.key")
    assert case.verify(out, keys / "public.hex", journal)["journal_checked"]
    report = json.loads((out / "timeline.json").read_bytes())
    chain = [f"{i:012x}" for i in (1, 11, 20)]
    assert report["activity"]["chains"] == [chain]
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "Liens observés par Nano" in html and "ne prouvent" in html
    assert all(f"<code>{sid}</code>" in html for sid in chain)
    for private in ("/private", "process_created_at", "123.25", "b" * 64):
        assert private not in html and private not in str(report)
    record["incident"]["signals"][2]["details"]["parent_signal_id"] = f"{2:012x}"
    with journal.open("ab") as stream:
        stream.write(trust.encode(record) + b"\n")
    revised = dfir.Journal(journal).timeline("INC-1", limit=1)
    assert revised["conflicts"] == [chain[1]]
    assert revised["activity"]["incomplete"] == 1 and not revised["activity"]["chains"]


def test_conflicting_parents_quarantined_across_replays(tmp_path):
    store = fleet.Fleet(tmp_path / "conflict")
    token = store.enroll("pc01")
    inc = _incident(files=(1, 2))
    old = sequences.extract(inc)
    linked = sequences.extract(inc, link_activity=True)
    for facts in (old, linked, old):
        store.ingest_history("pc01", token, _batch(facts))
    assert soc.investigations(store, **PAIR)["detail"]["sequences"][0]["basis"] == "sensor_links"
    wrong = {**linked[2], "context": {"parent": linked[1]["id"]}}
    for facts in ([wrong], linked, old):
        store.ingest_history("pc01", token, _batch(facts))
        detail = soc.investigations(store, **PAIR)["detail"]
        assert detail["activity_conflicts"] == [wrong["id"]]
        assert not detail["sequences"] and detail["activity_incomplete"] == 1


def test_missing_link_does_not_fall_back_to_a_different_process(tmp_path):
    store = fleet.Fleet(tmp_path / "partial")
    token = store.enroll("pc01")
    inc = _incident(files=(1, 2), procs=(1, 2))
    legacy = sequences.extract(inc)
    linked = sequences.extract(inc, link_activity=True)
    mixed = [linked[0], legacy[1], linked[2], legacy[3], legacy[4]]
    store.ingest_history("pc01", token, _batch(mixed))
    detail = soc.investigations(store, **PAIR)["detail"]
    assert detail["activity_ambiguous"] == 1 and not detail["sequences"]
    store.ingest_history("pc01", token, _batch([linked[4]]))
    (match,) = soc.investigations(store, **PAIR)["detail"]["sequences"]
    assert match["basis"] == "sensor_links"
    assert match["steps"][1]["signal_id"] == linked[2]["id"]


def test_several_connections_are_independent_and_bounded(tmp_path):
    store = fleet.Fleet(tmp_path / "several")
    token = store.enroll("pc01")
    inc = _incident()
    inc["signals"].pop()
    for i in range(21):
        inc["signals"].append(
            _signal(20 + i, activity.CONNECTION, inc["signals"][1]["timestamp"] + i + 1, 11)
        )
    facts = sequences.extract(inc, link_activity=True)
    store.ingest_history("pc01", token, _batch(facts))
    detail = soc.investigations(store, **PAIR)["detail"]
    assert detail["truncated"] and len(detail["sequences"]) == 20
    assert detail["sequences"][0]["steps"][-1]["signal_id"] == facts[-1]["id"]
