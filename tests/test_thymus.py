from contextlib import closing

import pytest
from scripts.defense_lab import GOOD, Lab, results
from scripts.validate_thymus import exercise

from biocybe.inflammation.thymus import Thymus, evaluate, rule_id, thresholds
from biocybe.pilot.decisions import DAY, Ledger
from biocybe.pilot.trust import encode, save_new


def test_proof(tmp_path):
    result = exercise(tmp_path)
    assert result["ok"]
    assert result["scores"]["bruyant"]["score"] == pytest.approx(24.285714)
    assert result["scores"]["precis"]["score"] == 100


def test_signed_reversible_selection(tmp_path):
    lab = Lab(tmp_path)
    t = Thymus(lab.ledger)
    now = lab.now

    def act(action, offset, noise=False, baseline="2"):
        at = now + offset * DAY
        ev = lab.window(GOOD, at, noise, baseline * 64) if action == "validate" else None
        return t.apply(lab.request(t, GOOD, action, ev, at), at)["mode"]

    act("validate", -1)
    act("validate", 0)
    assert act("activate", 0) == "active"
    assert act("validate", 1, True) == "active"
    assert act("validate", 2, True) == "observe"
    with pytest.raises(ValueError):
        act("suspend", 2)
    act("validate", 8, True)
    act("validate", 9, True)
    assert act("suspend", 9) == "suspended"
    assert act("resume", 10) == "observe"
    with pytest.raises(ValueError):
        act("validate", 11)
    act("validate", 11, False, "3")
    act("validate", 12, False, "3")
    assert act("activate", 12) == "active"
    t.apply(
        lab.request(t, GOOD, "confirm", {"incident": "inc", "signal": "sid"}, now + 12 * DAY),
        now + 12 * DAY,
    )
    act("validate", 13, True, "3")
    assert act("validate", 14, True, "3") == "active"
    assert Thymus(lab.ledger).states[rule_id(GOOD)]["history"][-1]["review_required"]


def test_no_feedback_poisoning(tmp_path):
    lab = Lab(tmp_path)
    t = Thymus(lab.ledger)
    for i in range(14):
        assert t.observe(("a" * 64, "integrity", "modified"), str(i)) == []
    assert lab.ledger.verify()["seq"] == 0
    req = lab.request(t, GOOD, "validate", lab.window(GOOD, lab.now))
    req["evidence"]["body"]["training"] = ["test0"]
    with pytest.raises(ValueError):
        t.apply(req)
    req = lab.request(t, GOOD, "validate", lab.window(GOOD, lab.now))
    t.apply(req)
    with pytest.raises(ValueError):
        t.apply(req)
    with pytest.raises(ValueError):
        t.apply(lab.request(t, GOOD, "activate"))
    assert lab.ledger.verify()["seq"] == 1


def test_unknown_coverage():
    w = results(10 * DAY)
    w["hosts"]["test1"] = "?" * 202
    assert evaluate(w, thresholds({}), 10 * DAY)["grade"] == "unknown"
    w = results(10 * DAY)
    w["hosts"] = {h: "N" * 200 + "MM" for h in w["hosts"]}
    assert evaluate(w, thresholds({}), 10 * DAY)["score"] is None


def test_transaction_and_anchor(tmp_path):
    lab = Lab(tmp_path)
    log = lab.ledger
    with pytest.raises(RuntimeError), log.transaction() as db:
        log.append(db, "test", "a", {}, {"x": 1})
        raise RuntimeError
    assert log.verify()["seq"] == 0
    anchor = tmp_path / "anchor"
    save_new(anchor, encode(log.record("test", "a", {}, {"x": 2})))
    with closing(log.connect()) as db, db:
        db.execute("DELETE FROM states")
    with pytest.raises(ValueError):
        log.verify()
    with closing(log.connect()) as db, db:
        db.execute("DELETE FROM receipts")
    with pytest.raises(ValueError):
        Ledger(lab.policy, log.path, log.private, anchor)
