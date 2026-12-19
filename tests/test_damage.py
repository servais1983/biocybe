import pytest
from scripts.defense_lab import Lab

from biocybe.inflammation.damage import Damage
from biocybe.nk_cells.nk_cell import NKCell

ACTOR = dict(boot="start01", pid=44444, started_ns=200, name="example", confidence=95)


def test_separate_instances_and_escalation(tmp_path, monkeypatch):
    def forbidden(*args):
        pytest.fail("Aucune action réelle autorisée")

    monkeypatch.setattr(NKCell, "respond", forbidden)
    alerts = []
    m = Damage(Lab(tmp_path).ledger, lambda *a: alerts.append(a), {})
    for i in range(5):
        if i < 3:
            m.add(1, "entropy", str(i), [6000, 7500], f"e{i}", ACTOR)
        m.add(1, "extension", str(i), "demo", f"r{i}", {**ACTOR, "started_ns": 201})
    r = m.assess(1)
    assert r["host"]["total"] == 65
    assert sorted(s["total"] for s in r["processes"].values()) == [30, 35]
    m.assess(2)
    assert len(alerts) == 1
    m.add(2, "snapshot", "c", True, "s")
    assert m.assess(2)["proposal"]["action"] == "review"
    assert len(alerts) == 2
    assert m.assess(63)["host"]["total"] == 0
    m.assess(124)
    m.add(125, "snapshot", "a", True, "sid", ACTOR)
    for i in range(5):
        m.add(125, "extension", str(i), "demo", f"m{i}", ACTOR)
        m.add(125, "entropy", str(i), [4500, 7600], f"t{i}", ACTOR)
    p = m.assess(125)["proposal"]
    assert p["dry_run"] and not p["executed"] and len(alerts) == 3


def test_thresholds_and_failure(tmp_path):
    alerts = []
    m = Damage(Lab(tmp_path).ledger, lambda *a: alerts.append(a), {})
    for i in range(4):
        m.add(1, "entropy", str(i), [4500, 7499], f"e{i}")
        m.add(1, "extension", str(i), "x", f"x{i}")
    assert m.assess(1)["host"]["total"] == 0
    m.add(1, "extension", "4", "y", "x4")
    assert m.assess(1)["host"]["total"] == 30
    m.add(2, "snapshot", "a", True, "drop")

    def fail(*args):
        raise OSError

    m.log.record = fail
    with pytest.raises(OSError):
        m.assess(2)
    assert len(alerts) == 1 and "preuve non vérifiée" in alerts[0][0]


def test_bounded_queue(tmp_path):
    from biocybe.pilot.defense import Defense

    lab = Lab(tmp_path)
    d = Defense(lab.config, lab.policy.profile)
    for i in range(257):
        d.submit("file", i)
    assert d.stats["defense_lost"] == 1
