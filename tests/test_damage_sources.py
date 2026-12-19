import pytest
from scripts.defense_lab import Lab

from biocybe.inflammation.damage_sources import SAMPLE, Sources, sample


def test_live_heartbeat_service_and_snapshot(tmp_path):
    lab = Lab(tmp_path)
    events = []
    s = Sources(
        lab.ledger, lambda *a: events.append(a), dict(logs=["a", "b"], services=["svc1", "svc2"])
    )

    def batch(seq, now, state, logs, snap):
        def row(kind, obj, value):
            return dict(id=f"{obj}-{seq}", kind=kind, object=obj, value=value, actor=None)

        data = (
            [row("heartbeat", x, True) for x in logs]
            + [row("service", x, state) for x in s.services]
            + [row("snapshot", "c", snap)]
        )
        body = lab.policy.bound(seq=seq, issued=now, events=data)
        return lab.sign("audit", "observations", body)

    s.ingest(batch(1, 1, "active", "ab", False), 1, 1)
    s.ingest(batch(2, 26, "inactive", "a", False), 26, 26)
    assert not events
    signed = batch(3, 31, "inactive", "a", True)
    result = s.ingest(signed, 31, 31)
    assert result["host"]["total"] == 55
    assert s.tick(31)["host"]["total"] == 65
    assert len(events) == 1
    with pytest.raises(ValueError):
        s.ingest(signed, 31, 31)
    signed["body"]["seq"] = 4
    with pytest.raises(ValueError):
        s.ingest(signed, 31, 31)


def test_controls(tmp_path):
    lab = Lab(tmp_path)
    events = []
    paths = [tmp_path / f"{i}.txt" for i in range(5)]
    for p in paths:
        p.write_bytes(b"a" * SAMPLE)
    cfg = dict(files={str(p): sample(p) for p in paths}, ignored=[".tmp"])
    for suffix in [".txt", ".bak", ".log", ".tmp"]:
        for run in range(25):
            source = Sources(lab.ledger, lambda *a: events.append(a), cfg)
            for i, p in enumerate(paths):
                dst = p.with_suffix(suffix)
                dst.write_bytes(
                    bytes(range(256)) * 64 if suffix in (".txt", ".tmp") else b"x" * SAMPLE
                )
                source.change(str(p), str(dst), str(i), run)
    assert not events


def test_short_and_indirect_samples(tmp_path):
    f = tmp_path / "small"
    f.write_bytes(b"abc")
    with pytest.raises(ValueError):
        sample(f)
