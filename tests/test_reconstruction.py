"""Exports de test sans nom d'exécutable ni adresse de production."""

import json
from datetime import datetime, timezone

import pytest

from biocybe.cli import main
from biocybe.pilot import case, dfir, graph, trust
from tests.test_nano_activity import _incident
from tests.test_pilot_continuity import _line

BIRTH = 1710000000


def _event(system, delta, kind, owner="unit", pid=555, parent=None, host="desktop"):
    when = datetime.fromtimestamp(BIRTH + delta, timezone.utc).isoformat(timespec="milliseconds")
    if system == "linux":
        return {
            "host": {"name": host, "os": {"type": "linux"}},
            "@timestamp": when,
            "event": {
                "category": ["process" if kind in ("start", "end") else kind],
                "type": [kind],
            },
            "process": {
                "entity_id": owner,
                "pid": pid,
                "parent": {"entity_id": parent},
                "args": ["sensitive"],
            },
        }
    return {
        "winlog": {
            "computer_name": host,
            "provider_name": "Microsoft-Windows-Sysmon",
            "event_id": {"start": 1, "network": 3, "end": 5, "file": 11}[kind],
            "event_data": {
                "ProcessId": str(pid),
                "ProcessGuid": owner,
                "ParentProcessGuid": parent,
                "UtcTime": when[:-6],
                "CommandLine": "sensitive",
            },
        }
    }


def _write(path, records):
    path.write_bytes(b"".join(trust.encode(row) + b"\n" for row in records))
    return path


@pytest.fixture
def journal(tmp_path):
    inc = _incident()
    inc["host"] = "host:DESKTOP"
    for i, signal in enumerate(inc["signals"]):
        signal["timestamp"] = BIRTH + 1 + i
        signal["details"]["process_created_at"] = BIRTH
    return _write(
        tmp_path.resolve() / "incident.jsonl", [{**json.loads(_line(1)), "incident": inc}]
    )


@pytest.mark.parametrize("system", ["linux", "windows"])
def test_enrichment_signed_and_scoped(tmp_path, journal, system, capsys):
    root = tmp_path.resolve()
    ev = _write(
        root / "source.jsonl",
        [
            _event(system, 4, "file", "child", 556),
            _event(system, 0, "start", parent="creator"),
            _event(system, 3, "start", "child", 556, "unit"),
            _event(system, 1, "network"),
            _event(system, -1, "start", "creator", 112),
            _event(system, 0, "start", host="other"),
            _event(system, 2, "start", "sibling", 557, "creator"),
            _event(system, 3, "network", "sibling", 557),
        ],
    )
    assert main(["dfir", "timeline", "INC-1", "--journal", str(journal), "--events", str(ev)]) == 0
    data = json.loads(capsys.readouterr().out)["graph"]
    assert data["input"]["ignored"] == 1 and data["candidate_count"] == 1
    assert not data["summary"]["has_gaps"]
    assert len(data["nodes"]) == 8 and {
        n["id"] for n in data["nodes"] if n["source"] != "nano"
    } == {f"os-{n}" for n in range(1, 6)}
    assert sorted(e["relation"] for e in data["edges"]) == [
        "candidate",
        "event",
        "event",
        "parent",
        "parent",
        "same_path",
        "socket",
    ]
    trust.generate(root / "keys")
    bundle = root / "dossier"
    case.build(journal, "INC-1", bundle, root / "keys/private.key", events=ev)
    public = root / "keys/public.hex"
    assert case.verify(bundle, public, journal, events=ev)["events_checked"]
    assert not case.verify(bundle, public)["events_checked"]
    for name in ("timeline.json", "report.html"):
        content = (bundle / name).read_text(encoding="utf-8")
        assert (
            "sensitive" not in content and "creator" not in content and "/private/" not in content
        )
    ev.write_bytes(ev.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="Export"):
        case.verify(bundle, public, journal, events=ev)


@pytest.mark.parametrize(
    "offset,kind,field",
    [
        (0.015, "start", "ambiguous"),
        (-1, "end", "ambiguous"),
        (0.5, "end", "ambiguous"),
        (0.021, "start", "unmatched"),
    ],
)
def test_unreliable_cross_source_link(journal, offset, kind, field):
    rows = [_event("linux", offset, kind, "other" if kind == "start" else "unit")]
    if field == "ambiguous":
        rows.append(_event("linux", 0, "start"))
    ev = _write(journal.parent / "events", rows)
    g = dfir.Journal(journal).reconstruct("INC-1", ev)["graph"]
    assert g[field] == 1 and g["candidate_count"] == 0 and g["summary"]["has_gaps"]


def test_limits_and_parent_lifetime(journal, monkeypatch):
    ev = _write(
        journal.parent / "events",
        [
            _event("windows", 0, "start", parent="p"),
            _event("windows", -20, "start", "p", 12),
            _event("windows", -1, "end", "p", 12),
            _event("windows", 5, "end"),
            _event("windows", 6, "network"),
            {"host": False},
        ],
    )
    data = dfir.Journal(journal)
    g = data.reconstruct("INC-1", ev)["graph"]
    assert g["input"]["invalid"] == 1 and g["ambiguous"] == 2
    assert not any(n["id"] in {"os-2", "os-5"} for n in g["nodes"])
    monkeypatch.setattr(graph, "MAX_NODES", 4)
    assert data.reconstruct("INC-1", ev)["graph"]["truncated"]
    monkeypatch.setattr(graph, "MAX_LINES", 2)
    with pytest.raises(ValueError, match="lignes"):
        data.reconstruct("INC-1", ev)


def test_demo_offline_verifiable(tmp_path, capsys):
    root = tmp_path / "demo"
    assert main(["dfir", "demo", "--out", str(root)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] and data["sources_checked"] and data["synthetic"]
    assert data["nodes"] == 12 and data["edges"] == 12
    assert not list(root.rglob("*.key"))
    report = (root / "case/report.html").read_text(encoding="utf-8")
    assert "Données de test" in report and 'class="tree"' in report
    assert "parent déclaré" in report and "à confirmer" in report
    assert main(["dfir", "demo", "--out", str(root)]) == 2
