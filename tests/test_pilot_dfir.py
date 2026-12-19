"""Essais de bout en bout sur les journaux réellement émis par BioCybe."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest

from biocybe.cli import main
from biocybe.health import write_heartbeat
from biocybe.inflammation import DangerSignal, IncidentStore, InflammationEngine
from biocybe.pilot import dfir, fleet, trust


@pytest.fixture
def journal(tmp_path):
    path = tmp_path / "events.jsonl"
    engine = InflammationEngine(store=IncidentStore(path))
    for kind in ("file_malware", "integrity_drift"):
        inc = engine.ingest(
            DangerSignal(
                kind,
                "watcher",
                70,
                entities=("file:private-name",),
                summary="<script>private-name</script>",
                mitre=("T1486",),
                details={"token": "private-name"},
            )
        )
    assert inc.status == "open" and inc.severity == "systemic"
    return path, inc.incident_id


def test_timeline_to_cli_and_fleet(journal, tmp_path, capsys):
    path, key = journal
    data = dfir.Journal(path)
    report = data.timeline(key)
    assert report["journal_sha256"] == trust.digest(path.read_bytes())
    assert report["signals"] == 2
    assert report["total_events"] == 4
    assert report["events"][0]["sha256"] == trust.digest(
        path.read_bytes().splitlines(keepends=True)[0]
    )
    assert [event["utc"] for event in report["events"]] == sorted(
        event["utc"] for event in report["events"]
    )
    assert report["missing_signals"] == 0
    assert data.recent()["incidents"][0]["id"] == key
    assert data.timeline(key, 1, 1)["events"] == report["events"][1:2]
    html = tmp_path / "case.html"
    assert main(["dfir", "timeline", key, "--journal", str(path), "--html", str(html)]) == 0
    text = html.read_text(encoding="utf-8")
    assert key in text and "T1486" in text
    assert "private-name" not in text + capsys.readouterr().out
    heartbeat = tmp_path / "heartbeat"
    assert fleet.local_report(path, heartbeat)["health"] == "degraded"
    write_heartbeat(heartbeat)
    summary = fleet.local_report(path, heartbeat)
    assert summary["health"] == "alert" and summary["alerts"][0]["id"] == key + ".systemic"
    assert "private-name" not in json.dumps(summary)


def test_partial_evidence_conflict_and_links(journal):
    path, key = journal
    record = json.loads(path.read_bytes().splitlines()[-1])
    record["incident"]["signals_total"] = 4
    record["incident"]["signals"][0]["source"] = "other"
    record["incident"]["entities"].append("host:one")
    with path.open("ab") as stream:
        stream.write(trust.encode(record) + b"\n")
        record["incident"]["incident_id"] = "case2"
        stream.write(trust.encode(record) + b"\n")
        record["incident"].update(incident_id="case3", entities=["host:one"])
        stream.write(trust.encode(record) + b"\n")
        stream.write(b"{}\n{")
    data = dfir.Journal(path)
    result = data.timeline(key)
    assert result["invalid_lines"] == 2
    assert result["missing_signals"] == 2
    assert len(result["conflicts"]) == 1
    assert data.related(key) == [{"id": "case2", "shared_entities": 1}]
    with pytest.raises(ValueError):
        data.timeline("../unknown")


def test_official_mcp_client(journal):
    pytest.importorskip("mcp")
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    path, key = journal
    env = {
        "PYTHONPATH": os.pathsep.join(
            [str(Path(__file__).resolve().parents[1] / "src"), os.getenv("PYTHONPATH", "")]
        )
    }

    async def run():
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "biocybe", "dfir", "mcp", "--journal", str(path)],
            env=env,
        )
        async with stdio_client(params) as (read, write), ClientSession(read, write) as client:
            await client.initialize()
            tools = (await client.list_tools()).tools
            assert {t.name for t in tools} == {"list_incidents", "investigate", "related_incidents"}
            assert all(t.annotations.readOnlyHint for t in tools)
            for name in ("list_incidents", "investigate", "related_incidents"):
                args = {} if name == "list_incidents" else {"incident_id": key}
                result = await client.call_tool(name, args)
                assert not result.isError and "private-name" not in str(result.content)
                if name == "investigate":
                    assert "T1486" in str(result.content)
            assert (await client.call_tool("investigate", {"incident_id": "other"})).isError
            prompt = await client.get_prompt("enquete", arguments={"incident_id": key})
            assert key in str(prompt.messages)

    asyncio.run(asyncio.wait_for(run(), timeout=30))


def test_intermediate_signals_without_extra_notifications(tmp_path):
    from biocybe.inflammation import InflammationConfig

    for enabled in (True, False):
        path = tmp_path / str(enabled)
        notifications = []
        engine = InflammationEngine(
            InflammationConfig(record_updates=enabled), store=IncidentStore(path)
        )
        engine.subscribe(lambda inc, transition, target=notifications: target.append(transition))
        for kind in ("file_malware", "integrity_drift"):
            inc = engine.ingest(DangerSignal(kind, "watcher", 90, entities=("file:one",)))
        result = dfir.Journal(path).timeline(inc.incident_id)
        assert result["signals"] == (2 if enabled else 1)
        assert notifications == ["opened"]


def test_receipts_require_pinned_policy(journal, tmp_path):
    from scripts.defense_lab import Lab

    from biocybe.pilot import case

    lab = Lab(tmp_path)
    path, incident = journal
    sid = next(
        e["id"] for e in dfir.Journal(path).timeline(incident)["events"] if e["type"] == "signal"
    )
    lab.ledger.record("thymus.match", "test", {"signal": sid})
    lab.ledger.record("thymus.match", "other", {"signal": "ffffffffffff"})
    pieces = tmp_path / "receipts"
    pieces.write_bytes(trust.encode(lab.ledger.export()))
    out = tmp_path / "case"
    public = tmp_path / "lead/public.hex"
    case.build(
        path, incident, out, tmp_path / "lead/private.key", receipts=pieces, policy=lab.policy
    )
    assert len(json.loads((out / "timeline.json").read_bytes())["defense"]) == 1
    with pytest.raises(ValueError):
        case.verify(out, public, path)
    assert case.verify(out, public, path, policy=lab.policy)["ok"]
