"""Reconstitution locale à partir de traces Nano et d'exports JSONL de l'hôte."""

from __future__ import annotations

import json
import math
from collections import defaultdict, deque
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any

from ..nanocells.profile import read_regular
from .trust import digest

MAX_BYTES = 16 * 1024 * 1024
MAX_LINES = 25000
MAX_NODES = 256
MAX_DEPTH = 8
LABELS = {
    "file": "Fichier",
    "process": "Processus",
    "network": "Connexion",
    "dns": "Requête DNS",
    "start": "Création",
    "end": "Fin du processus",
    "same_path": "même chemin observé",
    "socket": "connexion observée",
    "candidate": "PID et création compatibles, à confirmer",
    "parent": "parent déclaré",
    "event": "même identifiant de processus",
}
SYSMON = {1: "start", 3: "network", 5: "end", 11: "file", 22: "dns", 23: "file", 26: "file"}


def _text(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise ValueError("Identifiant invalide")
    return value


def _ms(value: Any, *, sysmon: bool = False) -> int:
    stamp = datetime.fromisoformat(_text(value).replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        if not sysmon:
            raise ValueError("Fuseau manquant")
        stamp = stamp.replace(tzinfo=timezone.utc)
    ms = int(stamp.timestamp() * 1000)
    if not 0 < ms < 253402300800000:
        raise ValueError("Horodatage hors plage")
    return ms


def _pid(value: Any) -> int:
    if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 10:
        value = int(value)
    if type(value) is not int or not 1 <= value <= 4294967295:
        raise ValueError("PID invalide")
    return value


def _normalize(row: dict, host: str) -> dict | None:
    if "winlog" in row:
        log = row["winlog"]
        if log.get("provider_name") != "Microsoft-Windows-Sysmon":
            return None
        name = log.get("computer_name") or row["host"]["name"]
        if _text(name).casefold() != host:
            return None
        kind = SYSMON.get(int(str(log["event_id"])))
        if not kind:
            return None
        data = log["event_data"]
        entity = _text(data["ProcessGuid"]).casefold()
        parent = data.get("ParentProcessGuid")
        return {
            "source": "sysmon",
            "kind": kind,
            "pid": _pid(data["ProcessId"]),
            "ms": _ms(data["UtcTime"], sysmon=True),
            "entity": entity,
            "parent": _text(parent).casefold() if parent and kind == "start" else None,
        }
    if _text(row["host"]["name"]).casefold() != host or row["host"]["os"]["type"] != "linux":
        return None
    proc, event = row["process"], row["event"]
    categories, types = event["category"], event.get("type", [])
    if isinstance(categories, str):
        categories = [categories]
    if isinstance(types, str):
        types = [types]
    if not isinstance(types, list) or not isinstance(categories, list):
        raise ValueError("Catégorie incorrecte")
    if "process" in categories and "start" in types:
        kind = "start"
    elif "process" in categories and "end" in types:
        kind = "end"
    elif "network" in categories:
        kind = "dns" if "dns" in row else "network"
    elif "file" in categories:
        kind = "file"
    else:
        return None
    parent = proc.get("parent", {}).get("entity_id") if kind == "start" else None
    return {
        "source": "ecs-linux",
        "kind": kind,
        "pid": _pid(proc["pid"]),
        "ms": _ms(proc.get("start", row["@timestamp"]) if kind == "start" else row["@timestamp"]),
        "entity": _text(proc["entity_id"]),
        "parent": _text(parent) if parent else None,
    }


def _events(path: Path, host: str) -> tuple[list[dict], dict]:
    raw = read_regular(path.absolute(), MAX_BYTES)
    rows = []
    bad = []
    ignored = 0
    for i, line in enumerate(raw.splitlines(), 1):
        if i > MAX_LINES:
            raise ValueError("Trop de lignes de télémétrie")
        try:
            if len(line) > 65536:
                raise ValueError("Ligne trop longue")
            item = _normalize(json.loads(line), host)
            if item is None:
                ignored += 1
                continue
            rows.append({**item, "line": i})
        except (
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            OverflowError,
            RecursionError,
            OSError,
        ):
            bad.append(i)
    return rows, {
        "sha256": digest(raw),
        "accepted": len(rows),
        "ignored": ignored,
        "invalid": len(bad),
        "invalid_lines": bad[:20],
    }


def build(report: dict, records: list[dict], events: Path | None = None) -> dict[str, Any]:
    """Un graphe par incident. Ne pas exporter PID, nom, adresse, chemin ni commande."""
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    graph: dict[str, Any] = {
        "nodes": [],
        "edges": edges,
        "candidate_count": 0,
        "unmatched": 0,
        "ambiguous": 0,
        "truncated": report["activity"]["truncated"]
        or report["activity"].get("processes_truncated", False),
    }
    evidence = {e["id"]: e for e in report["events"] if e["type"] == "signal"}
    anchors = set()
    chains = report["activity"]["chains"]
    linked = {chain[1] for chain in chains}
    pairs = [pair for pair in report["activity"].get("processes", []) if pair[1] not in linked]
    for chain in [*chains, *pairs]:
        for sid, kind in zip(chain, ("file", "process", "network")[: len(chain)], strict=True):
            e = evidence[sid]
            nodes[sid] = {
                "id": sid,
                "source": "nano",
                "kind": kind,
                "utc": e["utc"],
                "line": e["line"],
            }
        anchors.add(chain[1])
        for a, b, relation in zip(
            chain[:-1], chain[1:], ("same_path", "socket")[: len(chain) - 1], strict=True
        ):
            edge = {"from": a, "to": b, "relation": relation}
            if edge not in edges:
                edges.append(edge)
    if events is not None:
        hosts = {_text(row.get("host")).removeprefix("host:").casefold() for row in records}
        if len(hosts) != 1 or not next(iter(hosts)):
            raise ValueError("Le journal doit désigner un seul hôte")
        rows, graph["input"] = _events(events, hosts.pop())
        _enrich(graph, nodes, anchors, records, rows)
    graph["nodes"] = sorted(nodes.values(), key=lambda n: (n["utc"], n["line"], n["id"]))
    graph["summary"] = {
        "observed_chains": len(chains),
        "observed_processes": len(anchors),
        "has_gaps": bool(
            report["invalid_lines"]
            or report["missing_signals"]
            or report["conflicts"]
            or report["activity"]["incomplete"]
            or report["activity"].get("orphan_processes", 0)
            or graph["truncated"]
            or graph["ambiguous"]
            or graph["unmatched"]
            or graph.get("input", {}).get("invalid")
            or ("input" in graph and not anchors)
        ),
        "review_required": True,
    }
    return graph


def _enrich(graph: dict, nodes: dict, anchors: set, records: list[dict], rows: list[dict]) -> None:
    starts: dict[tuple, list] = defaultdict(list)
    by_pid: dict[int, list] = defaultdict(list)
    children: dict[tuple, list] = defaultdict(list)
    observed: dict[tuple, list] = defaultdict(list)
    for r in sorted(rows, key=lambda x: (x["ms"], x["line"])):
        key = (r["source"], r["entity"])
        if r["kind"] == "start":
            starts[key].append(r)
            by_pid[r["pid"]].append(r)
            if r["parent"]:
                children[(r["source"], r["parent"])].append(r)
        else:
            observed[key].append(r)

    def attach(r: dict) -> str | None:
        ref = f"os-{r['line']}"
        if ref not in nodes and len(nodes) >= MAX_NODES:
            graph["truncated"] = True
            return None
        when = datetime.fromtimestamp(r["ms"] / 1000, timezone.utc)
        nodes[ref] = {
            "id": ref,
            "source": r["source"],
            "kind": r["kind"],
            "utc": when.isoformat(timespec="microseconds").replace("+00:00", "Z"),
            "line": r["line"],
        }
        return ref

    queue: deque[tuple[dict, int]] = deque()
    selected = {}
    seen = set()
    for row in records:
        for sig in row["signals"]:
            if (
                isinstance(sig, dict)
                and isinstance(sig.get("signal_id"), str)
                and sig["signal_id"] in anchors
            ):
                selected[sig["signal_id"]] = sig
    for sid, sig in sorted(selected.items()):
        details = sig["details"]
        creation = details.get("process_created_at")
        pid = details.get("pid")
        if (
            type(pid) is not int
            or type(creation) not in (int, float)
            or not 0 < creation < 253402300800
            or not math.isfinite(creation)
        ):
            graph["unmatched"] += 1
            continue
        candidates = [
            r
            for r in by_pid[pid]
            if abs(r["ms"] - int(creation * 1000)) <= 20 and r["ms"] <= int(sig["timestamp"] * 1000)
        ]
        if not candidates:
            graph["unmatched"] += 1
            continue
        start = candidates[0]
        key = (start["source"], start["entity"])
        if (
            len(candidates) != 1
            or len(starts[key]) != 1
            or any(
                x["kind"] == "end" and x["ms"] < int(sig["timestamp"] * 1000) for x in observed[key]
            )
        ):
            graph["ambiguous"] += 1
            continue
        ref = attach(start)
        if ref:
            graph["edges"].append({"from": ref, "to": sid, "relation": "candidate"})
            graph["candidate_count"] += 1
            queue.append((start, 0))

    # Limiter l'expansion à l'ascendance et aux descendants des processus retenus.
    # Les activités des frères et soeurs n'appartiennent pas au périmètre.
    while queue:
        start, depth = queue.popleft()
        key = (start["source"], start["entity"])
        if (key, depth < 0) in seen:
            continue
        seen.add((key, depth < 0))
        root = attach(start)
        if not root:
            break
        if depth >= 0:
            end = None
            for event in observed[key]:
                if event["pid"] != start["pid"] or event["ms"] < start["ms"] or end is not None:
                    graph["ambiguous"] += 1
                    continue
                dest = attach(event)
                if not dest:
                    break
                graph["edges"].append({"from": root, "to": dest, "relation": "event"})
                if event["kind"] == "end":
                    end = event["ms"]
        relatives = []
        if depth <= 0 and start["parent"]:
            parents = starts.get((start["source"], start["parent"]), [])
            if len(parents) == 1:
                relatives.append((parents[0], -1))
            else:
                graph["unmatched"] += 1
        if depth >= 0:
            relatives.extend((child, 1) for child in children[key])
        for other, direction in relatives:
            if abs(depth) >= MAX_DEPTH or len(nodes) >= MAX_NODES:
                graph["truncated"] = True
                break
            parent, child = (other, start) if direction < 0 else (start, other)
            parent_key = (parent["source"], parent["entity"])
            if (
                parent["ms"] >= child["ms"]
                or any(x["kind"] == "end" and x["ms"] < child["ms"] for x in observed[parent_key])
                or len(starts[(other["source"], other["entity"])]) != 1
            ):
                graph["ambiguous"] += 1
                continue
            ref = attach(other)
            if not ref:
                break
            edge = {
                "from": ref if direction < 0 else root,
                "to": root if direction < 0 else ref,
                "relation": "parent",
            }
            if edge not in graph["edges"]:
                graph["edges"].append(edge)
            queue.append((other, depth + direction))


def render(graph: dict) -> str:
    if not graph["nodes"] and "input" not in graph:
        return ""
    nodes = {n["id"]: n for n in graph["nodes"]}

    def name(ref: str) -> str:
        n = nodes[ref]
        return f"{LABELS[n['kind']]} · {escape(ref)} <small>{escape(n['source'])} · ligne {n['line']} · {escape(n['utc'])}</small>"

    parts = ["<h2>Graphe des observations</h2>"]
    if info := graph.get("input"):
        parts.append(
            f"<p>Export système · {info['accepted']} événements retenus · {info['ignored']} ignorés · {info['invalid']} invalides</p>"
            f"<p>Liens à confirmer · {graph['candidate_count']} · Ambiguïtés · {graph['ambiguous']} · Références absentes · {graph['unmatched']}</p>"
            "<p>La correspondance entre les deux sources repose sur le PID et une création à 20 ms près. Elle demande une vérification humaine.</p>"
        )
    if graph["summary"]["has_gaps"]:
        parts.append(
            "<p><b>Reconstitution partielle.</b> Vérifier les lacunes avant toute conclusion.</p>"
        )
    if not graph["edges"]:
        return "".join(parts) + "<p>Aucun lien établi dans ce périmètre.</p>"
    outgoing: dict[str, list] = defaultdict(list)
    incoming = set()
    visited = set()
    for edge in graph["edges"]:
        outgoing[edge["from"]].append(edge)
        incoming.add(edge["to"])

    def branch(ref: str) -> str:
        if ref in visited:
            return f'<a href="#node-{escape(ref)}">Voir {escape(ref)}</a>'
        visited.add(ref)
        title = f'<div class="obs" id="node-{escape(ref)}">{name(ref)}</div>'
        if not outgoing[ref]:
            return title
        items = []
        for item in outgoing[ref]:
            relation = item["relation"]
            style = "hypothesis" if relation == "candidate" else "relation"
            items.append(
                f'<li><span class="{style}">{LABELS[relation]}</span>{branch(item["to"])}</li>'
            )
        return title + "<ul>" + "".join(items) + "</ul>"

    parts.append('<section class="tree" aria-label="Relations entre les observations">')
    for ref in nodes:
        if ref not in incoming:
            parts.append(branch(ref))
    parts.append(
        '</section><details class="relations"><summary>Consulter la table des relations</summary>'
        "<table><thead><tr><th>Observation</th><th>Relation</th><th>Observation associée</th></tr></thead><tbody>"
    )
    for edge in graph["edges"]:
        parts.append(
            f"<tr><td>{name(edge['from'])}</td><td>{LABELS[edge['relation']]} →</td><td>{name(edge['to'])}</td></tr>"
        )
    parts.append("</tbody></table></details>")
    return "".join(parts)
