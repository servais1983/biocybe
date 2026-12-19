"""Chronologie des observations enregistrées, sans exécuter ni exposer leurs détails bruts."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any

from . import activity, graph
from .trust import digest, encode, save_new

LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:+-]{0,95}")

# Liste fermée commune aux vues JSON, HTML et MCP. Ni contenu, ni chemins,
# ni empreintes des fichiers du poste dans les synthèses d'investigation.
NANO_FACTS = {
    "state": {
        "modified": "Contenu modifié",
        "missing": "Fichier absent",
        "unavailable": "Contrôle impossible",
    },
    "memory": {
        "confirmed_malicious": "Empreinte malveillante confirmée localement",
        "confirmed_benign": "Empreinte bénigne confirmée localement",
        "peer_corroborated": "Avis concordants de plusieurs clés, qualification locale en attente",
        "peer_unreviewed": "Avis transmis par un pair en attente de qualification locale",
    },
    "recovery": {
        "verified": "Copie du coffre vérifiée",
        "invalid": "Copie ou manifeste non vérifiable",
        "mismatch": "Référence de récupération différente du profil",
        "absent": "Aucune copie référencée",
    },
}


def _nano_facts(signal: dict[str, Any]) -> dict[str, Any]:
    if signal.get("observe_only") is not True or not signal["source"].startswith("nano."):
        return {}
    details = signal.get("details")
    facts: dict[str, Any] = {"observe_only": True}
    if isinstance(details, dict):
        for field, labels in NANO_FACTS.items():
            value = details.get(field)
            if isinstance(value, str) and value in labels:
                facts[field] = value
        if signal["source"] == "nano.behavior" and details.get("metric") in (
            "processes",
            "memory_percent",
            "sent_kib_s",
        ):
            fields = ("value", "threshold", "median", "samples")
            if all(
                type(details.get(k)) in (int, float) and 0 <= details[k] <= 10**12 for k in fields
            ):
                facts["behavior"] = {k: details[k] for k in ("metric", *fields)}
                if details.get("joint") is True:
                    facts["behavior"]["joint"] = True
        if details.get("decoy_corroborated") is True:
            facts["decoy_corroborated"] = True
    return {"nano": facts}


def utc(value: Any) -> str:
    if type(value) not in (int, float) or not 0 <= value < 253402300799:
        raise ValueError("Horodatage invalide")
    return (
        datetime.fromtimestamp(value, timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def label(value: Any) -> str:
    if not isinstance(value, str) or not LABEL.fullmatch(value):
        raise ValueError("Libellé invalide")
    return value


class Journal:
    """Un instantané par lecture. Les corrélations sont des pistes à vérifier."""

    def __init__(self, path: Path):
        self.rows: dict[str, list[dict[str, Any]]] = {}
        self.entities: dict[str, set[str]] = {}
        self.invalid: list[int] = []
        checksum = hashlib.sha256()
        with path.open("rb") as stream:
            for number, raw in enumerate(stream, 1):
                checksum.update(raw)
                try:
                    record = json.loads(raw)
                    inc = record["incident"]
                    key = label(inc["incident_id"])
                    entities = inc.get("entities", [])
                    if not isinstance(entities, list) or not all(
                        isinstance(s, str) for s in entities
                    ):
                        raise ValueError("Entités invalides")
                    total = inc.get("signals_total", 0)
                    if (
                        type(total) is not int
                        or total < 0
                        or not isinstance(inc.get("signals", []), list)
                    ):
                        raise ValueError("Compteur invalide")
                    entry = {
                        "host": inc.get("host"),
                        "line": number,
                        "sha256": digest(raw),
                        "utc": utc(record["ts"]),
                        "kind": label(record["transition"]),
                        "severity": label(inc["severity"]),
                        "status": label(inc["status"]),
                        "signals": inc.get("signals", []),
                        "total": total,
                    }
                except (KeyError, AttributeError, TypeError, ValueError, RecursionError):
                    self.invalid.append(number)
                    continue
                self.rows.setdefault(key, []).append(entry)
                self.entities.setdefault(key, set()).update(
                    v for v in entities if v and not v.startswith("host:")
                )
        self.sha256 = checksum.hexdigest()

    def recent(self, limit: int = 20) -> dict[str, Any]:
        if not 1 <= limit <= 50:
            raise ValueError("Limite entre 1 et 50")
        items = [
            {"id": key, **{k: rows[-1][k] for k in ("severity", "status", "utc", "line")}}
            for key, rows in self.rows.items()
        ]
        return {
            "sha256": self.sha256,
            "invalid_lines": len(self.invalid),
            "incidents": sorted(items, key=lambda x: x["line"], reverse=True)[:limit],
        }

    def related(self, key: str) -> list[dict[str, Any]]:
        if key not in self.entities:
            raise ValueError("Incident inconnu")
        matches: list[dict[str, Any]] = []
        for other, entities in self.entities.items():
            overlap = entities & self.entities[key]
            if other != key and overlap:
                matches.append({"id": other, "shared_entities": len(overlap)})
        return sorted(matches, key=lambda item: (-item["shared_entities"], item["id"]))[:20]

    def timeline(self, key: str, offset: int = 0, limit: int | None = None) -> dict[str, Any]:
        if key not in self.rows or offset < 0 or (limit is not None and not 1 <= limit <= 100):
            raise ValueError("Incident ou page introuvable")
        events = []
        facts = []
        seen: dict[str, str] = {}
        conflicts: set[str] = set()
        invalid: set[int] = set(self.invalid)
        expected = 0
        for row in self.rows[key]:
            expected = max(expected, row["total"])
            evidence = {"line": row["line"], "sha256": row["sha256"]}
            events.append(
                {
                    **evidence,
                    "type": "transition",
                    "utc": row["utc"],
                    "kind": row["kind"],
                    "status": row["status"],
                    "severity": row["severity"],
                }
            )
            for signal in row["signals"]:
                try:
                    sid = label(signal["signal_id"])
                    fingerprint = digest(encode(signal))
                    if sid in seen:
                        if seen[sid] != fingerprint:
                            conflicts.add(sid)
                        continue
                    tech = signal.get("mitre", [])
                    if not isinstance(tech, list):
                        raise ValueError("Techniques invalides")
                    events.append(
                        {
                            **evidence,
                            "type": "signal",
                            "id": sid,
                            "utc": utc(signal["timestamp"]),
                            "source": label(signal["source"]),
                            "kind": label(signal["kind"]),
                            "correlation": label(signal.get("correlation", "unknown")),
                            "techniques": [label(t) for t in tech[:32]],
                            **_nano_facts(signal),
                        }
                    )
                    seen[sid] = fingerprint
                    if ctx := activity.project(signal):
                        facts.append(
                            {
                                "signal_id": sid,
                                "kind": signal["kind"],
                                "occurred_ms": int(signal["timestamp"] * 1000),
                                "context": ctx,
                            }
                        )
                except (KeyError, TypeError, ValueError, RecursionError):
                    invalid.add(row["line"])
        events.sort(key=lambda e: (e["utc"], e["line"], e["type"]))
        # L'analyse porte sur l'incident entier, indépendamment de la page demandée.
        facts.sort(key=lambda s: (s["occurred_ms"], s["signal_id"]))
        return {
            "incident": key,
            "activity": activity.resolve(
                [f for f in facts if f["signal_id"] not in conflicts], limit=activity.CASE_LIMIT
            ),
            "journal_sha256": self.sha256,
            "signals": len(seen),
            "missing_signals": max(0, expected - len(seen)),
            "invalid_lines": len(invalid),
            "first_invalid_lines": sorted(invalid)[:20],
            "conflicts": sorted(conflicts)[:20],
            "total_events": len(events),
            "offset": offset,
            "events": events[offset : None if limit is None else offset + limit],
        }

    def reconstruct(self, key: str, events: Path | None = None) -> dict[str, Any]:
        report = self.timeline(key)
        report["related"] = self.related(key)
        report["graph"] = graph.build(report, self.rows[key], events)
        return report


def html_report(report: dict[str, Any], path: Path, *, exercise: bool = False) -> None:
    title = escape(report["incident"])
    names = {
        "opened": "Ouverture",
        "updated": "Mise à jour",
        "escalated": "Escalade",
        "resolved": "Résolution",
        "ransomware_burst": "Modifications en rafale",
        "integrity_drift": "Écart d'intégrité",
        "local": "Local",
        "systemic": "Systémique",
        "regeneration": "Régénération",
        "decoy_tamper": "Altération du leurre",
        "integrity_change": "Écart sur un fichier surveillé",
        "reference_unavailable": "Référence inaccessible",
        "process_path_drift": "Processus au chemin modifié",
        "drift_connection": "Connexion TCP hors boucle locale",
        "behavior_surge": "Hausse persistante",
        "nano.behavior": "Profil local",
        "package_exposure": "Version visée par un avis local",
    }
    heading = "Exercice Nano · Données de test" if exercise else "Investigation locale"
    conflicts = ", ".join(report["conflicts"]) or "Aucun"
    summary = ""
    if review := report.get("review"):
        sources = escape(" · ".join(review["sources"]) or "Aucune source lisible")
        summary = f"<h2>Périmètre</h2><p>{escape(review['start'])} → {escape(review['end'])}</p><p>{sources}</p>"
        if review["gaps_detected"]:
            summary += "<p><b>Lacunes ou conflits détectés.</b> Comparer les lignes avec la copie conservée avant de conclure.</p>"
        if related := report.get("related"):
            summary += (
                "<p>Entités communes avec " + escape(", ".join(r["id"] for r in related)) + "</p>"
            )
        if links := report.get("fleet"):
            summary += "<h2>Rapprochements du parc sur 24 h</h2>"
            if links.get("tenant"):
                summary += f"<p>Client <b>{escape(links['tenant'])}</b></p>"
            if not links["matches"]:
                summary += "<p>Aucune correspondance dans les résultats consultés.</p>"
            if links["truncated"]:
                summary += "<p>Résultats partiels.</p>"
            for match in links["matches"]:
                label = match.get("label") or (
                    "Même contenu" if match["basis"] == "file" else match["criterion"]
                )
                summary += f"<p><b>{escape(label)} · {match['hosts']} postes</b></p>"
                for ev in match["evidence"]:
                    reference = " → ".join(ev.get("chain") or [ev["reference"]])
                    summary += f"<small>{utc(ev['time'])} · {escape(ev['node'])} · {escape(reference)}</small>"
    if receipts := report.get("defense"):
        summary += "<h2>Décisions signées de défense</h2>"
        for item in receipts:
            body = item["body"]
            summary += f"<p>#{body['seq']} · {escape(body['kind'])} · {utc(body['utc'])}</p>"
            if "host" in body["data"]:
                score = body["data"]["host"]
                summary += f"<p>Dommage sur le poste {score['total']}/100 · simulation</p>"
                summary += f"<pre>{escape(json.dumps(score['points'], indent=2))}</pre>"
    if links_nano := report.get("activity"):
        if (
            links_nano["chains"]
            or links_nano["incomplete"]
            or links_nano["outside_window"]
            or links_nano.get("orphan_processes")
        ):
            summary += f"<h2>Liens observés par Nano</h2><p>{activity.CAUTION}</p>"
            for file_id, proc_id, net_id in links_nano["chains"]:
                summary += (
                    f"<p>Fichier <code>{escape(file_id)}</code> → "
                    f"processus <code>{escape(proc_id)}</code> → "
                    f"connexion <code>{escape(net_id)}</code></p>"
                )
            summary += (
                f"<small>Liens incomplets ou incohérents · {int(links_nano['incomplete'])}"
                f" · Processus sans référence cohérente au fichier · {int(links_nano.get('orphan_processes', 0))}"
                f" · Hors des cinq minutes · {int(links_nano['outside_window'])}</small>"
            )
            if links_nano["truncated"]:
                summary += (
                    f"<p>Affichage limité aux {activity.CASE_LIMIT} derniers rapprochements.</p>"
                )
    if "graph" in report:
        summary += graph.render(report["graph"])
    lines = [
        f"""<!doctype html><html lang="fr"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
    <title>BioCybe · {title}</title><style>
    body{{font:16px system-ui;color:#162d3f;margin:5% auto;padding:0 4%;max-width:1180px;overflow-wrap:anywhere}}
    h1,header,b{{color:#04665f}}header{{font-weight:600}}table{{border-collapse:collapse;width:100%}}
    td,th{{text-align:left;padding:1em;border-bottom:1px solid #acbdbf}}
    th{{background:#163649;color:white;overflow-wrap:normal}}summary{{cursor:pointer;color:#04665f}}tr:nth-child(even){{background:#edf6f6}}
    small{{display:block;margin-top:4px;color:#425b72}}details{{max-width:19em}}code,time{{font:14px monospace}}
    time,summary{{white-space:nowrap}}td:nth-child(3){{min-width:9em}}details code{{display:block;max-width:23ch;margin-top:6px}}
    .tree{{background:#f4f8fa;border-radius:12px;padding:1em;margin:1.2em 0;overflow:auto;max-height:46em}}
    .tree ul{{list-style:none;border-left:2px solid #82b4b1;padding-left:1.25em;margin:.4em 0 1em .85em}}
    .tree li{{margin:.55em 0;position:relative}}.tree li::before{{content:"";position:absolute;top:.65em;left:-1.25em;width:1em;border-top:2px solid #82b4b1}}
    .tree .obs{{background:white;border:1px solid #cde0e3;padding:.6em 1em;border-radius:8px;max-width:30em;font-weight:600;min-width:14em}}
    .tree .obs:target{{outline:3px solid #138976}}.tree small{{font-weight:400}}
    .tree span{{font-size:.85em;color:#04665f;display:block;margin-bottom:.3em}}
    .tree .hypothesis{{color:#8e4403;font-weight:bold}}.relations{{max-width:100%;margin-bottom:2em}}
    @media print{{.tree{{max-height:none;overflow:visible}}.tree .obs{{break-inside:avoid}}}}
    @media(max-width:960px){{table,tbody,tr,td{{display:block}}thead{{display:none}}tr{{padding:14px;border:1px solid #acbdbf}}td{{padding:4px;border:0}}
      td:nth-child(4)::before{{content:"ATT&CK  ";color:#425b72;font-size:14px}}details code{{max-width:100%}}}}
    </style><header>BioCybe / {heading}</header><h1>{title}</h1>
    <p>Signaux retrouvés <b>{report["signals"]}</b> · Signaux manquants <b>{report["missing_signals"]}</b> ·
    Lignes incomplètes ou illisibles <b>{report["invalid_lines"]}</b> · Conflits <b>{escape(conflicts)}</b></p>
    {summary}<p>Les rapprochements temporels ne prouvent aucun lien de causalité.</p>
    <table><thead><tr><th>Heure UTC</th><th>Observation</th><th>Origine ou gravité</th><th>ATT&amp;CK</th><th>Preuve</th></tr></thead><tbody>"""
    ]
    for item in report["events"]:
        stamp = escape(item["utc"])
        kind = item["kind"]
        source = item.get("source", item.get("severity", ""))
        detail = escape(kind + " " + item.get("id", ""))
        context = ""
        if nano := item.get("nano"):
            notes = ["Observation seule"]
            notes.extend(labels[nano[k]] for k, labels in NANO_FACTS.items() if k in nano)
            if fact := nano.get("behavior"):
                if fact.get("joint"):
                    notes.append("Seuil conjoint sur plusieurs métriques")
                metric = {
                    "processes": "Processus",
                    "memory_percent": "Mémoire (%)",
                    "sent_kib_s": "Émission (Kio/s)",
                }[fact["metric"]]
                notes.append(
                    f"{metric} {fact['value']} · médiane {fact['median']} · seuil {fact['threshold']} · {fact['samples']} mesures"
                )
            if nano.get("decoy_corroborated"):
                notes.append("Leurre et autre fichier touchés dans le même dossier")
            context = "<small>" + escape(" · ".join(notes)) + "</small>"
        techniques = escape(" · ".join(item.get("techniques", []))) or "—"
        lines.append(f"""<tr><td><time>{stamp[11:]}<small>{stamp[:10]}</small></time></td>
        <td><b>{escape(names.get(kind, kind))}</b><small>{detail}</small>{context}</td>
        <td>{escape(names.get(source, source))}</td><td>{techniques}</td>
        <td><details><summary>Ligne {int(item["line"])} · SHA-256</summary>
        <code>{escape(item["sha256"])}</code></details></td></tr>""")
    lines.append(
        f"""</tbody></table><p>SHA-256 du journal <code>{escape(report["journal_sha256"])}</code></p></html>"""
    )
    save_new(path, "".join(lines).encode())
