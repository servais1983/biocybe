"""Chronologie des observations enregistrées, sans exécuter ni exposer leurs détails bruts."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any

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
                except (KeyError, TypeError, ValueError, RecursionError):
                    invalid.add(row["line"])
        events.sort(key=lambda e: (e["utc"], e["line"], e["type"]))
        return {
            "incident": key,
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
        "package_exposure": "Version visée par un avis local",
    }
    heading = "Exercice Nano · Données de test" if exercise else "Investigation locale"
    conflicts = ", ".join(report["conflicts"]) or "Aucun"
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
    @media(max-width:960px){{table,tbody,tr,td{{display:block}}thead{{display:none}}tr{{padding:14px;border:1px solid #acbdbf}}td{{padding:4px;border:0}}
      td:nth-child(4)::before{{content:"ATT&CK  ";color:#425b72;font-size:14px}}details code{{max-width:100%}}}}
    </style><header>BioCybe / {heading}</header><h1>{title}</h1>
    <p>Signaux retrouvés <b>{report["signals"]}</b> · Signaux manquants <b>{report["missing_signals"]}</b> ·
    Lignes incomplètes ou illisibles <b>{report["invalid_lines"]}</b> · Conflits <b>{escape(conflicts)}</b></p>
    <p>Les rapprochements temporels ne prouvent aucun lien de causalité.</p>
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
