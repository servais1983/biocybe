"""Registre de parc, une organisation par fichier. Les postes transmettent uniquement des données bornées."""

from __future__ import annotations

import hmac
import json
import os
import platform
import re
import secrets
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from .. import __version__
from .correlation import HEX, correlate, sightings
from .trust import NODE, digest, encode

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents(
 node TEXT PRIMARY KEY, credential TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
 seen INTEGER NOT NULL DEFAULT 0, observed INTEGER NOT NULL DEFAULT 0,
 health TEXT NOT NULL DEFAULT 'pending', platform TEXT NOT NULL DEFAULT '',
 version TEXT NOT NULL DEFAULT '', metrics TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS recent_agents ON agents(seen DESC,node);
CREATE TABLE IF NOT EXISTS alerts(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, node TEXT NOT NULL, event_id TEXT NOT NULL,
 occurred INTEGER NOT NULL, kind TEXT NOT NULL, level TEXT NOT NULL, techniques TEXT NOT NULL,
 UNIQUE(node,event_id)
);
CREATE INDEX IF NOT EXISTS recent_alerts ON alerts(node,seq DESC);
CREATE INDEX IF NOT EXISTS alert_window ON alerts(occurred DESC,seq DESC);
CREATE TABLE IF NOT EXISTS sightings(
 node TEXT NOT NULL, signal_id TEXT NOT NULL, occurred INTEGER NOT NULL,
 tag TEXT NOT NULL, PRIMARY KEY(node,signal_id)
);
CREATE INDEX IF NOT EXISTS sighting_window ON sightings(occurred DESC,node,signal_id);
CREATE TABLE IF NOT EXISTS deliveries(
 destination TEXT PRIMARY KEY, position INTEGER NOT NULL
);
"""
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_:.+-]{0,95}")
STALE = 180


def valid_node(node: str) -> None:
    if not NODE.fullmatch(node):
        raise ValueError("Identifiant de poste invalide")


def validate(data: Any, now: int) -> None:
    expected = {"platform", "version", "observed", "health", "metrics", "alerts"}
    if not isinstance(data, dict) or set(data) - {"sightings"} != expected:
        raise ValueError("Champs du rapport incorrects")
    for field in ("version", "platform"):
        if not isinstance(data[field], str) or not LABEL.fullmatch(data[field]):
            raise ValueError("Plateforme ou version incorrecte")
    if type(data["observed"]) is not int or not now - 300 <= data["observed"] <= now + 60:
        raise ValueError("Horodatage hors fenêtre")
    if data["health"] not in ("degraded", "ok", "alert"):
        raise ValueError("État invalide")
    metrics = data["metrics"]
    if (
        not isinstance(metrics, dict)
        or len(metrics) > 20
        or any(
            not LABEL.fullmatch(k) or type(v) is not int or not 0 <= v <= 10**12
            for k, v in metrics.items()
        )
    ):
        raise ValueError("Métriques invalides")
    validate_events(data, now)


def validate_events(data: dict, now: int) -> None:
    observations = data.get("sightings", [])
    if not isinstance(observations, list) or len(observations) > 64:
        raise ValueError("Nombre de rapprochements invalide")
    for item in observations:
        if (
            not isinstance(item, dict)
            or set(item) != {"id", "time", "tag"}
            or not isinstance(item["id"], str)
            or not LABEL.fullmatch(item["id"])
            or type(item["time"]) is not int
            or not 0 < item["time"] <= now + 60
            or not isinstance(item["tag"], str)
            or not HEX.fullmatch(item["tag"])
        ):
            raise ValueError("Observation invalide")
    if not isinstance(data["alerts"], list) or len(data["alerts"]) > 64:
        raise ValueError("Nombre d'alertes invalide")
    for item in data["alerts"]:
        if not isinstance(item, dict) or set(item) != {"id", "time", "kind", "level", "techniques"}:
            raise ValueError("Alerte incorrecte")
        for field in ("id", "kind"):
            if not isinstance(item[field], str) or not LABEL.fullmatch(item[field]):
                raise ValueError("Identifiant d'alerte invalide")
        if type(item["time"]) is not int or not 0 < item["time"] <= now + 60:
            raise ValueError("Date d'alerte incorrecte")
        if item["level"] not in ("local", "systemic", "resolved"):
            raise ValueError("Niveau incorrect")
        techniques = item["techniques"]
        if (
            not isinstance(techniques, list)
            or len(techniques) > 32
            or not all(
                isinstance(t, str) and re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", t)
                for t in techniques
            )
        ):
            raise ValueError("Techniques incorrectes")


class Fleet:
    def __init__(self, path: Path, *, readonly: bool = False, tenant: str | None = None):
        self.path = path
        self.readonly = readonly
        self.tenant = tenant
        if readonly:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)

    def connect(self) -> sqlite3.Connection:
        if self.readonly or self.tenant is not None:
            mode = "ro" if self.readonly else "rw"
            db = sqlite3.connect(
                self.path.resolve().as_uri() + "?mode=" + mode, uri=True, timeout=10
            )
        else:
            db = sqlite3.connect(self.path, timeout=10)
        try:
            if self.tenant is not None:
                rows = db.execute("SELECT tenant FROM fleet_scope").fetchall()
                if rows != [(self.tenant,)]:
                    raise ValueError("Registre associé à un autre client")
            elif db.execute("SELECT 1 FROM sqlite_master WHERE name='fleet_scope'").fetchone():
                raise ValueError("Utiliser --registry et --tenant pour ce parc")
        except Exception:
            db.close()
            raise
        db.row_factory = sqlite3.Row
        return db

    def enroll(self, node: str, *, rotate: bool = False) -> str:
        valid_node(node)
        secret = secrets.token_urlsafe(32)
        value = digest(secret.encode())
        with closing(self.connect()) as db, db:
            if rotate:
                if not db.execute(
                    "UPDATE agents SET credential=?,revoked=0,seen=0,observed=0,health='pending' WHERE node=?",
                    (value, node),
                ).rowcount:
                    raise ValueError("Agent inconnu")
            else:
                db.execute("INSERT INTO agents(node,credential) VALUES (?,?)", (node, value))
        return secret

    def revoke(self, node: str) -> None:
        valid_node(node)
        with closing(self.connect()) as db, db:
            if not db.execute(
                "UPDATE agents SET revoked=1,credential='' WHERE node=?", (node,)
            ).rowcount:
                raise ValueError("Agent inconnu")

    def ingest(self, node: str, token: str, data: Any) -> int:
        valid_node(node)
        now = int(time.time())
        supplied = digest(token.encode())
        with closing(self.connect()) as db, db:
            row = db.execute(
                "SELECT credential FROM agents WHERE node=? AND revoked=0", (node,)
            ).fetchone()
            if not row or not token or not hmac.compare_digest(row[0], supplied):
                raise PermissionError("Agent inconnu")
            validate(data, now)
            if not db.execute(
                """UPDATE agents SET seen=?,observed=?,health=?,platform=?,version=?,metrics=?
                      WHERE node=? AND credential=? AND revoked=0 AND observed<?""",
                (
                    now,
                    data["observed"],
                    data["health"],
                    data["platform"],
                    data["version"],
                    encode(data["metrics"]).decode(),
                    node,
                    supplied,
                    data["observed"],
                ),
            ).rowcount:
                raise ValueError("Rapport déjà reçu, ancien ou jeton révoqué")
            return self._insert_events(db, node, data, now)

    def ingest_history(self, node: str, token: str, data: Any) -> int:
        """Un rejeu ne modifie ni la fraîcheur ni la santé de l'agent."""
        valid_node(node)
        now = int(time.time())
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT credential FROM agents WHERE node=? AND revoked=0", (node,)
            ).fetchone()
            if not row or not token or not hmac.compare_digest(row[0], digest(token.encode())):
                raise PermissionError("Agent inconnu")
            if not isinstance(data, dict) or set(data) != {"alerts", "sightings"}:
                raise ValueError("Historique invalide")
            validate_events(data, now)
            if not data["alerts"] and not data["sightings"]:
                raise ValueError("Lot vide")
            return self._insert_events(db, node, data, now)

    @staticmethod
    def _insert_events(db: sqlite3.Connection, node: str, data: dict, now: int) -> int:
        if "sightings" in data:
            db.execute("DELETE FROM sightings WHERE occurred < ?", (now - 86400,))
            db.executemany(
                "INSERT OR IGNORE INTO sightings VALUES (?,?,?,?)",
                [
                    (node, s["id"], s["time"], s["tag"])
                    for s in data["sightings"]
                    if s["time"] >= now - 86400
                ],
            )
        return db.executemany(
            """INSERT OR IGNORE INTO alerts(node,event_id,occurred,kind,level,techniques)
             VALUES (?,?,?,?,?,?)""",
            [
                (node, a["id"], a["time"], a["kind"], a["level"], json.dumps(a["techniques"]))
                for a in data["alerts"]
            ],
        ).rowcount

    def overview(
        self,
        q: str = "",
        status: str = "",
        offset: int = 0,
        limit: int = 50,
        *,
        as_of: int | None = None,
    ) -> dict[str, Any]:
        if not 1 <= limit <= 200 or offset < 0 or len(q) > 63:
            raise ValueError("Pagination ou filtre invalide")
        # Seuls des fragments SQL constants sont concaténés. Les filtres passent par les paramètres.
        base = """WITH inventory AS (SELECT node,platform,version,seen,observed,metrics,
              CASE WHEN revoked THEN 'revoked' WHEN seen=0 THEN 'pending'
              WHEN seen<? THEN 'stale' ELSE health END AS state FROM agents) """
        cutoff = (int(time.time()) if as_of is None else as_of) - STALE
        where = "WHERE instr(lower(node),lower(?))>0 AND (?='' OR state=?)"
        params = (cutoff, q, status, status)
        with closing(self.connect()) as db:
            db.execute("BEGIN")
            counts = dict(
                db.execute(base + "SELECT state,count(*) FROM inventory GROUP BY state", (cutoff,))  # noqa: S608
            )
            count_sql = base + "SELECT count(*) FROM inventory " + where  # noqa: S608
            total = db.execute(count_sql, params).fetchone()[0]
            rows = db.execute(
                base  # noqa: S608
                + "SELECT * FROM inventory "
                + where
                + " ORDER BY seen DESC,node LIMIT ? OFFSET ?",
                (*params, limit, offset),
            )
            return {
                "counts": counts,
                "total": total,
                "agents": [{**dict(r), "metrics": json.loads(r["metrics"])} for r in rows],
            }

    def events(self, node: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if not 1 <= limit <= 200:
            raise ValueError("Limite invalide")
        with closing(self.connect()) as db:
            if node:
                valid_node(node)
                rows = db.execute(
                    "SELECT * FROM alerts WHERE node=? ORDER BY seq DESC LIMIT ?", (node, limit)
                )
            else:
                rows = db.execute("SELECT * FROM alerts ORDER BY seq DESC LIMIT ?", (limit,))
            return [{**dict(r), "techniques": json.loads(r["techniques"])} for r in rows]


def alert_record(inc: dict) -> dict[str, Any]:
    level = "resolved" if inc["status"] != "open" else inc["severity"]
    return {
        "id": inc["incident_id"] + "." + level,
        "time": int(inc["updated_at"]),
        "kind": (inc["kinds"] or ["incident"])[-1],
        "level": level,
        "techniques": inc["mitre"][:32],
    }


def local_report(
    journal: Path, heartbeat: Path, *, correlation_key: str | None = None
) -> dict[str, Any]:
    """Rapport borné des derniers états. Aucune commande, identité ou pièce jointe."""
    from ..health import heartbeat_is_fresh
    from ..inflammation import IncidentStore

    now = int(time.time())
    latest = IncidentStore(journal).load_latest()
    recent = sorted(latest.values(), key=lambda i: i.get("updated_at", 0))[-64:]
    alerts = [alert_record(inc) for inc in recent]
    active = sum(i.get("status") == "open" for i in latest.values())
    alive = heartbeat_is_fresh(heartbeat, max_age=120)
    report = {
        "health": "degraded" if not alive else "alert" if active else "ok",
        "platform": platform.system().lower(),
        "version": __version__,
        "observed": now,
        "metrics": {
            "open_incidents": active,
            "daemon_fresh": int(alive),
            "journal_present": int(journal.is_file()),
            "omitted_incidents": len(latest) - len(recent),
        },
        "alerts": alerts,
    }
    if correlation_key is not None:
        report["sightings"] = sightings(recent, correlation_key)
    validate(report, now)
    return report


def console_page(
    fleet: Fleet,
    data: dict[str, Any],
    q: str,
    state: str,
    offset: int,
    node: str | None,
    *,
    demo_at: int | None = None,
) -> Any:
    from datetime import datetime, timezone

    from flask import Response, render_template

    return Response(
        render_template(
            "fleet.html",
            data=data,
            tenant=fleet.tenant,
            demo=demo_at is not None,
            q=q,
            state=state,
            offset=offset,
            alerts=fleet.events(node, 20),
            links=correlate(fleet, as_of=demo_at),
            node=node,
            now=demo_at or int(time.time()),
            utc=lambda t: (
                datetime.fromtimestamp(t, timezone.utc).strftime("%d/%m %H:%M:%S") if t else "—"
            ),
        )
    )


def create_app(fleet: Fleet, admin: str) -> Any:
    """Console en lecture seule. Administration des jetons uniquement sur le serveur."""
    from datetime import timedelta

    from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for

    if len(admin) < 40:
        raise ValueError("BIOCYBE_FLEET_ADMIN doit contenir au moins 40 caractères aléatoires")
    app = Flask(__name__, static_folder=None, template_folder="views")
    app.secret_key = hmac.digest(admin.encode(), b"biocybe.console.session.v1", "sha256")
    app.config.update(
        MAX_CONTENT_LENGTH=98304,
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_NAME="biocybe_pilot",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    )

    if fleet.tenant:
        app.secret_key = hmac.digest(
            admin.encode(), encode(["biocybe.session.v2", fleet.tenant]), "sha256"
        )
        app.config.update(
            SESSION_COOKIE_NAME="biocybe_" + fleet.tenant,
            SESSION_COOKIE_PATH="/t/" + fleet.tenant + "/",
        )

    @app.after_request
    def headers(response):
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
            }
        )
        return response

    def auth():
        token = request.headers.get("Authorization", "")
        if token:
            return hmac.compare_digest(token.encode(), b"Bearer " + admin.encode())
        return session.get("viewer")

    @app.post("/v1/agents/<node>/report")
    def ingest(node):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            abort(401)
        try:
            added = fleet.ingest(node, header[7:], request.get_json())
            return jsonify(accepted=added)
        except PermissionError:
            abort(401)
        except (ValueError, TypeError, RecursionError):
            abort(400)

    @app.post("/v1/agents/<node>/history")
    def history(node):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            abort(401)
        try:
            data = request.get_json()
            accepted = fleet.ingest_history(node, header[7:], data)
            return jsonify(accepted=accepted, receipt=digest(encode([node, data])))
        except PermissionError:
            abort(401)
        except (ValueError, TypeError, RecursionError):
            abort(400)

    @app.post("/login")
    def login():
        if not hmac.compare_digest(request.form.get("token", "").encode(), admin.encode()):
            abort(401)
        session.clear()
        session.permanent = True
        session["viewer"] = True
        return redirect(url_for("show"))

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("show"))

    @app.get("/v1/agents")
    @app.get("/v1/alerts")
    @app.get("/v1/ready")
    @app.get("/v1/correlations")
    @app.get("/")
    def show():
        if not auth():
            if request.path != "/":
                abort(401)
            return render_template("fleet.html", data=None, tenant=fleet.tenant)
        try:
            q = request.args.get("q", "")
            state = request.args.get("state", "")
            offset = int(request.args.get("offset", 0))
            node = request.args.get("node")
            if request.path == "/v1/correlations":
                return jsonify(
                    correlate(
                        fleet,
                        int(request.args.get("window", 900)),
                        int(request.args.get("minimum", 2)),
                    )
                )
            if request.path == "/v1/ready":
                try:
                    with closing(fleet.connect()) as db:
                        db.execute("SELECT seq FROM alerts ORDER BY seq DESC LIMIT 1").fetchone()
                        db.execute("SELECT node FROM agents LIMIT 1").fetchone()
                    return jsonify(ready=True)
                except (sqlite3.Error, ValueError, OSError):
                    return jsonify(ready=False), 503
            if request.path == "/v1/alerts":
                return jsonify(fleet.events(node))
            data = fleet.overview(q, state, offset)
            if request.path != "/":
                return jsonify(data)
            return console_page(fleet, data, q, state, offset, node)
        except (ValueError, OverflowError):
            abort(400)

    return app


def serve(fleet: Fleet, port: int) -> None:
    app = create_app(fleet, os.getenv("BIOCYBE_FLEET_ADMIN", ""))
    serve_app(app, port)


def serve_app(app: Any, port: int) -> None:
    from waitress import serve as start

    start(app, host="127.0.0.1", port=port, threads=8, max_request_body_size=98304)
