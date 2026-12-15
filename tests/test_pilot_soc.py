"""Recette du SOC sur deux parcs temporaires, sans collecteur externe."""

from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager

import pytest

from biocybe.cli import main
from biocybe.nanocells.behavior import Behavior, configured
from biocybe.pilot import fleet, ha, sequences, soc, tenants, trust
from tests.test_pilot_continuity import _alert, _bearer, _line
from tests.test_pilot_fleet import localhost_tls

API = "/t/nord/v1/investigations"
WEB = "/t/nord/soc"
PAIR = {"node": "pc01", "incident": "INC-1"}
TAKE = {**PAIR, "action": "take", "revision": 0, "note": ""}


def _site(root, monkeypatch, replica=False):
    root.mkdir()
    prefix = "BACK_" if replica else "MAIN_"
    users = {"alice": "analyst", "bob": "analyst", "lea": "lead", "visiteur": "viewer"}
    spec = {
        "admin_env": prefix + "VIEW",
        "users": {
            name: {"role": role, "token_env": prefix + name.upper()} for name, role in users.items()
        },
    }
    for name in [*users, "view"]:
        monkeypatch.setenv(prefix + name.upper(), secrets.token_urlsafe(32))
    if replica:
        spec["replica_env"] = "BACK_SYNC"
        monkeypatch.setenv("BACK_SYNC", secrets.token_urlsafe(32))
    path = root / "clients.json"
    path.write_bytes(trust.encode({"nord": spec}))
    directory = tenants.Directory(path)
    directory.initialize("nord")
    return directory


def _client(directory):
    pytest.importorskip("flask")
    from werkzeug.test import Client
    from werkzeug.wrappers import Response

    return Client(directory.app(), Response)


def _auth(name="alice", prefix="MAIN_"):
    return _bearer(os.environ[prefix + name.upper()])


def _seed(directory):
    db = directory.open("nord")
    token = db.enroll("pc01")
    events = [
        {**_alert("INC-1." + level), "level": level} for level in ("local", "systemic", "resolved")
    ]
    db.ingest_history("pc01", token, {"alerts": events, "sightings": []})
    return db, token


def test_access_and_decisions(tmp_path, monkeypatch):
    site = _site(tmp_path / "main", monkeypatch)
    db, token = _seed(site)
    client = _client(site)
    assert client.get(API).status_code == 401
    assert client.get(API, headers=_bearer(token)).status_code == 401
    for name in ("visiteur", "view"):
        assert client.get(WEB, headers=_auth(name)).status_code == 403
        assert client.post(API, json=TAKE, headers=_auth(name)).status_code == 403
    assert client.get(API, headers=_auth(), query_string={"node": "pc01"}).status_code == 400
    assert (
        client.get(API, headers=_auth(), query_string={**PAIR, "node": "pc02"}).status_code == 404
    )
    cases = client.get(API, headers=_auth()).json["cases"]
    assert len(cases) == 1 and cases[0]["transitions"] == 3 and cases[0]["state"] == "new"
    for extra in (
        {"actor": "lea"},
        {"role": "lead"},
        {"revision": False},
        {"note": "x" * 513},
        {"action": "erase"},
    ):
        assert client.post(API, headers=_auth(), json={**TAKE, **extra}).status_code == 400
    assert client.post(API, headers=_auth(), json=TAKE).json["owner"] == "alice"
    assert client.post(API, headers=_auth("bob"), json=TAKE).status_code == 409
    assert client.post(API, headers=_auth("bob"), json={**TAKE, "revision": 1}).status_code == 403
    change = {**TAKE, "revision": 1, "action": "close", "note": "Incident documenté"}
    assert client.post(API, headers=_auth(), json=change).status_code == 403
    assert client.post(API, headers=_auth("lea"), json=change).json["state"] == "closed"
    assert client.get(API + "?state=open", headers=_auth()).json["cases"] == []
    assert (
        client.post(
            API, headers=_auth(), json={**change, "action": "note", "revision": 2}
        ).status_code
        == 409
    )
    assert (
        client.post(
            API, headers=_auth("lea"), json={**change, "action": "reopen", "revision": 2}
        ).json["owner"]
        == "lea"
    )
    detail = client.get(API, headers=_auth(), query_string=PAIR).json["detail"]
    assert [r["actor"] for r in detail["reviews"]] == ["lea", "lea", "alice"]
    assert detail["reviews"][0]["previous"] == detail["reviews"][1]["hash"]
    db.revoke("pc01")
    assert client.get(API, headers=_auth(), query_string=PAIR).status_code == 404
    assert client.post(API, headers=_auth(), json=TAKE).status_code == 404


def test_form_session_and_replica(tmp_path, monkeypatch):
    site = _site(tmp_path / "main", monkeypatch)
    _seed(site)
    client = _client(site)
    login = client.post("/t/nord/login", data={"token": os.environ["MAIN_ALICE"]})
    assert "HttpOnly" in login.headers["Set-Cookie"]
    assert WEB in client.get("/t/nord/").text
    page = client.get(WEB, query_string=PAIR)
    assert 'value="close"' not in page.text and "Résolution du poste" in page.text
    csrf = re.search(r'name="csrf" type="hidden" value="([^"]+)"', page.text)[1]
    assert client.post(WEB, data=TAKE).status_code == 403
    assert client.post(API, json=TAKE).status_code == 403
    assert client.get(WEB, headers=_bearer("bad")).status_code == 401
    change = {**TAKE, "csrf": csrf, "note": "<script>test</script>"}
    assert client.post(WEB, data=change).status_code == 303
    page = client.get(WEB, query_string=PAIR)
    assert "&lt;script&gt;" in page.text and "<script>" not in page.text
    assert client.post(WEB, data=change).status_code == 409
    assert client.post("/t/nord/logout").status_code == 302
    assert client.get(WEB).status_code == 401
    standby = _site(tmp_path / "other", monkeypatch, True)
    _seed(standby)
    readonly = _client(standby)
    assert readonly.get(WEB, headers=_auth()).status_code == 401
    lead = _auth("lea", "BACK_")
    assert "Lecture seule" in readonly.get(WEB, headers=lead, query_string=PAIR).text
    assert readonly.post(API, headers=lead, json=TAKE).status_code == 403


def test_concurrent_review(tmp_path, monkeypatch):
    db, _ = _seed(_site(tmp_path / "primary", monkeypatch))

    def take(name):
        try:
            return soc.review(db, name, "analyst", TAKE)["revision"]
        except soc.Conflict:
            return 0

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(take, ["alice", "bob"])) == [0, 1]


@pytest.mark.parametrize(
    "bad",
    [
        {"role": "root", "token_env": "XXX"},
        {"role": "lead", "token_env": "VIEW"},
        {"role": "viewer"},
        {"role": "analyst", "token_env": "bad"},
    ],
)
def test_bad_accounts(tmp_path, bad):
    config = tmp_path / "registry"
    config.write_bytes(trust.encode({"nord": {"admin_env": "VIEW", "users": {"alice": bad}}}))
    with pytest.raises(ValueError):
        tenants.Directory(config)


def test_shared_credentials_rejected(tmp_path, monkeypatch):
    site = _site(tmp_path / "a", monkeypatch, True)
    monkeypatch.setenv("BACK_SYNC", os.environ["BACK_LEA"])
    with pytest.raises(ValueError):
        _client(site)


def test_replication_is_atomic_and_scoped(tmp_path, monkeypatch):
    primary = _site(tmp_path / "a", monkeypatch)
    standby = _site(tmp_path / "b", monkeypatch, True)
    db, _ = _seed(primary)
    other = standby.open("nord")
    first = soc.review(db, "alice", "analyst", TAKE)
    second = soc.review(
        db, "lea", "lead", {**TAKE, "revision": 1, "action": "close", "note": "Fait"}
    )
    url = "/t/nord/v1/replica/reviews"
    client = _client(standby)
    payload = {"tenant": "nord", "entries": [first, second]}
    auth = _auth("sync", "BACK_")
    assert _client(primary).post(url, headers=auth, json=payload).status_code == 404
    assert client.post(url, headers=_auth("lea", "BACK_"), json=payload).status_code == 401
    assert client.post(url, headers=auth, json={**payload, "tenant": "sud"}).status_code == 400
    corrupt = {**payload, "entries": [first, {**second, "note": "différent"}]}
    assert client.post(url, headers=auth, json=corrupt).status_code == 409
    assert client.post(url, headers=auth, json={"tenant": "nord", "entries": []}).json["seq"] == 0
    for _ in range(2):
        assert client.post(url, headers=auth, json=payload).json == {
            "seq": 2,
            "hash": second["hash"],
        }
    assert client.post(url, headers=auth, json=corrupt).status_code == 409
    assert not soc.investigations(other)["cases"]
    _seed(standby)
    assert soc.investigations(other)["cases"][0]["state"] == "closed"


def _signal(ident, kind, ts, details=None):
    return {
        "signal_id": ident,
        "kind": kind,
        "timestamp": ts,
        "observe_only": True,
        "source": "nano.behavior" if kind == "behavior_surge" else "nano.integrity",
        "details": {
            "observed_sha256": "a" * 64,
            "path": "/private/secret",
            "pid": 123,
            **(details or {}),
        },
    }


def _journal():
    record = json.loads(_line(1))
    now = time.time() - 60
    record["incident"]["signals"] = [
        _signal(f"sig{i}", kind, now + i)
        for i, kind in enumerate(("integrity_change", "process_path_drift", "drift_connection"))
    ]
    return trust.encode(record) + b"\n"


def test_minimized_evidence_and_peers(tmp_path):
    db = fleet.Fleet(tmp_path / "db")
    one, two = db.enroll("pc01"), db.enroll("pc02")
    facts = sequences.extract(json.loads(_journal())["incident"])
    assert "secret" not in str(facts) and "pid" not in str(facts) and "a" * 64 not in str(facts)
    link = {"id": "sig0", "time": int(time.time()), "tag": "a" * 64}
    batch = {"alerts": [_alert("INC-1.local")], "facts": facts, "sightings": [link]}
    for extra in (
        {"context": {"path": "/x"}},
        {"incident": "other"},
        {"ms": -1},
        {"kind": "other"},
        {"id": "x/y"},
    ):
        with pytest.raises(ValueError):
            db.ingest_history("pc01", one, {**batch, "facts": [{**facts[0], **extra}]})
    assert not db.events()
    db.ingest_history("pc01", one, batch)
    db.ingest_history("pc02", two, {**batch, "facts": []})
    detail = soc.investigations(db, **PAIR)["detail"]
    assert detail["sequences"][0]["rule"] == "path_activity"
    assert detail["peers"][0]["node"] == "pc02"
    db.revoke("pc02")
    assert not soc.investigations(db, **PAIR)["detail"]["peers"]


def test_joint_measurements_and_correlation(tmp_path):
    model = configured(
        {
            "behavior": {"enabled": True, "joint": True, "db": str(tmp_path / "model")},
            "sha256": "abc",
        },
        60,
    )
    old = Behavior(tmp_path / "old", "abc", 60)
    for probe in (model, old):
        for _ in range(30):
            assert not probe.observe((100, 40, 0), learn=True)
        for _ in range(4):
            assert not probe.observe((115, 40, 0), learn=False)
        probe.reset()
        for _ in range(2):
            assert not probe.observe((115, 50, 0), learn=True)
    assert not old.observe((115, 50, 0), learn=True)
    pair = model.observe((115, 50, 0), learn=True)
    assert len(pair) == 2 and all(r["joint"] for r in pair) and model.samples == 30
    assert not model.observe((100, 40, 0), learn=True)
    with pytest.raises(ValueError):
        configured({"behavior": {"enabled": True, "joint": "yes"}}, 60)
    db = fleet.Fleet(tmp_path / "db")
    token = db.enroll("pc01")
    stamp = int(time.time())

    def ingest(num, ts, context):
        event = f"INC-{num}"
        facts = sequences.extract(
            {
                "incident_id": event,
                "signals": [_signal("sig" + str(num), "behavior_surge", ts, context)],
            }
        )
        db.ingest_history(
            "pc01", token, {"alerts": [_alert(event + ".local")], "facts": facts, "sightings": []}
        )

    ingest(1, stamp - 301, pair[0])
    ingest(2, stamp, pair[1])
    assert not soc.investigations(db, **PAIR)["detail"]["sequences"]
    ingest(3, stamp - 1, pair[1])
    assert soc.investigations(db, **PAIR)["detail"]["sequences"][0]["rule"] == "joint_metrics"
    with pytest.raises(ValueError):
        ingest(4, stamp, {**pair[1], "metric": "private"})


@contextmanager
def _https(site, cert, key, mode):
    from werkzeug.serving import make_server
    from werkzeug.wrappers import Response

    app = site.app()

    def router(environ, start_response):
        path = environ["PATH_INFO"]
        if mode.get("down"):
            return Response(status=503)(environ, start_response)
        if path.endswith(mode.get("drop", "!")):
            # Effectuer l'écriture puis perdre sa réponse avant le retour au poste.
            reply = Response.from_app(app, environ)
            assert reply.status_code == 200
            if path.endswith("/replica/reviews") and not reply.json["seq"]:
                return reply(environ, start_response)
            # Succès apparent suivi d'une coupure au milieu du corps HTTP.
            start_response(
                "200 OK", [("Content-Type", "application/json"), ("Content-Length", "120")]
            )
            return [b'{"accepted":']
        return app(environ, start_response)

    server = make_server("127.0.0.1", 0, router, ssl_context=(cert, key))
    worker = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    worker.start()
    try:
        yield f"https://127.0.0.1:{server.server_port}/t/nord"
    finally:
        server.shutdown()
        worker.join(timeout=3)
        server.server_close()


@pytest.mark.integration
@pytest.mark.parametrize("linked", [False, True])
def test_failover_replay_and_sync_over_https(tmp_path, monkeypatch, capsys, linked):
    pytest.importorskip("flask")
    primary = _site(tmp_path / "main", monkeypatch)
    standby = _site(tmp_path / "other", monkeypatch, True)
    db, other = primary.open("nord"), standby.open("nord")
    monkeypatch.setenv("BIOCYBE_AGENT_TOKEN", db.enroll("pc01"))
    monkeypatch.setenv("BIOCYBE_SECONDARY_TOKEN", other.enroll("pc01"))
    monkeypatch.setenv("BIOCYBE_SOC_TOKEN", os.environ["MAIN_ALICE"])
    monkeypatch.setenv("BIOCYBE_SOC_SECONDARY_TOKEN", os.environ["BACK_ALICE"])
    monkeypatch.setenv("BIOCYBE_REPLICA_TOKEN", os.environ["BACK_SYNC"])
    cert, key = localhost_tls(tmp_path)
    journal = tmp_path / "journal"
    record = json.loads(_journal())
    if linked:
        for i, (signal, cell) in enumerate(
            zip(record["incident"]["signals"], ("integrity", "sentinel", "network"), strict=True)
        ):
            signal["signal_id"] = f"{i:012x}"
            signal["source"] = "nano." + cell
            if i:
                signal["details"]["parent_signal_id"] = f"{i - 1:012x}"
            else:
                signal["details"]["state"] = "modified"
    journal.write_bytes(trust.encode(record) + b"\n")
    heartbeat = tmp_path / "beat"
    heartbeat.touch()
    root = tmp_path / "queues"
    a, b = {"drop": "/history"}, {}
    # Un cycle par seconde du point de vue du registre, sans temporisation du test.
    ticks = iter(range(int(time.time()) - 10, int(time.time())))

    def report(*args):
        return {**fleet.local_report(*args), "observed": next(ticks)}

    monkeypatch.setattr(ha, "local_report", report)

    def cli(cmd, code=0):
        status = main(["fleet", *cmd])
        out = capsys.readouterr()
        assert status == code, (out.out, out.err)
        for name in ("BIOCYBE_AGENT_TOKEN", "BIOCYBE_SECONDARY_TOKEN", "BIOCYBE_REPLICA_TOKEN"):
            assert os.environ[name] not in out.err + out.out
        return json.loads(out.out) if out.out else None

    with _https(primary, cert, key, a) as first, _https(standby, cert, key, b) as second:
        common = ["--url", first, "--secondary", second, "--ca", cert, "--secondary-ca", cert]
        mirror = [
            "mirror",
            *common,
            "--node",
            "pc01",
            "--outbox",
            str(root),
            "--journal",
            str(journal),
            "--heartbeat",
            str(heartbeat),
            "--link-activity" if linked else "--context",
        ]
        watch = ["watch", *common, "--node", "pc01", "--incident", "INC-1"]
        sync = [
            "sync-reviews",
            "--registry",
            str(primary.root / "clients.json"),
            "--tenant",
            "nord",
            "--url",
            second,
            "--ca",
            cert,
            "--batches",
            "1",
        ]
        lost = cli(mirror, 1)
        assert lost["active"] == "secondary" and lost["primary"]["pending"] == 1
        assert lost["secondary"]["inserted"] == 1 and len(db.events()) == 1
        assert cli(watch)["active"] == "primary"
        a.clear()
        a["down"] = True
        with journal.open("ab") as stream:
            stream.write(_line(2))
        offline = cli(mirror, 1)
        assert offline["primary"]["pending"] == 2 and offline["secondary"]["ok"]
        detail = cli(watch)
        assert detail["active"] == "secondary"
        assert detail["result"]["detail"]["sequences"][0]["rule"] == "path_activity"
        basis = "sensor_links" if linked else "time_only"
        assert detail["result"]["detail"]["sequences"][0]["basis"] == basis
        assert "/private" not in str(detail)
        a.clear()
        recovered = cli(mirror)
        assert recovered["active"] == "primary" and recovered["primary"]["acknowledged"] == 2
        assert recovered["primary"]["inserted"] == 1
        assert cli(watch)["result"]["detail"]["sequences"][0]["basis"] == basis
        assert len(db.events()) == len(other.events()) == 2
        soc.review(db, "alice", "analyst", TAKE)
        for i in range(1, 34):
            soc.review(
                db,
                "alice",
                "analyst",
                {**TAKE, "action": "note", "note": f"Ronde {i}", "revision": i},
            )
        b["drop"] = "/replica/reviews"
        cli(sync, 2)
        b.clear()
        assert soc.investigations(other, **PAIR)["detail"]["revision"] == 16
        assert cli(sync, 1)["pending"] == 2
        assert cli(sync)["sent"] == 2
        assert cli(sync)["sent"] == 0
        a["down"] = True
        assert cli(watch)["result"]["detail"]["revision"] == 34
        b["down"] = True
        cli(watch, 2)
        assert cli(mirror, 1)["active"] is None
        a.clear()
        b.clear()
        monkeypatch.setenv("BIOCYBE_SOC_TOKEN", "x" * 45)
        cli(watch, 2)
        with closing(other.connect()) as conn, conn:
            conn.execute("UPDATE reviews SET hash='bad' WHERE seq=34")
        cli(sync, 2)


@pytest.mark.parametrize(
    "other",
    [
        "https://a/t/nord",
        "https://a:443/t/nord",
        "https://b/t/sud",
        "http://b/t/nord",
        "https://b/t/nord/../sud",
    ],
)
def test_bad_pair(other):
    with pytest.raises(ValueError):
        ha.watch("https://a/t/nord", other, "x" * 40, "y" * 40)
    with pytest.raises(ValueError):
        ha.watch("https://a/t/nord", "https://b/t/nord", "x" * 40, "x" * 40)


def test_engine_to_timeline_opt_in(tmp_path, monkeypatch):
    from biocybe.inflammation import (
        DangerSignal,
        IncidentStore,
        InflammationConfig,
        InflammationEngine,
    )
    from biocybe.pilot import forward, relay

    source = tmp_path / "local.jsonl"
    engine = InflammationEngine(InflammationConfig(focus_seconds=60), store=IncidentStore(source))
    for kind, cell, weight in (
        ("integrity_change", "integrity", 60),
        ("process_path_drift", "sentinel", 45),
        ("drift_connection", "network", 30),
    ):
        incident = engine.ingest(
            DangerSignal(
                kind,
                "nano." + cell,
                weight,
                ("file:/internal",),
                observe_only=True,
                details={"path": "/internal", "pid": 77},
            )
        )
        assert incident is not None
    db = fleet.Fleet(tmp_path / "db")
    token = db.enroll("pc01")

    def submit(url, headers, body, ca):
        assert b"/internal" not in body and b'"pid"' not in body
        batch = json.loads(body)
        accepted = db.ingest_history("pc01", token, batch)
        return {"receipt": trust.digest(trust.encode(["pc01", batch])), "accepted": accepted}

    monkeypatch.setattr(forward, "post", submit)
    for context in (False, True):
        queue = relay.Relay(tmp_path / str(context), source, "pc01", "https://fleet.example")
        assert queue.stage(context=context)["queued"] == 3
        assert queue.flush(token)["pending"] == 0
        detail = soc.investigations(db, "pc01", incident.incident_id)["detail"]
        assert bool(detail["sequences"]) == context
        assert len(detail["signals"]) == (3 if context else 0)


def test_scope_and_tls_errors_are_not_retried(tmp_path, monkeypatch):
    import requests

    calls = []

    def reject(self, url, **kwargs):
        calls.append(url)
        raise requests.exceptions.SSLError("test")

    monkeypatch.setattr(requests.Session, "get", reject)
    with pytest.raises(ValueError, match="TLS"):
        ha.watch("https://a/t/nord", "https://b/t/nord", "a" * 43, "b" * 43)
    assert len(calls) == 1
    db, _ = _seed(_site(tmp_path / "main", monkeypatch))
    with pytest.raises(ValueError):
        ha.sync_reviews(db, "https://b/t/sud", "x" * 42)
