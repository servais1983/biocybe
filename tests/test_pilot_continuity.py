"""Parcs cloisonnés, reprise après une coupure et sauvegardes jetables."""

from __future__ import annotations

import json
import secrets
import shutil
import time
from contextlib import closing

import pytest

from biocybe.cli import main
from biocybe.pilot import fleet, forward, relay, tenants, trust


@pytest.fixture
def directory(tmp_path, monkeypatch):
    spec = {}
    for tenant in ("nord", "sud"):
        admin = "VIEW_" + tenant.upper()
        spec[tenant] = {
            "admin_env": admin,
            "splunk": {
                "secret_env": "HEC_" + tenant.upper(),
                "url": "https://hec.example/" + tenant,
            },
        }
        monkeypatch.setenv(admin, secrets.token_urlsafe(34))
        monkeypatch.setenv("HEC_" + tenant.upper(), tenant + "-secret")
    path = tmp_path.resolve() / "clients.json"
    path.write_bytes(trust.encode(spec))
    directory = tenants.Directory(path)
    for tenant in spec:
        directory.initialize(tenant)
    return directory


def _alert(ident, kind="check", age=0):
    return {
        "id": ident,
        "level": "local",
        "time": int(time.time()) - age,
        "kind": kind,
        "techniques": ["T1486"],
    }


def _report(kind):
    return {
        "observed": int(time.time()),
        "version": "test",
        "platform": "test",
        "health": "alert",
        "metrics": {},
        "alerts": [_alert("example", kind)],
    }


def _line(i):
    inc = {
        "status": "open",
        "severity": "local",
        "incident_id": f"INC-{i}",
        "updated_at": time.time() - 3600,
        "mitre": ["T1486"],
        "kinds": ["check"],
        "signals": [
            {
                "signal_id": f"sig-{i}",
                "timestamp": time.time() - 3600,
                "source": "nano.decoy",
                "observe_only": True,
                "details": {"observed_sha256": "a" * 64, "path": "/private/secret"},
            }
        ],
    }
    return trust.encode({"incident": inc, "transition": "opened", "ts": time.time()}) + b"\n"


def _bearer(token):
    return {"Authorization": "Bearer " + token}


def test_isolated_app_sessions_agents_and_routes(directory, monkeypatch):
    from werkzeug.test import Client
    from werkzeug.wrappers import Response

    monkeypatch.setenv("VIEW_NORD", "n" * 45)
    monkeypatch.setenv("VIEW_SUD", "s" * 45)
    client = Client(directory.app(), Response)
    assert client.get("/").status_code == 404
    assert client.get("/t/absent/v1/alerts").status_code == 404
    tokens = {tenant: directory.open(tenant).enroll("pc01") for tenant in ("nord", "sud")}
    for tenant in tokens:
        prefix = "/t/" + tenant
        url = prefix + "/v1/agents/pc01/report"
        other = "nord" if tenant == "sud" else "sud"
        assert (
            client.post(url, headers=_bearer(tokens[other]), json=_report("wrong")).status_code
            == 401
        )
        assert (
            client.post(url, headers=_bearer(tokens[tenant]), json=_report(tenant)).status_code
            == 200
        )
        for route in ["ready", "agents", "alerts", "correlations"]:
            assert (
                client.get(prefix + "/v1/" + route, headers=_bearer(other[0] * 45)).status_code
                == 401
            )
            assert (
                client.get(prefix + "/v1/" + route, headers=_bearer(tenant[0] * 45)).status_code
                == 200
            )
        events = client.get(prefix + "/v1/alerts", headers=_bearer(tenant[0] * 45)).json
        assert [ev["kind"] for ev in events] == [tenant]
        assert not client.get(prefix + "/v1/correlations", headers=_bearer(tenant[0] * 45)).json[
            "matches"
        ]
    login = client.post("/t/nord/login", data={"token": "n" * 45})
    assert login.headers["Location"] == "/t/nord/"
    assert "Path=/t/nord/" in login.headers["Set-Cookie"]
    assert client.get("/t/sud/v1/alerts").status_code == 401
    assert client.get("/t/nord/v1/alerts", headers=_bearer("s" * 45)).status_code == 401
    page = client.get("/t/nord/").get_data(as_text=True)
    assert "/t/nord/logout" in page and 'href="/t/nord/?' in page and "sud" not in page
    assert client.post("/t/nord/logout").headers["Location"] == "/t/nord/"
    assert client.get("/t/nord/v1/agents").status_code == 401


def test_reused_admin_secret_rejected(directory, monkeypatch):
    for name in ("VIEW_NORD", "VIEW_SUD"):
        monkeypatch.setenv(name, "x" * 44)
    with pytest.raises(ValueError):
        directory.app()


@pytest.mark.parametrize(
    "spec",
    [
        "{}",
        '{"../bad":{"admin_env":"EXAMPLE"}}',
        '{"test":{"admin_env":"A"}}',
        '{"a":{"admin_env":"ENV"},"b":{"admin_env":"ENV"}}',
        '{"test":{"admin_env":"AAA","admin_env":"BBB"}}',
        '{"test":{"admin_env":"AAA","path":"foo"}}',
        '{"test":{"admin_env":"AAA","soar":{"url":"http://x","secret_env":"BBB"}}}',
    ],
)
def test_bad_registry(tmp_path, spec):
    src = tmp_path / "registry"
    src.write_text(spec)
    with pytest.raises(ValueError):
        tenants.Directory(src)


def test_wrong_db_and_replacement_refused(directory):
    north = directory.open("nord")
    south = directory.open("sud")
    with pytest.raises(ValueError):
        fleet.Fleet(north.path)
    with pytest.raises(ValueError):
        fleet.Fleet(north.path, readonly=True).overview()
    shutil.copyfile(south.path, north.path)
    with pytest.raises(ValueError):
        north.events()
    with pytest.raises(ValueError):
        directory.open("nord")


def test_tenant_export_namespace_cursor_and_cli(directory, monkeypatch, capsys):
    exported = []

    def submit(url, headers, body, ca):
        exported.append((url, headers, json.loads(body)))
        return {"code": 0}

    monkeypatch.setattr(forward, "post", submit)
    spec = directory.root / "clients.json"
    for tenant in ("nord", "sud"):
        flags = ["--registry", str(spec), "--tenant", tenant]
        registry = directory.open(tenant)
        registry.ingest("pc", registry.enroll("pc"), _report(tenant))
        assert main(["fleet", "ecs", *flags]) == 0
        event = json.loads(capsys.readouterr().out)
        assert event["organization"]["id"] == tenant
        send = ["fleet", "forward", "--target", "splunk", *flags]
        assert main([*send, "--url", "https://wrong.example"]) == 2
        assert main(send) == 0 and main(send) == 0
        capsys.readouterr()
        url, headers, data = exported[-1]
        assert url == "https://hec.example/" + tenant
        assert headers["Authorization"] == "Splunk " + tenant + "-secret"
        assert data["event"]["event"]["id"] == event["event"]["id"]
    assert (
        len(exported) == 2
        and exported[0][1]["Idempotency-Key"] != exported[1][1]["Idempotency-Key"]
    )


def test_relay_restart_lost_ack_and_dedup(tmp_path, monkeypatch):
    journal = tmp_path / "incidents"
    journal.write_bytes(b"".join(_line(i) for i in range(140)))
    args = (tmp_path / "outbox", journal, "pc", "https://fleet.example/t/nord")
    outbox = relay.Relay(*args)
    assert outbox.stage("b" * 40)["queued"] == 140
    assert b"/private" not in args[0].read_bytes() and b"a" * 64 not in args[0].read_bytes()
    target = fleet.Fleet(tmp_path / "fleet")
    token = target.enroll("pc")
    receipts = []

    def send(url, headers, body, ca):
        assert headers == _bearer(token)
        assert url == "https://fleet.example/t/nord/v1/agents/pc/history"
        data = json.loads(body)
        accepted = target.ingest_history("pc", token, data)
        receipts.append(accepted)
        if len(receipts) == 1:
            raise ValueError("Accusé perdu")
        return {"accepted": accepted, "receipt": trust.digest(trust.encode(["pc", data]))}

    monkeypatch.setattr(forward, "post", send)
    with pytest.raises(ValueError):
        outbox.flush(token)
    assert outbox.depth() == 140
    resumed = relay.Relay(*args)
    assert resumed.stage("b" * 40)["queued"] == 0
    assert resumed.flush(token, limit=1)["pending"] == 76
    assert resumed.flush(token)["pending"] == 0
    assert receipts == [64, 0, 64, 12] and len(target.events(limit=200)) == 140
    assert target.overview()["counts"] == {"pending": 1}
    with closing(target.connect()) as db:
        assert db.execute("SELECT count(*) FROM sightings").fetchone()[0] == 140


def test_relay_scope_tail_rotation_and_limits(tmp_path, monkeypatch):
    path = tmp_path / "incidents"
    path.write_bytes(_line(1) + _line(2) + _line(3)[:-1])
    args = (tmp_path / "outbox", path, "pc", "https://fleet.example/t/nord")
    outbox = relay.Relay(*args)
    monkeypatch.setattr(relay, "MAX_QUEUE", 1)
    assert outbox.stage()["status"] == "full" and outbox.depth() == 1
    monkeypatch.setattr(relay, "MAX_QUEUE", 10)
    assert outbox.stage()["status"] == "partial" and outbox.depth() == 2
    with path.open("ab") as stream:
        stream.write(b"\n{bad}\n")
    assert outbox.stage()["status"] == "invalid" and outbox.depth() == 3
    for i, other in [(1, tmp_path / "other"), (2, "other"), (3, "https://fleet.example/t/sud")]:
        values = list(args)
        values[i] = other
        with pytest.raises(ValueError):
            relay.Relay(*values)
    path.write_bytes(_line(8))
    with pytest.raises(ValueError):
        outbox.stage()
    assert outbox.depth() == 3


@pytest.mark.parametrize(
    "answer", [{}, {"accepted": 0, "receipt": "bad"}, {"accepted": True, "receipt": "bad"}]
)
def test_bad_ack_retains_data(tmp_path, monkeypatch, answer):
    src = tmp_path / "journal"
    src.write_bytes(_line(1))
    outbox = relay.Relay(tmp_path / "box", src, "pc", "https://example.test")
    outbox.stage()
    monkeypatch.setattr(forward, "post", lambda *a, **kw: answer)
    with pytest.raises(ValueError):
        outbox.flush("x" * 42)
    assert outbox.depth() == 1


def test_bad_history_revocation_and_age(tmp_path):
    reg = fleet.Fleet(tmp_path / "registry")
    tok = reg.enroll("alpha")
    events = {"alerts": [_alert("a", age=600)], "sightings": []}
    with pytest.raises(ValueError):
        reg.ingest_history("alpha", tok, {**events, "observed": 1})
    with pytest.raises(ValueError):
        reg.ingest_history("alpha", tok, {**events, "alerts": [_alert("a"), _alert("b", age=-120)]})
    assert reg.events() == []
    reg.revoke("alpha")
    with pytest.raises(PermissionError):
        reg.ingest_history("alpha", tok, events)


def test_https_relay_to_scoped_splunk_and_dfir(directory, monkeypatch, capsys):
    import threading

    from werkzeug.serving import make_server
    from werkzeug.wrappers import Request, Response

    from biocybe.inflammation import DangerSignal, IncidentStore, InflammationEngine
    from tests.test_pilot_fleet import localhost_tls

    src = directory.root / "journal"
    engine = InflammationEngine(store=IncidentStore(src))
    inc = engine.ingest(
        DangerSignal(
            "check", "nano.integrity", 60, ("file:/internal",), observe_only=True, mitre=("T1486",)
        )
    )
    db = directory.open("nord")
    token = db.enroll("pc01")
    other = db.enroll("pc02")
    db.ingest_history("pc02", other, {"alerts": [_alert("example")], "sightings": []})
    application = directory.app()
    received = []

    def router(environ, start_response):
        request = Request(environ)
        if request.path == "/collector":
            received.append((request.headers.get("Authorization"), request.get_json()))
            return Response('{"code":0}', content_type="application/json")(environ, start_response)
        return application(environ, start_response)

    cert, key = localhost_tls(directory.root)
    server = make_server("127.0.0.1", 0, router, ssl_context=(cert, key))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"https://127.0.0.1:{server.server_port}"
        outfile = directory.root / "queue"
        args = [
            "fleet",
            "relay",
            "--journal",
            str(src),
            "--outbox",
            str(outfile),
            "--node",
            "pc01",
            "--url",
            url + "/t/nord",
            "--ca",
            cert,
        ]
        monkeypatch.setenv("BIOCYBE_AGENT_TOKEN", other)
        assert main(args) == 2
        monkeypatch.setenv("BIOCYBE_AGENT_TOKEN", token)
        assert main([*args, "--flush-only"]) == 0
        assert main(args) == 0
        assert len(db.events()) == 2 and directory.open("sud").events() == []
        settings = directory.root / "clients.json"
        spec = json.loads(settings.read_bytes())
        spec["nord"]["splunk"]["url"] = url + "/collector"
        settings.write_bytes(trust.encode(spec))
        flags = ["--registry", str(settings), "--tenant", "nord"]
        send = ["fleet", "forward", "--target", "splunk", "--ca", cert, *flags]
        assert main(send) == 0 and main(send) == 0
        assert len(received) == 2
        assert all(
            t == "Splunk nord-secret" and d["event"]["organization"]["id"] == "nord"
            for t, d in received
        )
        trust.generate(directory.root / "keys")
        case_dir = directory.root / "case"
        assert (
            main(
                [
                    "dfir",
                    "case",
                    inc.incident_id,
                    "--private",
                    str(directory.root / "keys/private.key"),
                    "--node",
                    "pc01",
                    "--journal",
                    str(src),
                    "--out",
                    str(case_dir),
                    *flags,
                ]
            )
            == 0
        )
        result = json.loads((case_dir / "timeline.json").read_bytes())
        assert result["fleet"]["tenant"] == "nord" and result["fleet"]["matches"][0]["hosts"] == 2
        assert "sud" not in str(result) and "/internal" not in str(result)
    finally:
        server.shutdown()
        thread.join(5)
        server.server_close()


def test_online_backup_and_isolated_recovery(directory, capsys):
    from biocybe.pilot import backup

    root = directory.root
    north = directory.open("nord")
    token = north.enroll("pc")
    north.ingest("pc", token, _report("sensitive"))
    archive = root / "archive"
    trust.generate(root / "keys")
    private = root / "keys/private.key"
    public = root / "keys/public.hex"
    settings = root / "clients.json"
    with closing(north.connect()) as db, db:
        db.execute("INSERT INTO deliveries VALUES('endpoint',1)")
        db.commit()
        assert (
            main(
                [
                    "fleet",
                    "backup",
                    str(archive),
                    "--registry",
                    str(settings),
                    "--tenant",
                    "nord",
                    "--private",
                    str(private),
                ]
            )
            == 0
        )
    assert main(["fleet", "verify-backup", str(archive), "--public", str(public)]) == 0
    assert trust.digest(token.encode()).encode() not in (archive / backup.IMAGE).read_bytes()
    assert north.overview()["counts"] == {"alert": 1}
    standby = root / "standby"
    standby.mkdir()
    target = standby / "clients.json"
    shutil.copyfile(settings, target)
    args = [
        "fleet",
        "recover",
        str(archive),
        "--registry",
        str(target),
        "--public",
        str(public),
        "--tenant",
    ]
    assert main([*args, "sud"]) == 2 and not (standby / "client-sud").exists()
    assert main([*args, "nord"]) == 0 and main([*args, "nord"]) == 2
    restored = tenants.Directory(target).open("nord")
    assert restored.overview()["counts"] == {"revoked": 1}
    assert restored.events() == north.events() and not forward.batch(restored, "endpoint", 100)
    with pytest.raises(PermissionError):
        restored.ingest("pc", token, _report("fixture"))
    new = restored.enroll("pc", rotate=True)
    assert restored.ingest("pc", new, _report("sensitive")) == 0
    assert token not in capsys.readouterr().out


@pytest.mark.parametrize("bad", ["manifest", "db", "sidecar", "key", "destination"])
def test_damage_refused(tmp_path, bad):
    from biocybe.pilot import backup

    root = tmp_path.resolve()
    reg = fleet.Fleet(root / "db")
    trust.generate(root / "sign")
    archive = root / "archive"
    backup.backup(reg, archive, root / "sign/private.key")
    public = root / "sign/public.hex"
    target = root / "recovery.sqlite"
    if bad == "db":
        (archive / "fleet.sqlite").write_bytes(b"bad")
    if bad == "sidecar":
        (archive / "fleet.sqlite-wal").touch()
    if bad == "key":
        trust.generate(root / "wrong")
        public = root / "wrong/public.hex"
    if bad == "manifest":
        (archive / "manifest.json").write_text("{}")
    if bad == "destination":
        (root / "recovery.sqlite-wal").touch()
    with pytest.raises(ValueError):
        backup.recover(archive, public, target, None)
    assert not target.exists()


def test_single_organization_recovery_and_scope_cli(tmp_path):
    root = tmp_path.resolve()
    db = root / "primary.sqlite"
    trust.generate(root / "keys")
    archive = root / "copy"
    dest = root / "secondary.sqlite"
    assert main(["fleet", "enroll", "--db", str(db), "--node", "node"]) == 0
    assert (
        main(
            [
                "fleet",
                "backup",
                str(archive),
                "--db",
                str(db),
                "--private",
                str(root / "keys/private.key"),
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "fleet",
                "recover",
                str(archive),
                "--db",
                str(dest),
                "--public",
                str(root / "keys/public.hex"),
            ]
        )
        == 0
    )
    assert fleet.Fleet(dest).overview()["counts"] == {"revoked": 1}
    clients = root / "clients.json"
    clients.write_text('{"north":{"admin_env":"FLEET_NORTH"}}')
    flags = ["--registry", str(clients), "--tenant", "north"]
    assert main(["fleet", "init-client", *flags]) == 0
    assert main(["fleet", "init-client", *flags]) == 2
    assert main(["fleet", "list", "--registry", str(clients)]) == 2
    assert main(["fleet", "enroll", "--node", "pc", *flags]) == 0
    assert main(["fleet", "list", *flags]) == 0


def test_existing_unrelated_db_untouched(tmp_path):
    import sqlite3

    path = tmp_path / "other.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE unrelated (n INTEGER)")
    before = path.read_bytes()
    with pytest.raises(sqlite3.Error):
        relay.Relay(path, tmp_path / "events", "pc", "https://example.test")
    assert path.read_bytes() == before


def test_relay_queue_only_and_status(tmp_path, capsys):
    path = tmp_path / "events"
    path.write_bytes(_line(1))
    outbox = tmp_path / "queue"
    opts = [
        "fleet",
        "relay",
        "--journal",
        str(path),
        "--node",
        "pc",
        "--outbox",
        str(outbox),
        "--url",
        "https://example.test",
    ]
    assert main([*opts, "--status"]) == 2 and not outbox.exists()
    assert main([*opts, "--queue-only"]) == 0
    assert json.loads(capsys.readouterr().out)["queued"] == 1
    assert main([*opts, "--status"]) == 0
    assert json.loads(capsys.readouterr().out) == {"pending": 1}


def test_readiness_unavailable_after_db_swap(directory, monkeypatch):
    from werkzeug.test import Client
    from werkzeug.wrappers import Response

    monkeypatch.setenv("VIEW_NORD", "n" * 45)
    client = Client(directory.app(), Response)
    shutil.copyfile(directory.path("sud"), directory.path("nord"))
    response = client.get("/t/nord/v1/ready", headers=_bearer("n" * 45))
    assert response.status_code == 503 and response.json == {"ready": False}
