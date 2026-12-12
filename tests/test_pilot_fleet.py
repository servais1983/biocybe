"""Contrôles du parc, de la réception TLS locale et de la reprise des exports."""

from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

import pytest

from biocybe.cli import main
from biocybe.pilot import fleet, forward
from biocybe.pilot.benchmark import benchmark


@pytest.fixture
def report():
    now = int(time.time())
    return {
        "platform": "linux",
        "version": "0.2.0",
        "health": "alert",
        "observed": now,
        "metrics": {"open_incidents": 1},
        "alerts": [
            {
                "id": "INC-001.local",
                "level": "local",
                "time": now,
                "kind": "file_malware",
                "techniques": ["T1486"],
            }
        ],
    }


@pytest.fixture
def registry(tmp_path):
    return fleet.Fleet(tmp_path / "fleet.db")


def test_lifecycle_and_deduplication(report, registry, monkeypatch):
    token = registry.enroll("agent-1")
    other = registry.enroll("agent-2")
    with pytest.raises(PermissionError):
        registry.ingest("agent-1", other, report)
    assert registry.ingest("agent-1", token, report) == 1
    with pytest.raises(ValueError):
        registry.ingest("agent-1", token, report)
    assert registry.ingest("agent-1", token, {**report, "observed": report["observed"] + 1}) == 0
    assert registry.events("agent-1")[0]["techniques"] == ["T1486"]
    assert registry.overview()["counts"] == {"pending": 1, "alert": 1}
    assert registry.overview("AGENT-1")["total"] == 1
    assert registry.overview("' OR 1=1")["total"] == 0
    assert registry.overview(offset=1, limit=1)["agents"][0]["node"] == "agent-2"
    assert token not in json.dumps(registry.overview())
    registry.revoke("agent-1")
    with pytest.raises(PermissionError):
        registry.ingest("agent-1", token, report)
    assert registry.overview(status="revoked")["total"] == 1
    new = registry.enroll("agent-1", rotate=True)
    with pytest.raises(PermissionError):
        registry.ingest("agent-1", token, report)
    assert registry.ingest("agent-1", new, report) == 0
    monkeypatch.setattr(fleet.time, "time", lambda: report["observed"] + 200)
    assert registry.overview(status="stale")["total"] == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"metrics": {"negative": -1}},
        {"health": "online"},
        {"cmd": "unwanted"},
        {"platform": "a/b"},
        {"observed": 0},
        {"observed": True},
        {"alerts": [{}]},
        {"alerts": [None] * 65},
        {"alerts": "data"},
        {"version": "<script>"},
    ],
)
def test_bad_data_not_committed(report, registry, changes):
    token = registry.enroll("test")
    with pytest.raises(ValueError):
        registry.ingest("test", token, {**report, **changes})
    assert registry.events() == [] and registry.overview()["counts"] == {"pending": 1}


def test_console_authorization_and_cookies(report, registry):
    pytest.importorskip("flask")
    admin = secrets.token_urlsafe(32)
    token = registry.enroll("node")
    with pytest.raises(ValueError):
        fleet.create_app(registry, "")
    client = fleet.create_app(registry, admin).test_client()
    assert client.get("/v1/agents").status_code == 401
    assert client.get("/v1/alerts", headers={"Authorization": "Bearer " + token}).status_code == 401
    assert (
        client.post(
            "/v1/agents/node/report", headers={"Authorization": "Bearer " + admin}, json=report
        ).status_code
        == 401
    )
    assert client.post(
        "/v1/agents/node/report", headers={"Authorization": "Bearer " + token}, json=report
    ).json == {"accepted": 1}
    assert client.post("/login", data={"token": token}).status_code == 401
    result = client.post("/login", data={"token": admin})
    assert "HttpOnly" in result.headers["Set-Cookie"] and "Secure" in result.headers["Set-Cookie"]
    page = client.get("/?node=node")
    assert (
        page.status_code == 200 and b"file_malware" in page.data and b"open_incidents" in page.data
    )
    assert b'href="/?' in page.data and page.headers["Cache-Control"] == "no-store"
    assert client.get("/v1/agents?offset=bad").status_code == 400
    assert client.get("/v1/alerts").json[0]["event_id"] == "INC-001.local"
    assert client.get("/v1/agents").json["total"] == 1
    client.post("/logout")
    assert client.get("/v1/agents").status_code == 401


def test_paged_export(registry, report, capsys):
    registry.ingest("node", registry.enroll("node"), report)
    argv = ["fleet", "ecs", "--db", str(registry.path)]
    assert main(argv) == 0
    event = json.loads(capsys.readouterr().out)
    assert event["agent"]["id"] == "node" and event["threat"]["technique"]["id"] == ["T1486"]
    assert main([*argv, "--after", str(event["event"]["sequence"])]) == 0
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(
    "url",
    [
        "http://example.test",
        "https://u:p@domain",
        "https://domain/?key=x",
        "https://domain/#fragment",
        "https://",
    ],
)
def test_endpoint(url):
    with pytest.raises(ValueError):
        forward.endpoint(url)


def test_load():
    pytest.importorskip("flask")
    result = benchmark(20, 4)
    assert result["ok"] and result["reporting"] == 20


def localhost_tls(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    cert = tmp_path / "cert.pem"
    private = tmp_path / "server.key"
    cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert), str(private)


@pytest.mark.integration
def test_https_from_node_to_collectors(registry, report, tmp_path):
    pytest.importorskip("flask")
    from flask import redirect, request
    from werkzeug.serving import make_server

    app = fleet.create_app(registry, secrets.token_urlsafe(32))
    token = registry.enroll("node")
    secret = secrets.token_urlsafe(32)
    requests = []

    @app.post("/hec")
    def hec():
        requests.append((request.headers, request.get_json()))
        return {"code": 1 if len(requests) == 1 else 0}

    @app.post("/soar")
    def soar():
        requests.append((request.headers, request.get_data()))
        return "", 204

    @app.post("/redirect")
    def redirector():
        return redirect("/soar", code=307)

    cert, key = localhost_tls(tmp_path)
    server = make_server("127.0.0.1", 0, app, ssl_context=(cert, key))
    url = f"https://127.0.0.1:{server.server_port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(ValueError):
            forward.submit(url, "node", token, report)
        assert forward.submit(url, "node", token, report, cert) == {"accepted": 1}
        with pytest.raises(ValueError, match="307"):
            forward.forward(registry, "soar", url + "/redirect", secret, ca=cert)
        assert requests == []
        with pytest.raises(ValueError, match="HEC"):
            forward.forward(registry, "splunk", url + "/hec", secret, ca=cert)
        assert forward.forward(registry, "splunk", url + "/hec", secret, ca=cert)["sent"] == 1
        assert forward.forward(registry, "splunk", url + "/hec", secret, ca=cert)["sent"] == 0
        assert requests[0][0]["Authorization"] == "Splunk " + secret
        assert requests[0][1] == requests[1][1]
        assert forward.forward(registry, "soar", url + "/soar", secret, ca=cert)["sent"] == 1
        headers, body = requests[2]
        assert json.loads(body) == requests[0][1]["event"]
        assert headers["Idempotency-Key"] == requests[0][0]["Idempotency-Key"]
        expected = hmac.digest(
            secret.encode(), headers["X-BioCybe-Time"].encode() + b"." + body, "sha256"
        ).hex()
        assert hmac.compare_digest(expected, headers["X-BioCybe-Signature"])
    finally:
        server.shutdown()
        thread.join(5)
        server.server_close()


def test_isolated_demo(tmp_path):
    pytest.importorskip("flask")
    from biocybe.pilot.demo import create_demo

    client = create_demo(tmp_path).test_client()
    page = client.get("/?state=alert&node=demo-01")
    assert b"24 agents" in page.data and b"ransomware_burst" in page.data
    assert b"T1486" in client.get("/enquete").data
    assert client.post("/v1/agents/demo-01/report", json={}).status_code == 404
