"""
API Integration tests for TuxCut daemon using WSGI request dispatcher.
Tests health probe, authorization enforcement, host header checks, and state endpoints.
"""

import sys
import io
import json
from pathlib import Path
import pytest

server_dir = str(Path(__file__).resolve().parent.parent / "server")
if server_dir not in sys.path:
    sys.path.insert(0, server_dir)

import tuxcutd


def call_wsgi(app, method: str, path: str, headers: dict = None, body: bytes = b""):
    """Lightweight WSGI dispatcher for testing without third-party webtest."""
    response_data = {"status": None, "headers": {}, "body": b""}

    def start_response(status, response_headers, exc_info=None):
        response_data["status"] = status
        response_data["headers"] = dict(response_headers)

    env = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "SERVER_NAME": "127.0.0.1",
        "SERVER_PORT": "8013",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(body),
        "wsgi.errors": io.StringIO(),
        "wsgi.multithread": False,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
    }

    if headers:
        for k, v in headers.items():
            if k.lower() == "content-type":
                env["CONTENT_TYPE"] = v
            elif k.lower() == "content-length":
                env["CONTENT_LENGTH"] = str(len(body))
            else:
                env["HTTP_" + k.upper().replace("-", "_")] = v

    if "CONTENT_LENGTH" not in env and body:
        env["CONTENT_LENGTH"] = str(len(body))

    result = app(env, start_response)
    for chunk in result:
        response_data["body"] += chunk

    return response_data


@pytest.fixture
def setup_api():
    tuxcutd.AUTH_TOKEN = "test_secret_token_1234567890abcdef1234567890abcdef"
    return tuxcutd.app, tuxcutd.AUTH_TOKEN


def test_status_endpoint(setup_api):
    app, _ = setup_api
    resp = call_wsgi(app, "GET", "/status", headers={"Host": "127.0.0.1:8013"})
    assert resp["status"].startswith("200")
    data = json.loads(resp["body"].decode("utf-8"))
    assert data["status"] == "success"
    assert "version" in data
    assert data["version"] == "6.1-upgraded"


def test_unauthorized_request(setup_api):
    app, _ = setup_api
    # Request without X-TuxCut-Token should return 401
    resp = call_wsgi(app, "GET", "/gw", headers={"Host": "127.0.0.1:8013"})
    assert resp["status"].startswith("401")


def test_invalid_host_header(setup_api):
    app, token = setup_api
    # Request with malicious DNS-rebinding Host header should return 403
    resp = call_wsgi(
        app,
        "GET",
        "/gw",
        headers={"Host": "attacker.com", "X-TuxCut-Token": token}
    )
    assert resp["status"].startswith("403")


def test_authorized_traffic_status(setup_api):
    app, token = setup_api
    resp = call_wsgi(
        app,
        "GET",
        "/traffic-shape/status",
        headers={"Host": "127.0.0.1:8013", "X-TuxCut-Token": token}
    )
    assert resp["status"].startswith("200")
    data = json.loads(resp["body"].decode("utf-8"))
    assert data["status"] == "success"
    assert "profiles" in data["data"]


def test_authorized_traffic_apply_dry_run(setup_api, monkeypatch):
    app, token = setup_api
    monkeypatch.setattr("traffic_shaper.is_valid_iface", lambda iface: True)

    payload = json.dumps({
        "interface": "eth0",
        "download_kbps": 5000,
        "upload_kbps": 1000,
        "dry_run": True
    }).encode("utf-8")

    resp = call_wsgi(
        app,
        "POST",
        "/traffic-shape/apply",
        headers={"Host": "127.0.0.1:8013", "X-TuxCut-Token": token, "Content-Type": "application/json"},
        body=payload
    )
    assert resp["status"].startswith("200")
    data = json.loads(resp["body"].decode("utf-8"))
    assert data["status"] == "success"
    assert data["dry_run"] is True


def test_cut_and_resume_endpoints(setup_api):
    app, token = setup_api

    victim = {"ip": "192.168.1.150", "mac": "00:11:22:33:44:55", "hostname": "victim-pc"}
    payload = json.dumps(victim).encode("utf-8")

    # 1. Cut
    resp = call_wsgi(
        app,
        "POST",
        "/cut",
        headers={"Host": "127.0.0.1:8013", "X-TuxCut-Token": token, "Content-Type": "application/json"},
        body=payload
    )
    assert resp["status"].startswith("200")
    data = json.loads(resp["body"].decode("utf-8"))
    assert data["status"] == "success"

    # 2. Resume
    resp2 = call_wsgi(
        app,
        "POST",
        "/resume",
        headers={"Host": "127.0.0.1:8013", "X-TuxCut-Token": token, "Content-Type": "application/json"},
        body=payload
    )
    assert resp2["status"].startswith("200")
    data2 = json.loads(resp2["body"].decode("utf-8"))
    assert data2["status"] == "success"


def test_diagnostics_endpoint(setup_api):
    app, token = setup_api
    resp = call_wsgi(
        app,
        "GET",
        "/state/diagnostics",
        headers={"Host": "127.0.0.1:8013", "X-TuxCut-Token": token}
    )
    assert resp["status"].startswith("200")
    data = json.loads(resp["body"].decode("utf-8"))
    assert data["status"] == "success"
    assert "diagnostics" in data


def test_interfaces_and_victims_endpoints(setup_api):
    app, token = setup_api
    resp = call_wsgi(
        app,
        "GET",
        "/interfaces",
        headers={"Host": "127.0.0.1:8013", "X-TuxCut-Token": token}
    )
    assert resp["status"].startswith("200")
    data = json.loads(resp["body"].decode("utf-8"))
    assert data["status"] == "success"
    assert isinstance(data["interfaces"], list)

    resp_v = call_wsgi(
        app,
        "GET",
        "/victims",
        headers={"Host": "127.0.0.1:8013", "X-TuxCut-Token": token}
    )
    assert resp_v["status"].startswith("200")
    data_v = json.loads(resp_v["body"].decode("utf-8"))
    assert data_v["status"] == "success"
    assert isinstance(data_v["victims"], list)


def test_resume_without_mac_uses_stored_victim(setup_api, monkeypatch):
    app, token = setup_api
    unspoofed = []
    monkeypatch.setattr(tuxcutd, "arp_unspoof", lambda v: unspoofed.append(dict(v)))

    victim = {"ip": "192.168.1.155", "mac": "00:11:22:33:44:66", "hostname": "phone"}
    call_wsgi(
        app,
        "POST",
        "/cut",
        headers={"Host": "127.0.0.1:8013", "X-TuxCut-Token": token, "Content-Type": "application/json"},
        body=json.dumps(victim).encode("utf-8")
    )

    resp = call_wsgi(
        app,
        "POST",
        "/resume",
        headers={"Host": "127.0.0.1:8013", "X-TuxCut-Token": token, "Content-Type": "application/json"},
        body=json.dumps({"ip": "192.168.1.155"}).encode("utf-8")
    )
    assert resp["status"].startswith("200")
    assert json.loads(resp["body"].decode("utf-8"))["status"] == "success"
    assert len(unspoofed) == 1
    assert unspoofed[0]["mac"] == "00:11:22:33:44:66"


def test_on_server_exit_is_idempotent_and_restores(monkeypatch):
    calls = {"restore": 0, "stop": 0}
    monkeypatch.setattr(tuxcutd.scheduler, "stop", lambda timeout=2.0: calls.__setitem__("stop", calls["stop"] + 1) or True)
    monkeypatch.setattr(tuxcutd.state_mgr, "restore_all", lambda: calls.__setitem__("restore", calls["restore"] + 1) or {})

    tuxcutd.DAEMON_ACTIVE = True
    tuxcutd.on_server_exit()
    tuxcutd.on_server_exit()

    assert tuxcutd.DAEMON_ACTIVE is False
    assert calls["stop"] == 1
    assert calls["restore"] == 1
