"""Control-plane parity: the same operation sequence through the
engine, the CLI (local client), the REST API, and the MCP server must
produce equivalent results — they are all thin adapters over one
Engine API."""

import asyncio
import json

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from secsandbox.api.app import create_app
from secsandbox.cli.main import app as cli_app
from secsandbox.kernel.engine import Engine
from secsandbox.mcp.server import create_server

AUTH = {"Authorization": "Bearer dev-token"}
SEED = 99


def run_via_engine():
    engine = Engine()
    sid = engine.sandbox_up(seed=SEED)["sandbox_id"]
    engine.net_build(sid, kind="star")
    engine.device_add(sid, type="temp-sensor", count=2,
                      config={"interval": 1})
    engine.sandbox_step(sid, ticks=30)
    return (engine.sandbox_status(sid), engine.device_list(sid),
            engine.events(sid, type="telemetry"))


def run_via_cli(tmp_path, monkeypatch):
    monkeypatch.setenv("SECSANDBOX_STATE", str(tmp_path / "parity.pkl"))
    monkeypatch.delenv("SECSANDBOX_URL", raising=False)
    runner = CliRunner()

    def invoke(*args):
        result = runner.invoke(cli_app, list(args))
        assert result.exit_code == 0, result.output
        return result.output

    sid = json.loads(invoke("up", "--seed", str(SEED)))["sandbox_id"]
    invoke("net", "build", "star")
    invoke("device", "add", "temp-sensor", "--count", "2",
           "--config", '{"interval": 1}')
    invoke("step", "--ticks", "30")
    status = json.loads(invoke("status", sid))
    devices = json.loads(invoke("device", "list"))
    events = [json.loads(l) for l in
              invoke("logs", "--type", "telemetry").strip().splitlines()]
    return status, devices, events


def run_via_rest():
    with TestClient(create_app(Engine())) as client:
        sid = client.post("/v1/sandbox/up", json={"seed": SEED},
                          headers=AUTH).json()["sandbox_id"]
        client.post(f"/v1/sandbox/{sid}/topology", json={"kind": "star"},
                    headers=AUTH)
        client.post(f"/v1/sandbox/{sid}/devices",
                    json={"type": "temp-sensor", "count": 2,
                          "config": {"interval": 1}}, headers=AUTH)
        client.post(f"/v1/sandbox/{sid}/tick", json={"ticks": 30},
                    headers=AUTH)
        status = client.get(f"/v1/sandbox/{sid}/status", headers=AUTH).json()
        devices = client.get(f"/v1/sandbox/{sid}/devices", headers=AUTH).json()
        ndjson = client.get(f"/v1/sandbox/{sid}/events",
                            params={"type": "telemetry"}, headers=AUTH).text
        events = [json.loads(l) for l in ndjson.splitlines() if l.strip()]
    return status, devices, events


def run_via_mcp():
    server = create_server(Engine())

    def call(name, args):
        blocks = asyncio.run(server.call_tool(name, args))
        parsed = [json.loads(b.text) for b in blocks]
        return parsed[0] if len(parsed) == 1 else parsed

    sid = call("sandbox_up", {"seed": SEED})["sandbox_id"]
    call("net_build", {"sandbox_id": sid, "kind": "star"})
    call("device_add", {"sandbox_id": sid, "type": "temp-sensor", "count": 2,
                        "config": {"interval": 1}})
    call("sandbox_step", {"sandbox_id": sid, "ticks": 30})
    status = call("sandbox_status", {"sandbox_id": sid})
    devices = call("device_list", {"sandbox_id": sid})
    events = call("events_get", {"sandbox_id": sid, "type": "telemetry"})
    return status, devices, events


def test_all_control_planes_agree(tmp_path, monkeypatch):
    results = {
        "engine": run_via_engine(),
        "cli": run_via_cli(tmp_path, monkeypatch),
        "rest": run_via_rest(),
        "mcp": run_via_mcp(),
    }
    reference = results["engine"]
    for plane, (status, devices, events) in results.items():
        assert status == reference[0], f"{plane} status diverges"
        assert devices == reference[1], f"{plane} device list diverges"
        assert events == reference[2], f"{plane} event stream diverges"


def test_cli_http_mode_matches_local(tmp_path, monkeypatch):
    """The CLI as a thin HTTP client over REST produces the same output
    as the CLI against a local engine."""
    import httpx
    from secsandbox.cli.client import HttpClient

    with TestClient(create_app(Engine())) as test_client:
        # Route HttpClient's plain httpx.request through the ASGI app.
        def fake_request(method, url, **kwargs):
            kwargs.pop("timeout", None)
            return test_client.request(
                method, url.replace("http://testserver", ""), **kwargs)

        monkeypatch.setattr(httpx, "request", fake_request)
        client = HttpClient("http://testserver", token="dev-token")

        sid = client.call("sandbox_up", seed=SEED)["sandbox_id"]
        client.call("net_build", sid, kind="star")
        client.call("device_add", sid, type="temp-sensor", count=2,
                    config={"interval": 1})
        client.call("sandbox_step", sid, ticks=30)
        http_status = client.call("sandbox_status", sid)
        http_events = client.call("events", sid, type="telemetry")

    status, _, events = run_via_engine()
    assert http_status == status
    assert http_events == events
