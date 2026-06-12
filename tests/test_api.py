import json

import pytest
from fastapi.testclient import TestClient

from secsandbox.api.app import create_app
from secsandbox.kernel.engine import Engine

AUTH = {"Authorization": "Bearer dev-token"}


@pytest.fixture()
def client():
    app = create_app(Engine())
    with TestClient(app) as c:
        yield c


def up(client, seed=1):
    r = client.post("/v1/sandbox/up", json={"seed": seed}, headers=AUTH)
    assert r.status_code == 200
    return r.json()["sandbox_id"]


def test_auth_required(client):
    assert client.post("/v1/sandbox/up", json={}).status_code == 401
    bad = {"Authorization": "Bearer wrong"}
    assert client.post("/v1/sandbox/up", json={}, headers=bad).status_code == 401


def test_lifecycle_and_devices(client):
    sid = up(client, seed=7)
    assert client.get(f"/v1/sandbox/{sid}/status", headers=AUTH).json()["seed"] == 7

    r = client.post(f"/v1/sandbox/{sid}/devices",
                    json={"type": "temp-sensor", "count": 2,
                          "config": {"interval": 1}}, headers=AUTH)
    ids = r.json()["device_ids"]
    assert len(ids) == 2

    r = client.post(f"/v1/sandbox/{sid}/tick", json={"ticks": 5}, headers=AUTH)
    assert r.json()["tick"] == 5

    devices = client.get(f"/v1/sandbox/{sid}/devices", headers=AUTH).json()
    assert len(devices) == 2
    one = client.get(f"/v1/sandbox/{sid}/devices/{ids[0]}", headers=AUTH).json()
    assert one["type"] == "temp-sensor"
    assert one["vulnerabilities"]

    assert client.delete(f"/v1/sandbox/{sid}/devices/{ids[1]}",
                         headers=AUTH).json()["status"] == "removed"
    r = client.post(f"/v1/sandbox/{sid}/devices/{ids[0]}/fail",
                    json={"mode": "flaky"}, headers=AUTH)
    assert r.json() == {"status": "failed", "mode": "flaky"}

    assert client.post("/v1/sandbox/down", json={"sandbox_id": sid},
                       headers=AUTH).json()["status"] == "down"


def test_unknown_ids_are_404(client):
    assert client.get("/v1/sandbox/sb-9999/status",
                      headers=AUTH).status_code == 404
    sid = up(client)
    assert client.get(f"/v1/sandbox/{sid}/devices/nope",
                      headers=AUTH).status_code == 404


def test_topology_and_partition(client):
    sid = up(client)
    r = client.post(f"/v1/sandbox/{sid}/topology",
                    json={"kind": "hierarchical",
                          "layout": {"gateways": 2, "edges": 4}}, headers=AUTH)
    assert r.status_code == 200
    topo = client.get(f"/v1/sandbox/{sid}/topology", headers=AUTH).json()
    assert topo["kind"] == "hierarchical"
    r = client.post(f"/v1/sandbox/{sid}/topology/partition",
                    json={"set_a": ["core"], "set_b": ["gw-1"]}, headers=AUTH)
    assert r.json()["status"] == "partitioned"


def test_ai_attack_policy_flow(client):
    sid = up(client, seed=3)
    client.post(f"/v1/sandbox/{sid}/topology", json={"kind": "star"},
                headers=AUTH)
    client.post(f"/v1/sandbox/{sid}/devices",
                json={"type": "smart-actuator"}, headers=AUTH)
    client.post(f"/v1/sandbox/{sid}/devices",
                json={"type": "edge-node", "count": 2}, headers=AUTH)

    coord = client.post(f"/v1/sandbox/{sid}/ai/attach",
                        json={"name": "fedavg-coordinator"},
                        headers=AUTH).json()["module_id"]
    client.post(f"/v1/sandbox/{sid}/ai/attach",
                json={"name": "dp-learner",
                      "config": {"device": "edge-node-2"}}, headers=AUTH)
    result = client.post(f"/v1/sandbox/{sid}/ai/{coord}/train",
                         json={"rounds": 2}, headers=AUTH).json()
    assert result["rounds"] == 2

    client.post(f"/v1/sandbox/{sid}/policy", json={"zta": "strict"},
                headers=AUTH)
    r = client.post(f"/v1/sandbox/{sid}/attacks",
                    json={"name": "packet-flood",
                          "targets": ["smart-actuator-1"],
                          "params": {"rate": 5}, "duration": 5}, headers=AUTH)
    attack_id = r.json()["attack_id"]
    client.post(f"/v1/sandbox/{sid}/tick", json={"ticks": 10}, headers=AUTH)
    attacks = client.get(f"/v1/sandbox/{sid}/attacks", headers=AUTH).json()
    assert attacks[0]["state"] == "finished"
    r = client.post(f"/v1/sandbox/{sid}/attacks/{attack_id}/stop", headers=AUTH)
    assert r.status_code == 200

    audit = client.get(f"/v1/sandbox/{sid}/policy/audit", headers=AUTH).json()
    assert isinstance(audit, list)
    metrics = client.get(f"/v1/sandbox/{sid}/metrics", headers=AUTH).json()
    assert "model_accuracy" in metrics["gauges"]

    # Wrong-vuln targets are rejected with a client error.
    r = client.post(f"/v1/sandbox/{sid}/attacks",
                    json={"name": "frame-replay",
                          "targets": ["smart-actuator-1"]}, headers=AUTH)
    assert r.status_code == 400


def test_events_ndjson_and_sse_stream(client):
    sid = up(client)
    client.post(f"/v1/sandbox/{sid}/devices",
                json={"type": "null", "count": 1}, headers=AUTH)
    client.post(f"/v1/sandbox/{sid}/tick", json={"ticks": 3}, headers=AUTH)

    r = client.get(f"/v1/sandbox/{sid}/events",
                   params={"type": "telemetry"}, headers=AUTH)
    lines = [json.loads(l) for l in r.text.splitlines() if l.strip()]
    assert len(lines) == 3

    r = client.get(f"/v1/sandbox/{sid}/stream", params={"once": True},
                   headers=AUTH)
    assert r.headers["content-type"].startswith("text/event-stream")
    assert "event: telemetry.raw" in r.text
    assert "data: " in r.text


def test_scenario_experiment_over_rest(client, tmp_path):
    doc = {
        "scenario": {
            "name": "rest-exp", "seed": 2, "duration_ticks": 50,
            "topology": {"kind": "star"},
            "devices": [{"type": "temp-sensor", "count": 2,
                         "config": {"interval": 1}}],
            "export": {"formats": ["json"], "path": str(tmp_path)},
        }
    }
    assert client.post("/v1/scenarios/validate", json={"document": doc},
                       headers=AUTH).json()["valid"] is True
    scenario_id = client.post("/v1/scenarios/load", json={"document": doc},
                              headers=AUTH).json()["scenario_id"]
    eid = client.post("/v1/experiments/run",
                      json={"scenario_id": scenario_id, "repeats": 2},
                      headers=AUTH).json()["experiment_id"]
    summary = client.get(f"/v1/experiments/{eid}", headers=AUTH).json()
    assert summary["repeats"] == 2
    results = client.get(f"/v1/experiments/{eid}/results", headers=AUTH).json()
    assert len(results["runs"]) == 2


def test_openapi_spec_published(client):
    spec = client.get("/openapi.json").json()
    assert "/v1/sandbox/up" in spec["paths"]
    assert "/v1/experiments/run" in spec["paths"]
