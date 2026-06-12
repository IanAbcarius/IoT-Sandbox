import json

from secsandbox.kernel.engine import Engine
from secsandbox.observe.export import write_ndjson
from secsandbox.observe.log import EventLogObserver
from secsandbox.observe.metrics import MetricsRegistry


def test_event_log_observer_writes_replayable_ndjson(tmp_path):
    engine = Engine()
    sid = engine.sandbox_up(seed=1)["sandbox_id"]
    observer = EventLogObserver(path=tmp_path / "events.ndjson",
                                patterns=["telemetry.*", "tick.*"])
    engine.sandboxes[sid].attach_observer(observer)
    engine.device_add(sid, type="temp-sensor", config={"interval": 1})
    engine.sandbox_step(sid, ticks=5)

    path = observer.flush()
    lines = [json.loads(l) for l in open(path)]
    assert len(lines) == 15  # 5 ticks x (start + telemetry + end)
    types = {l["type"] for l in lines}
    assert types == {"tick.start", "telemetry.raw", "tick.end"}

    # The flushed log replays through a fresh bus identically.
    from secsandbox.bus import Event, EventBus
    bus = EventBus()
    seen = []
    bus.subscribe("obs", "*", seen.append)
    bus.replay([Event.from_dict(l) for l in lines])
    assert [e.to_dict() for e in seen] == lines


def test_event_log_observer_registered_as_plugin():
    engine = Engine()
    assert "event-log" in engine.registry.names("secsandbox.observers")


def test_prometheus_exposition_format():
    registry = MetricsRegistry()
    registry.inc("detections_total", 3, {"detector": "ae"})
    registry.set_gauge("model_accuracy", 0.9)
    registry.observe("latency", 1.0)
    registry.observe("latency", 3.0)
    text = registry.to_prometheus_text()
    assert 'detections_total{detector="ae"} 3.0' in text
    assert "model_accuracy 0.9" in text
    assert "latency_count 2" in text
    assert "latency_sum 4.0" in text


def test_metrics_prometheus_endpoint():
    from fastapi.testclient import TestClient
    from secsandbox.api.app import create_app

    engine = Engine()
    with TestClient(create_app(engine)) as client:
        auth = {"Authorization": "Bearer dev-token"}
        sid = client.post("/v1/sandbox/up", json={},
                          headers=auth).json()["sandbox_id"]
        engine.sandboxes[sid].metrics.set_gauge("model_accuracy", 0.5)
        r = client.get(f"/v1/sandbox/{sid}/metrics",
                       params={"format": "prometheus"}, headers=auth)
        assert r.headers["content-type"].startswith("text/plain")
        assert "model_accuracy 0.5" in r.text


def test_ndjson_event_export_in_experiments(tmp_path):
    engine = Engine()
    doc = {"scenario": {
        "name": "ndjson-exp", "seed": 3, "duration_ticks": 20,
        "topology": {"kind": "star"},
        "devices": [{"type": "null"}],
        "export": {"formats": ["json", "ndjson"], "path": str(tmp_path)},
    }}
    sid = engine.scenario_load(doc)["scenario_id"]
    eid = engine.experiment_run(sid)["experiment_id"]
    artifacts = engine.experiment_show(eid)["artifacts"]
    log_path = artifacts["ndjson-run0"]
    lines = [json.loads(l) for l in open(log_path)]
    assert any(l["type"] == "telemetry.raw" for l in lines)
    # The summary JSON must not embed the raw event stream.
    record = json.load(open(artifacts["json"]))
    assert "_events" not in record["runs"][0]
