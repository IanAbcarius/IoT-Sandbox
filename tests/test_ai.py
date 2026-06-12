import pytest

from secsandbox.kernel.engine import Engine, EngineError

DETECTOR_CFG = {"window": 5, "warmup": 30, "threshold_k": 4.0}


def make_world(seed=11):
    """Star network with a few benign devices emitting telemetry."""
    engine = Engine()
    sid = engine.sandbox_up(seed=seed)["sandbox_id"]
    engine.net_build(sid, kind="star")
    engine.device_add(sid, type="temp-sensor", count=2, config={"interval": 1})
    engine.device_add(sid, type="health-wearable", count=1)
    return engine, sid


def flood(engine, sid, target, ticks=20, rate=30):
    sandbox = engine.sandboxes[sid]
    for _ in range(ticks):
        for _ in range(rate):
            sandbox.kernel.emit("net.send", source="test-flooder",
                                src="hub", dst=target,
                                payload={"kind": "junk"})
        engine.sandbox_step(sid, ticks=1)


@pytest.mark.parametrize("detector", ["autoencoder-ids", "iforest-baseline"])
def test_detector_raises_scored_detections(detector):
    engine, sid = make_world()
    engine.ai_attach(sid, name=detector, config=DETECTOR_CFG)
    engine.sandbox_step(sid, ticks=60)  # warmup + fit on normal traffic
    if detector == "autoencoder-ids":
        # The quality detector should be quiet on normal traffic; the
        # iforest baseline is allowed its characteristic false positives.
        assert engine.events(sid, type="detection") == []

    flood(engine, sid, "temp-sensor-1")
    detections = engine.events(sid, type="detection")
    assert detections, "flood went undetected"
    subjects = {d["data"]["subject"] for d in detections}
    assert "temp-sensor-1" in subjects
    for d in detections:
        assert d["data"]["score"] > d["data"]["threshold"]

    snap = engine.metrics_get(sid)
    assert any(k.startswith("detections_total") for k in snap["counters"])


def test_privacy_acl_blocks_raw_telemetry_for_fl_modules():
    engine, sid = make_world()
    coord = engine.ai_attach(sid, name="fedavg-coordinator")["module_id"]
    learner = engine.ai_attach(sid, name="dp-learner",
                               config={"device": "temp-sensor-1"})["module_id"]
    kernel = engine.sandboxes[sid].kernel

    coord_seen, learner_seen = [], []
    # Even if an FL module tries to subscribe to raw telemetry, the bus
    # ACL must withhold other devices' events.
    kernel.bus.subscribe(coord, "telemetry.raw", coord_seen.append)
    kernel.bus.subscribe(learner, "telemetry.raw", learner_seen.append)
    engine.sandbox_step(sid, ticks=5)

    assert coord_seen == []  # coordinator: no raw telemetry at all
    assert learner_seen != []
    assert {e.source for e in learner_seen} == {"temp-sensor-1"}


def test_federated_round_improves_global_model():
    engine, sid = make_world(seed=7)
    coord = engine.ai_attach(sid, name="fedavg-coordinator")["module_id"]
    for i in range(1, 4):
        engine.ai_attach(sid, name="dp-learner",
                         config={"device": f"temp-sensor-{i}",
                                 "dp_epsilon": 3.0})
    result = engine.ai_train(sid, coord, rounds=10)

    history = result["extra"]["history"]
    assert result["rounds"] == 10
    assert all(h["participants"] == 3 for h in history)
    assert result["accuracy"] > history[0]["accuracy"]
    assert result["accuracy"] > 0.75

    # Epsilon accounting: 10 rounds at eps=3.0 per round.
    assert history[-1]["max_epsilon_spent"] == pytest.approx(30.0)
    snap = engine.metrics_get(sid)
    assert snap["gauges"]["model_accuracy"] == pytest.approx(result["accuracy"])
    assert any(k.startswith("privacy_epsilon_spent") for k in snap["gauges"])

    # Only model updates crossed the bus — never raw data.
    updates = engine.events(sid, type="model.update")
    assert len(updates) == 30
    assert set(updates[0]["data"]) == {"learner", "round", "params",
                                       "num_samples", "epsilon_spent"}


def test_federated_training_is_deterministic():
    def final_accuracy():
        engine, sid = make_world(seed=21)
        coord = engine.ai_attach(sid, name="fedavg-coordinator")["module_id"]
        for i in range(1, 3):
            engine.ai_attach(sid, name="dp-learner",
                             config={"device": f"temp-sensor-{i}",
                                     "dp_epsilon": 3.0})
        return engine.ai_train(sid, coord, rounds=5)["accuracy"]

    assert final_accuracy() == final_accuracy()


def test_explainer_returns_attributions_for_detection():
    engine, sid = make_world()
    det = engine.ai_attach(sid, name="autoencoder-ids",
                           config=DETECTOR_CFG)["module_id"]
    xai = engine.ai_attach(sid, name="attribution-explainer",
                           config={"attaches_to": det})["module_id"]
    engine.sandbox_step(sid, ticks=60)
    flood(engine, sid, "temp-sensor-1")

    explanation = engine.ai_explain(sid, xai, decision="latest")
    attrs = explanation["attributions"]
    assert set(attrs) == {"telemetry_count", "packet_count",
                          "mean_value", "max_value"}
    assert sum(attrs.values()) == pytest.approx(1.0)
    # The flood manifests as packet volume.
    assert max(attrs, key=attrs.get) == "packet_count"


def test_ai_errors_are_user_facing():
    engine, sid = make_world()
    with pytest.raises(EngineError):
        engine.ai_attach(sid, name="no-such-module")
    with pytest.raises(EngineError):
        engine.ai_train(sid, "ai-99-nope")
    xai = engine.ai_attach(sid, name="attribution-explainer")["module_id"]
    with pytest.raises(EngineError):
        engine.ai_explain(sid, xai)  # not attached to anything
    det = engine.ai_attach(sid, name="iforest-baseline")["module_id"]
    engine.ai_detach(sid, det)
    with pytest.raises(EngineError):
        engine.ai_train(sid, det)
