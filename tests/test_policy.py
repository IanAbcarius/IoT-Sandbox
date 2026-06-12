from secsandbox.kernel.engine import Engine


def make_world(seed=9):
    engine = Engine()
    sid = engine.sandbox_up(seed=seed)["sandbox_id"]
    engine.net_build(sid, kind="star")
    engine.device_add(sid, type="health-wearable", count=2)
    return engine, sid


def detect(engine, sid, subject, score=9.9):
    """Simulate an AI detection signal."""
    engine.sandboxes[sid].kernel.emit("detection", source="test-detector",
                                      subject=subject, score=score)
    engine.sandboxes[sid].kernel.bus.dispatch()


def test_strict_zta_quarantines_on_first_detection():
    engine, sid = make_world()
    engine.policy_load(sid, {"zta": "strict"})
    detect(engine, sid, "health-wearable-1")

    decisions = engine.events(sid, type="policy.decision")
    assert decisions[-1]["data"]["decision"] == "quarantine"
    quarantines = engine.events(sid, type="net.quarantine")
    assert quarantines and quarantines[-1]["data"]["subject"] == "health-wearable-1"

    # The network actually enforces it: packets to the device drop.
    engine.sandboxes[sid].kernel.emit("net.send", source="t", src="hub",
                                      dst="health-wearable-1",
                                      payload={"kind": "command"})
    engine.sandbox_step(sid, ticks=1)
    dropped = engine.events(sid, type="net.dropped")
    assert any(e["data"].get("dst") == "health-wearable-1" for e in dropped)

    audit = engine.policy_audit(sid)
    assert audit and audit[-1]["decision"] == "quarantine"


def test_moderate_zta_requires_repeated_detections():
    engine, sid = make_world()
    engine.policy_load(sid, {"zta": "moderate", "suspicion_threshold": 3})
    detect(engine, sid, "health-wearable-2")
    detect(engine, sid, "health-wearable-2")
    decisions = [e["data"]["decision"]
                 for e in engine.events(sid, type="policy.decision")]
    assert decisions == ["stepup", "stepup"]
    detect(engine, sid, "health-wearable-2")
    decisions = [e["data"]["decision"]
                 for e in engine.events(sid, type="policy.decision")]
    assert decisions[-1] == "quarantine"


def test_minimisation_coarsens_sensitive_telemetry():
    engine, sid = make_world()
    engine.policy_load(sid, {"zta": "off", "minimisation": "aggressive"})
    engine.sandbox_step(sid, ticks=2)
    telemetry = engine.events(sid, type="telemetry.raw")
    assert telemetry
    for ev in telemetry:
        assert ev["data"]["minimised"] is True
        loc = ev["data"]["location"]
        # Aggressive minimisation coarsens location to one decimal.
        assert loc["lat"] == round(loc["lat"], 1)
        assert ev["data"]["heart_rate"] % 5 == 0


def test_consent_required_strips_payload_without_consent():
    engine, sid = make_world()
    engine.policy_load(sid, {"zta": "off", "consent": "required",
                             "default_consent": False})
    engine.sandbox_step(sid, ticks=2)
    telemetry = engine.events(sid, type="telemetry.raw")
    assert telemetry
    for ev in telemetry:
        assert ev["data"]["consent_blocked"] is True
        assert "heart_rate" not in ev["data"]
        assert "location" not in ev["data"]


def test_consent_optional_leaves_payload_intact():
    engine, sid = make_world()
    engine.policy_load(sid, {"zta": "off", "consent": "optional"})
    engine.sandbox_step(sid, ticks=1)
    ev = engine.events(sid, type="telemetry.raw")[0]
    assert "heart_rate" in ev["data"]
    assert "minimised" not in ev["data"]
