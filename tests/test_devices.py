from secsandbox.kernel.engine import Engine


def make_sandbox(seed=1):
    engine = Engine()
    sid = engine.sandbox_up(seed=seed)["sandbox_id"]
    return engine, sid


def telemetry(engine, sid, type="telemetry"):
    return engine.events(sid, type=type)


def test_reference_devices_registered():
    engine = Engine()
    names = engine.registry.names("secsandbox.devices")
    for t in ("temp-sensor", "health-wearable", "smart-actuator",
              "gateway", "edge-node"):
        assert t in names, names


def test_temp_sensor_periodic_telemetry():
    engine, sid = make_sandbox()
    engine.device_add(sid, type="temp-sensor", config={"interval": 5})
    engine.sandbox_step(sid, ticks=20)
    events = telemetry(engine, sid)
    assert len(events) == 4  # ticks 5, 10, 15, 20
    for ev in events:
        assert ev["data"]["metric"] == "temperature"
        assert isinstance(ev["data"]["value"], float)
        assert ev["data"]["sensitivity"] == []


def test_health_wearable_sensitive_tags():
    engine, sid = make_sandbox()
    engine.device_add(sid, type="health-wearable")
    engine.sandbox_step(sid, ticks=3)
    events = telemetry(engine, sid)
    assert len(events) == 3  # high-rate: every tick
    for ev in events:
        assert sorted(ev["data"]["sensitivity"]) == ["health", "location"]
        assert 40 <= ev["data"]["heart_rate"] <= 180
        assert "location" in ev["data"]


def test_actuator_receives_commands_over_network():
    engine, sid = make_sandbox()
    engine.net_build(sid, kind="star")
    ids = engine.device_add(sid, type="smart-actuator")["device_ids"]
    # Send a command from the hub to the actuator.
    sandbox = engine.sandboxes[sid]
    sandbox.kernel.emit("net.send", source="test", src="hub", dst=ids[0],
                        payload={"kind": "command", "action": "on"})
    engine.sandbox_step(sid, ticks=1)
    actuations = engine.events(sid, type="device.actuation")
    assert len(actuations) == 1
    assert actuations[0]["data"]["state"] is True


def test_gateway_counts_forwarded_packets():
    engine, sid = make_sandbox()
    engine.net_build(sid, kind="star")
    gw = engine.device_add(sid, type="gateway")["device_ids"][0]
    sandbox = engine.sandboxes[sid]
    for _ in range(3):
        sandbox.kernel.emit("net.send", source="test", src="hub", dst=gw,
                            payload={"kind": "telemetry"})
    engine.sandbox_step(sid, ticks=10)
    summaries = engine.events(sid, type="telemetry.summary")
    assert summaries[0]["data"]["packets_seen"] == 3


def test_device_fail_modes_and_update():
    engine, sid = make_sandbox()
    did = engine.device_add(sid, type="health-wearable")["device_ids"][0]
    engine.sandbox_step(sid, ticks=2)
    assert len(telemetry(engine, sid)) == 2

    engine.device_fail(sid, did, mode="crash")
    engine.sandbox_step(sid, ticks=5)
    assert len(telemetry(engine, sid)) == 2  # no more output

    engine.sandboxes[sid].devices.recover_device(did)
    engine.device_update(sid, did, config={"interval": 1})
    engine.sandbox_step(sid, ticks=2)
    assert len(telemetry(engine, sid)) == 4

    lifecycle = [e["data"]["action"] for e in engine.events(sid, type="device.lifecycle")]
    assert lifecycle == ["join", "fail", "recover", "update"]


def test_flaky_mode_reduces_output():
    engine, sid = make_sandbox(seed=3)
    did = engine.device_add(sid, type="health-wearable")["device_ids"][0]
    engine.device_fail(sid, did, mode="flaky")
    engine.sandbox_step(sid, ticks=100)
    count = len(telemetry(engine, sid))
    assert 20 < count < 80  # roughly half, not all, not none


def test_uplink_traffic_flows_through_network():
    engine, sid = make_sandbox()
    engine.net_build(sid, kind="hierarchical", layout={"gateways": 2, "edges": 4})
    engine.device_add(sid, type="temp-sensor", config={"interval": 1})
    engine.sandbox_step(sid, ticks=5)
    delivered = engine.events(sid, type="net.delivered")
    assert len(delivered) == 5
    assert delivered[0]["data"]["payload"]["kind"] == "telemetry"
