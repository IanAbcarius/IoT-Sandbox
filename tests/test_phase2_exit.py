"""Phase 2 exit criteria: a 50-node hierarchical network of mixed device
types runs for thousands of ticks, emitting coherent, tagged telemetry,
with lifecycle events and partitions — deterministically."""

from secsandbox.kernel.engine import Engine

MIX = [("temp-sensor", 15), ("health-wearable", 15), ("smart-actuator", 10),
       ("gateway", 5), ("edge-node", 5)]


def run_mixed(seed=1234, ticks=2000):
    engine = Engine()
    sid = engine.sandbox_up(seed=seed)["sandbox_id"]
    engine.net_build(sid, kind="hierarchical",
                     layout={"gateways": 5, "edges": 10})
    for type_name, count in MIX:
        engine.device_add(sid, type=type_name, count=count)
    engine.sandbox_step(sid, ticks=ticks // 2)
    # Mid-run churn: a failure, a departure, and a partition.
    engine.device_fail(sid, "temp-sensor-1", mode="crash")
    engine.device_remove(sid, "edge-node-50")
    engine.net_partition(sid, set_a=["core"], set_b=["gw-5"])
    engine.sandbox_step(sid, ticks=ticks // 2)
    return engine, sid


def test_fifty_node_hierarchical_run():
    engine, sid = run_mixed()
    status = engine.sandbox_status(sid)
    assert status["tick"] == 2000
    assert status["devices"] == 49

    telemetry = engine.events(sid, type="telemetry")
    assert len(telemetry) > 10_000  # coherent, sustained output

    # Privacy-sensitive profiles are generated and tagged.
    tagged = [e for e in telemetry if e["data"].get("sensitivity")]
    assert any("health" in e["data"]["sensitivity"] for e in tagged)
    assert any("location" in e["data"]["sensitivity"] for e in tagged)
    # Background command traffic actually actuated devices.
    assert len(engine.events(sid, type="device.actuation")) > 0

    lifecycle = {e["data"]["action"] for e in engine.events(sid, type="device.lifecycle")}
    assert {"join", "fail", "leave"} <= lifecycle

    partitions = engine.events(sid, type="net.partition")
    assert len(partitions) == 1

    # Network actually carried traffic.
    assert len(engine.events(sid, type="net.delivered")) > 1000


def test_mixed_run_is_deterministic():
    e1, s1 = run_mixed(seed=99, ticks=400)
    e2, s2 = run_mixed(seed=99, ticks=400)
    assert e1.events(s1) == e2.events(s2)
