import pytest

from secsandbox.kernel.engine import Engine, EngineError


def make_world(seed=5, kind="star", devices=(("temp-sensor", 2),
                                             ("smart-actuator", 1))):
    engine = Engine()
    sid = engine.sandbox_up(seed=seed)["sandbox_id"]
    engine.net_build(sid, kind=kind, layout={"gateways": 2, "edges": 4})
    for type_name, count in devices:
        engine.device_add(sid, type=type_name, count=count,
                          config={"interval": 1})
    return engine, sid


def test_vuln_attack_pairing_enforced():
    engine, sid = make_world()
    # temp-sensor does not declare no_rate_limiting -> rejected.
    with pytest.raises(EngineError, match="no_rate_limiting"):
        engine.attack_inject(sid, name="packet-flood",
                             targets=["temp-sensor-1"])
    # smart-actuator declares it -> accepted (type name expands to ids).
    result = engine.attack_inject(sid, name="packet-flood",
                                  targets=["smart-actuator"])
    assert result["attack_id"].endswith("packet-flood")
    # With no explicit targets, eligible devices are selected automatically.
    auto = engine.attack_inject(sid, name="topology-scan")
    assert auto["attack_id"].endswith("topology-scan")


def test_no_eligible_targets_rejected():
    engine, sid = make_world(devices=(("temp-sensor", 2),))
    with pytest.raises(EngineError, match="weak_session_keys"):
        engine.attack_inject(sid, name="frame-replay")


def test_packet_flood_effect_and_ground_truth():
    engine, sid = make_world()
    engine.attack_inject(sid, name="packet-flood",
                         targets=["smart-actuator-3"],
                         params={"rate": 10}, start_tick=5, duration=10)
    engine.sandbox_step(sid, ticks=20)

    flood_deliveries = [e for e in engine.events(sid, type="net.delivered")
                        if e["data"].get("payload", {}).get("kind") == "flood"]
    assert len(flood_deliveries) == 100  # 10 ticks x rate 10

    labels = engine.attack_ground_truth(sid)
    assert len(labels) == 10
    assert all(l["target"] == "smart-actuator-3" for l in labels)
    assert all(l["category"] == "dos" for l in labels)
    assert {l["tick"] for l in labels} == set(range(5, 15))

    states = [a["state"] for a in engine.attack_list(sid)]
    assert states == ["finished"]


def test_mitm_relay_observes_frames():
    engine, sid = make_world(devices=(("health-wearable", 1),))
    engine.attack_inject(sid, name="mitm-relay", targets=["health-wearable-1"],
                         start_tick=2)
    engine.sandbox_step(sid, ticks=10)
    observed = engine.events(sid, type="net.observed")
    assert observed, "tapped link produced no observations"
    labels = engine.attack_ground_truth(sid)
    assert labels and all(l["category"] == "mitm" for l in labels)


def test_frame_replay_reemits_captured_frames():
    engine, sid = make_world(devices=(("health-wearable", 1),
                                      ("gateway", 1)))
    engine.attack_inject(sid, name="frame-replay",
                         targets=["health-wearable-1"], start_tick=1)
    engine.sandbox_step(sid, ticks=2)  # attack is now active and listening
    sandbox = engine.sandboxes[sid]
    # Give the attacker something to capture: frames TO the wearable.
    for _ in range(3):
        sandbox.kernel.emit("net.send", source="test", src="hub",
                            dst="health-wearable-1",
                            payload={"kind": "command", "action": "ping"})
    engine.sandbox_step(sid, ticks=15)
    labels = engine.attack_ground_truth(sid)
    assert labels and all(l["category"] == "replay" for l in labels)
    replays = [e for e in engine.events(sid, type="net.send")
               if e["source"].startswith("atk-")]
    assert replays
    assert replays[0]["data"]["payload"]["kind"] == "command"


def test_model_poisoning_degrades_global_model():
    def final_accuracy(poisoned: bool) -> float:
        engine = Engine()
        sid = engine.sandbox_up(seed=17)["sandbox_id"]
        engine.net_build(sid, kind="star")
        engine.device_add(sid, type="edge-node", count=4)
        coord = engine.ai_attach(sid, name="fedavg-coordinator",
                                 config={"train_every": 10})["module_id"]
        for i in range(1, 5):
            engine.ai_attach(sid, name="dp-learner",
                             config={"device": f"edge-node-{i}"})
        if poisoned:
            engine.attack_inject(sid, name="model-poisoning",
                                 targets=["edge-node"],
                                 params={"malicious_fraction": 1.0,
                                         "boost": 8.0,
                                         "claimed_samples": 3000})
        engine.sandbox_step(sid, ticks=100)
        module = engine.sandboxes[sid].ai.modules[coord]
        return module.history[-1]["accuracy"]

    clean = final_accuracy(poisoned=False)
    dirty = final_accuracy(poisoned=True)
    assert clean > 0.75
    assert dirty < clean - 0.1, (clean, dirty)


def test_label_flip_corrupts_learner_data():
    engine, sid = make_world(devices=(("edge-node", 1),))
    learner = engine.ai_attach(sid, name="dp-learner",
                               config={"device": "edge-node-1"})["module_id"]
    coord = engine.ai_attach(sid, name="fedavg-coordinator")["module_id"]
    engine.ai_train(sid, coord, rounds=1)  # materialise local data
    module = engine.sandboxes[sid].ai.modules[learner]
    _, y_before = module._data

    engine.attack_inject(sid, name="label-flip", targets=["edge-node-1"],
                         params={"fraction": 0.5})
    engine.sandbox_step(sid, ticks=1)
    _, y_after = module._data
    flipped = (y_before != y_after).mean()
    assert flipped == pytest.approx(0.5, abs=0.01)
    assert engine.attack_ground_truth(sid)


def test_evasion_input_stays_under_detection():
    engine, sid = make_world(devices=(("smart-actuator", 1),
                                      ("temp-sensor", 2)))
    engine.ai_attach(sid, name="autoencoder-ids",
                     config={"window": 5, "warmup": 50})
    engine.attack_inject(sid, name="evasion-input",
                         targets=["smart-actuator-1"],
                         params={"rate": 1, "period": 5},
                         start_tick=80, duration=20)
    engine.sandbox_step(sid, ticks=120)
    labels = engine.attack_ground_truth(sid)
    assert len(labels) == 4  # malicious activity happened...
    detections = [e for e in engine.events(sid, type="detection")
                  if e["data"]["subject"] == "smart-actuator-1"]
    assert detections == []  # ...but evaded the detector (false negatives)


def test_topology_scan_probes_network():
    engine, sid = make_world()
    engine.attack_inject(sid, name="topology-scan", params={"rate": 2},
                         duration=10)
    engine.sandbox_step(sid, ticks=12)
    scans = engine.events(sid, type="attack.scan")
    assert len(scans) >= 10
    labels = engine.attack_ground_truth(sid)
    assert {l["category"] for l in labels} == {"recon"}


def test_attack_stop():
    engine, sid = make_world()
    aid = engine.attack_inject(sid, name="packet-flood",
                               targets=["smart-actuator"],
                               params={"rate": 5})["attack_id"]
    engine.sandbox_step(sid, ticks=3)
    engine.attack_stop(sid, aid)
    labels_at_stop = len(engine.attack_ground_truth(sid))
    engine.sandbox_step(sid, ticks=5)
    assert len(engine.attack_ground_truth(sid)) == labels_at_stop
