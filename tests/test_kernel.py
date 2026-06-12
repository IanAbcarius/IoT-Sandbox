import pytest

from secsandbox.kernel import Kernel, child_seed
from secsandbox.kernel.engine import Engine


def test_lifecycle_states():
    k = Kernel(seed=1)
    assert k.state == "created"
    with pytest.raises(RuntimeError):
        k.step()
    k.start()
    assert k.state == "running"
    assert k.step(3) == 3
    k.stop()
    assert k.state == "stopped"
    with pytest.raises(RuntimeError):
        k.step()


def test_tick_events_emitted():
    k = Kernel(seed=1)
    k.start()
    k.step(2)
    k.stop()
    types = [e.type for e in k.bus.recorded]
    assert types == ["run.start", "tick.start", "tick.end",
                     "tick.start", "tick.end", "run.stop"]


def test_child_seeds_differ_by_name_and_root():
    assert child_seed(1, "a") != child_seed(1, "b")
    assert child_seed(1, "a") != child_seed(2, "a")
    assert child_seed(1, "a") == child_seed(1, "a")


def test_participant_priority_order():
    k = Kernel(seed=1)
    order = []

    class P:
        def __init__(self, tag):
            self.tag = tag

        def on_tick(self, kernel):
            order.append(self.tag)

    k.add_participant(P("late"), priority=50)
    k.add_participant(P("early"), priority=10)
    k.add_participant(P("late2"), priority=50)
    k.start()
    k.step()
    assert order == ["early", "late", "late2"]


def test_null_device_discovered_and_ticked_end_to_end():
    """Exit criterion: a trivial null device plugin is discovered via
    entry points and ticked through the engine."""
    engine = Engine()
    assert "null" in engine.registry.names("secsandbox.devices")
    sid = engine.sandbox_up(seed=42)["sandbox_id"]
    engine.device_add(sid, type="null", count=2)
    engine.sandbox_step(sid, ticks=5)
    telemetry = engine.events(sid, type="telemetry.raw")
    assert len(telemetry) == 10  # 2 devices x 5 ticks
    assert telemetry[-1]["data"]["ticks_seen"] == 5
    engine.sandbox_down(sid)


def test_engine_determinism_same_seed():
    def run(seed):
        engine = Engine()
        sid = engine.sandbox_up(seed=seed)["sandbox_id"]
        engine.device_add(sid, type="null", count=3)
        engine.sandbox_step(sid, ticks=10)
        return engine.events(sid)

    assert run(7) == run(7)


def test_replay_reproduces_run():
    engine = Engine()
    sid = engine.sandbox_up(seed=1)["sandbox_id"]
    engine.device_add(sid, type="null")
    engine.sandbox_step(sid, ticks=4)
    recorded = engine.sandboxes[sid].kernel.bus.recorded

    from secsandbox.bus import EventBus
    replay_bus = EventBus()
    seen = []
    replay_bus.subscribe("obs", "*", seen.append)
    replay_bus.replay(recorded)
    assert seen == recorded
