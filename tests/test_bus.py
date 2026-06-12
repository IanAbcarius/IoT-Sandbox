from secsandbox.bus import Event, EventBus
from secsandbox.bus.events import type_matches


def ev(type="x", tick=0, source="s", **data):
    return Event(type=type, tick=tick, source=source, data=data)


def test_type_matching():
    assert type_matches("*", "anything")
    assert type_matches("telemetry.*", "telemetry.raw")
    assert type_matches("telemetry.*", "telemetry")
    assert not type_matches("telemetry.*", "telemetryx")
    assert type_matches("detection", "detection")
    assert not type_matches("detection", "detection.extra")


def test_ordered_delivery_in_subscription_order():
    bus = EventBus()
    seen = []
    bus.subscribe("a", "*", lambda e: seen.append(("a", e.type)))
    bus.subscribe("b", "*", lambda e: seen.append(("b", e.type)))
    bus.publish(ev("one"))
    bus.publish(ev("two"))
    bus.dispatch()
    assert seen == [("a", "one"), ("b", "one"), ("a", "two"), ("b", "two")]


def test_cascading_events_delivered_same_drain():
    bus = EventBus()
    seen = []

    def reactor(e):
        if e.type == "ping":
            bus.publish(ev("pong"))

    bus.subscribe("reactor", "ping", reactor)
    bus.subscribe("collector", "*", lambda e: seen.append(e.type))
    bus.publish(ev("ping"))
    bus.dispatch()
    assert seen == ["ping", "pong"]


def test_acl_blocks_delivery():
    bus = EventBus()
    seen = []
    bus.subscribe("coordinator", "telemetry.raw", lambda e: seen.append(e))
    bus.set_acl(lambda sub, e: sub != "coordinator")
    bus.publish(ev("telemetry.raw"))
    bus.dispatch()
    assert seen == []


def test_recording_and_replay_identical():
    bus = EventBus(record=True)
    bus.publish(ev("a", tick=1))
    bus.publish(ev("b", tick=1))
    bus.publish(ev("a", tick=2))
    bus.dispatch()
    recorded = bus.recorded

    replay_bus = EventBus(record=True)
    seen = []
    replay_bus.subscribe("obs", "*", seen.append)
    replay_bus.replay(recorded)
    assert seen == recorded
    assert replay_bus.recorded == recorded


def test_unsubscribe():
    bus = EventBus()
    seen = []
    bus.subscribe("a", "*", seen.append)
    bus.unsubscribe("a")
    bus.publish(ev("x"))
    bus.dispatch()
    assert seen == []
