import random

import pytest

from secsandbox.network.base import Link
from secsandbox.network.topologies import KINDS, SimNetwork


def build(kind, nodes=4, layout=None, link_defaults=None):
    net = SimNetwork()
    spec = {"kind": kind, "nodes": nodes, "layout": layout or {}}
    if link_defaults:
        spec["link_defaults"] = link_defaults
    net.build(spec)
    return net


@pytest.mark.parametrize("kind", KINDS)
def test_all_kinds_build_and_route(kind):
    net = build(kind, nodes=5, layout={"gateways": 2, "edges": 4})
    a = net.attach_device("dev-a")
    b = net.attach_device("dev-b")
    assert a in net.graph and b in net.graph
    path = net.route("dev-a", "dev-b")
    assert path is not None
    assert path[0] == "dev-a" and path[-1] == "dev-b"


def test_unknown_kind_rejected():
    with pytest.raises(ValueError):
        build("ring")


def test_deliver_outcomes():
    rng = random.Random(1)
    net = build("star")
    net.attach_device("a")
    net.attach_device("b")

    d = net.deliver("a", "b", {"x": 1}, rng)
    assert d.outcome == "delivered"

    # Total loss drops every packet.
    lossy = build("star", link_defaults={"loss": 1.0})
    lossy.attach_device("a")
    lossy.attach_device("b")
    assert lossy.deliver("a", "b", {}, rng).outcome == "dropped"

    # Latency delays delivery by the path's total latency.
    slow = build("star", link_defaults={"latency": 2})
    slow.attach_device("a")
    slow.attach_device("b")
    d = slow.deliver("a", "b", {}, rng)
    assert d.outcome == "delayed" and d.delay == 4

    # An observed link flags the delivery for MITM scenarios.
    tapped = build("star", link_defaults={"observed": True})
    tapped.attach_device("a")
    tapped.attach_device("b")
    d = tapped.deliver("a", "b", {}, rng)
    assert d.outcome == "delivered" and d.observers


def test_partition_and_quarantine_block_delivery():
    rng = random.Random(1)
    net = build("hierarchical", layout={"gateways": 2, "edges": 2})
    net.attach_device("a")  # edge-1
    net.attach_device("b")  # edge-2
    assert net.deliver("a", "b", {}, rng).outcome == "delivered"

    net.set_quarantined("a", True)
    assert net.deliver("a", "b", {}, rng).outcome == "dropped"
    net.set_quarantined("a", False)

    net.partition(["core"], ["gw-1", "gw-2"])
    assert net.route("a", "b") is None


def test_snapshot_shape():
    net = build("star")
    net.attach_device("a")
    snap = net.snapshot()
    assert snap["kind"] == "star"
    assert {n["id"] for n in snap["nodes"]} == {"hub", "a"}
    assert snap["links"][0]["a"] in ("hub", "a")
