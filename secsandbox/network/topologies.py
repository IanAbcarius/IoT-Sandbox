"""Reference network topology: star, mesh, hierarchical, and hybrid
generators over a NetworkX graph, with link attributes, routing,
delivery semantics, and partitions."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any, Optional

import networkx as nx

from secsandbox.network.base import Delivery, Link, NetworkTopology

KINDS = ("star", "mesh", "hierarchical", "hybrid")


class SimNetwork(NetworkTopology):
    """The default topology implementation for all supported kinds."""

    kind = "default"

    def __init__(self):
        self.graph = nx.Graph()
        self.spec: dict[str, Any] = {}
        self._link_defaults = Link()
        self._attach_counter = 0

    # -- construction ------------------------------------------------------

    def build(self, spec: dict[str, Any]) -> None:
        kind = spec.get("kind", "star")
        if kind not in KINDS:
            raise ValueError(f"unknown topology kind: {kind} (known: {KINDS})")
        self.spec = dict(spec)
        self._link_defaults = Link(**spec.get("link_defaults", {}))
        self.graph = nx.Graph()
        nodes = int(spec.get("nodes", 1))
        layout = spec.get("layout", {}) or {}
        getattr(self, f"_build_{kind}")(nodes, layout)

    def _infra(self, node_id: str, **attrs) -> None:
        self.graph.add_node(node_id, infra=True, **attrs)

    def _build_star(self, nodes: int, layout: dict) -> None:
        self._infra("hub")

    def _build_mesh(self, nodes: int, layout: dict) -> None:
        names = [f"m-{i}" for i in range(1, max(nodes, 1) + 1)]
        for n in names:
            self._infra(n)
        # Ring plus chords to i+2: connected, deterministic, not complete.
        count = len(names)
        for i, n in enumerate(names):
            self.add_link(n, names[(i + 1) % count])
            if count > 4:
                self.add_link(n, names[(i + 2) % count])

    def _build_hierarchical(self, nodes: int, layout: dict) -> None:
        gateways = int(layout.get("gateways", 2))
        edges = int(layout.get("edges", gateways * 2))
        self._infra("core")
        gw_names = [f"gw-{i}" for i in range(1, gateways + 1)]
        for gw in gw_names:
            self._infra(gw)
            self.add_link("core", gw)
        for j in range(1, edges + 1):
            edge = f"edge-{j}"
            self._infra(edge)
            self.add_link(edge, gw_names[(j - 1) % gateways])

    def _build_hybrid(self, nodes: int, layout: dict) -> None:
        self._build_hierarchical(nodes, layout)
        # Cross-links between adjacent edge nodes make it a mesh/tree hybrid.
        edge_nodes = sorted(n for n in self.graph if n.startswith("edge-"))
        for a, b in zip(edge_nodes, edge_nodes[1:]):
            self.add_link(a, b)

    # -- mutation -----------------------------------------------------------

    def add_node(self, node_id: str, **attrs) -> None:
        self.graph.add_node(node_id, infra=False, **attrs)

    def remove_node(self, node_id: str) -> None:
        if node_id in self.graph:
            self.graph.remove_node(node_id)

    def add_link(self, a: str, b: str, link: Optional[Link] = None) -> None:
        self.graph.add_edge(a, b, link=link or Link(**asdict(self._link_defaults)))

    def attach_points(self) -> list[str]:
        """Infra nodes where devices attach, ordered for round-robin."""
        kind = self.spec.get("kind", "star")
        infra = [n for n, attrs in self.graph.nodes(data=True)
                 if attrs.get("infra")]
        if kind == "star":
            return ["hub"]
        if kind == "mesh":
            return sorted(n for n in infra if n.startswith("m-"))
        edges = sorted((n for n in infra if n.startswith("edge-")),
                       key=lambda n: int(n.split("-")[1]))
        if edges:
            return edges
        return sorted(n for n in infra if n.startswith("gw-")) or ["core"]

    def attach_device(self, device_id: str, link: Optional[Link] = None) -> str:
        points = self.attach_points()
        uplink = points[self._attach_counter % len(points)]
        self._attach_counter += 1
        self.add_node(device_id)
        self.add_link(device_id, uplink, link)
        return uplink

    def set_quarantined(self, node_id: str, quarantined: bool) -> None:
        if node_id in self.graph:
            self.graph.nodes[node_id]["quarantined"] = quarantined

    def is_quarantined(self, node_id: str) -> bool:
        return bool(self.graph.nodes.get(node_id, {}).get("quarantined"))

    # -- routing & delivery ----------------------------------------------------

    def route(self, src: str, dst: str) -> Optional[list[str]]:
        if src not in self.graph or dst not in self.graph:
            return None
        try:
            return nx.shortest_path(self.graph, src, dst)
        except nx.NetworkXNoPath:
            return None

    def deliver(self, src: str, dst: str, payload: dict[str, Any],
                rng) -> Delivery:
        path = self.route(src, dst)
        if path is None:
            return Delivery(outcome="dropped", src=src, dst=dst,
                            payload=payload)
        if any(self.is_quarantined(n) for n in path):
            return Delivery(outcome="dropped", src=src, dst=dst,
                            payload=payload)
        latency = 0
        observers: list[str] = []
        for a, b in zip(path, path[1:]):
            link: Link = self.graph.edges[a, b]["link"]
            if link.loss > 0 and rng.random() < link.loss:
                return Delivery(outcome="dropped", src=src, dst=dst,
                                payload=payload)
            latency += link.latency
            if link.observed:
                observers.append(f"{a}~{b}")
        outcome = "delayed" if latency > 0 else "delivered"
        return Delivery(outcome=outcome, src=src, dst=dst, delay=latency,
                        payload=payload, observers=observers)

    # -- partitions & state --------------------------------------------------

    def partition(self, set_a: list[str], set_b: list[str]) -> None:
        for a in set_a:
            for b in set_b:
                if self.graph.has_edge(a, b):
                    self.graph.remove_edge(a, b)

    def snapshot(self) -> dict[str, Any]:
        return {
            "kind": self.spec.get("kind"),
            "nodes": [
                {"id": n, **{k: v for k, v in attrs.items()}}
                for n, attrs in sorted(self.graph.nodes(data=True))
            ],
            "links": [
                {"a": a, "b": b, **attrs["link"].to_dict()}
                for a, b, attrs in sorted(self.graph.edges(data=True))
            ],
        }
