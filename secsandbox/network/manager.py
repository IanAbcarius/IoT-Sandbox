"""Network manager: tick participant that owns the topology instance,
collects `net.send` packets, and resolves delivery each tick after
devices and attackers have emitted traffic."""

from __future__ import annotations

from typing import Any

from secsandbox.bus import Event
from secsandbox.kernel import Kernel
from secsandbox.network.base import Link
from secsandbox.network.topologies import SimNetwork


class NetworkManager:
    def __init__(self, kernel: Kernel):
        self.kernel = kernel
        self.topology: SimNetwork | None = None
        self._rng = kernel.rng("network")
        self._pending: list[dict[str, Any]] = []       # packets sent this tick
        self._delayed: list[tuple[int, dict[str, Any], list[str]]] = []
        self._known_devices: list[str] = []
        kernel.bus.subscribe("network-manager", "net.send", self._on_send)
        kernel.bus.subscribe("network-manager", "device.lifecycle",
                             self._on_lifecycle)
        kernel.bus.subscribe("network-manager", "policy.decision",
                             self._on_policy_decision)

    # -- topology management -----------------------------------------------

    def build(self, spec: dict[str, Any]) -> dict[str, Any]:
        cls = self.kernel.registry.get("secsandbox.topologies",
                                       spec.get("generator", "default"))
        self.topology = cls()
        self.topology.build(spec)
        for device_id in self._known_devices:
            self._attach(device_id)
        self.kernel.emit("net.built", kind=spec.get("kind"))
        self.kernel.bus.dispatch()
        return self.snapshot()

    def snapshot(self) -> dict[str, Any]:
        if self.topology is None:
            return {"kind": None, "nodes": [], "links": []}
        return self.topology.snapshot()

    def partition(self, set_a: list[str], set_b: list[str]) -> None:
        if self.topology is None:
            return
        self.topology.partition(set_a, set_b)
        self.kernel.emit("net.partition", set_a=set_a, set_b=set_b)
        self.kernel.bus.dispatch()

    def quarantine(self, device_id: str, on: bool = True) -> None:
        if self.topology is not None:
            self.topology.set_quarantined(device_id, on)
        self.kernel.emit("net.quarantine", subject=device_id, active=on)

    def set_tap(self, device_id: str, on: bool) -> None:
        """Mark all links incident to a node as observed (eavesdropped)."""
        if self.topology is None or device_id not in self.topology.graph:
            return
        for _, _, attrs in self.topology.graph.edges(device_id, data=True):
            attrs["link"].observed = on

    def _attach(self, device_id: str) -> None:
        if self.topology is None or device_id in self.topology.graph:
            return
        uplink = self.topology.attach_device(device_id)
        self.kernel.emit("net.attached", source=device_id, device=device_id,
                         uplink=uplink)

    # -- bus handlers -------------------------------------------------------

    def _on_send(self, event: Event) -> None:
        self._pending.append(dict(event.data))

    def _on_lifecycle(self, event: Event) -> None:
        action = event.data.get("action")
        device_id = event.source
        if action == "join":
            self._known_devices.append(device_id)
            self._attach(device_id)
        elif action == "leave":
            if device_id in self._known_devices:
                self._known_devices.remove(device_id)
            if self.topology is not None:
                self.topology.remove_node(device_id)

    def _on_policy_decision(self, event: Event) -> None:
        # The network layer enforces quarantine decisions.
        if event.data.get("decision") == "quarantine":
            subject = event.data.get("subject")
            if subject:
                self.quarantine(subject, on=True)

    # -- tick -----------------------------------------------------------------

    def on_tick(self, kernel: Kernel) -> None:
        # Deliver delayed packets whose time has come.
        due = [d for d in self._delayed if d[0] <= kernel.tick]
        self._delayed = [d for d in self._delayed if d[0] > kernel.tick]
        for _, packet, observers in due:
            self._emit_delivered(packet, observers, delayed=True)

        pending, self._pending = self._pending, []
        if self.topology is None:
            for packet in pending:
                kernel.emit("net.dropped", reason="no_network", **packet)
            return
        for packet in pending:
            delivery = self.topology.deliver(packet["src"], packet["dst"],
                                             packet.get("payload", {}),
                                             self._rng)
            if delivery.outcome == "dropped":
                kernel.emit("net.dropped", reason="lost", **packet)
            elif delivery.outcome == "delayed":
                self._delayed.append((kernel.tick + delivery.delay, packet,
                                      delivery.observers))
                kernel.emit("net.delayed", delay=delivery.delay, **packet)
            else:
                self._emit_delivered(packet, delivery.observers)

    def _emit_delivered(self, packet: dict[str, Any], observers: list[str],
                        delayed: bool = False) -> None:
        for observer in observers:
            # An eavesdropper on the path sees the frame (MITM scenarios).
            self.kernel.emit("net.observed", observer=observer, **packet)
        self.kernel.emit("net.delivered", delayed=delayed, **packet)
