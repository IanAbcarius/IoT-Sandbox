"""Background traffic generator.

Devices generate their own uplink telemetry traffic; this participant
adds normal command traffic (core → actuators) so the network carries a
realistic mix even before any attack runs."""

from __future__ import annotations

from secsandbox.bus import Event
from secsandbox.kernel import Kernel


class TrafficGenerator:
    def __init__(self, kernel: Kernel, command_rate: float = 0.05):
        self.kernel = kernel
        self.command_rate = command_rate
        self._rng = kernel.rng("traffic")
        self._actuators: list[str] = []
        self._uplinks: dict[str, str] = {}
        kernel.bus.subscribe("traffic-generator", "device.lifecycle",
                             self._on_lifecycle)
        kernel.bus.subscribe("traffic-generator", "net.attached",
                             self._on_attached)

    def _on_lifecycle(self, event: Event) -> None:
        if event.data.get("type") != "smart-actuator":
            return
        if event.data.get("action") == "join":
            self._actuators.append(event.source)
        elif event.data.get("action") == "leave":
            if event.source in self._actuators:
                self._actuators.remove(event.source)

    def _on_attached(self, event: Event) -> None:
        self._uplinks[event.data["device"]] = event.data["uplink"]

    def on_tick(self, kernel: Kernel) -> None:
        if not self._actuators or self._rng.random() >= self.command_rate:
            return
        target = self._rng.choice(self._actuators)
        src = self._uplinks.get(target, "hub")
        kernel.emit("net.send", source="traffic-generator", src=src,
                    dst=target,
                    payload={"kind": "command", "action": "toggle"})
