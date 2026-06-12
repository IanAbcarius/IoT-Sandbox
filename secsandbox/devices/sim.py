"""Device simulator: instantiates device plugins and advances them each
tick, providing each with a scoped context. Routes packets delivered by
the network layer to the target device's on_receive."""

from __future__ import annotations

from typing import Any

from secsandbox.bus import Event
from secsandbox.devices.base import DeviceContext, DevicePlugin
from secsandbox.kernel import Kernel


class DeviceSimulator:
    """Tick participant hosting all device plugin instances."""

    def __init__(self, kernel: Kernel):
        self.kernel = kernel
        self.devices: dict[str, DevicePlugin] = {}
        self._states: dict[str, dict[str, Any]] = {}
        self._rngs: dict[str, Any] = {}
        self._counter = 0
        # Optional device-boundary privacy filter installed by the
        # policy layer: minimiser(device_id, data) -> data'.
        self.minimiser = None
        kernel.bus.subscribe("device-simulator", "net.delivered", self._on_delivered)
        kernel.bus.subscribe("device-simulator", "net.attached", self._on_attached)

    # -- management -------------------------------------------------------

    def add_device(self, type_name: str, count: int = 1,
                   config: dict[str, Any] | None = None) -> list[str]:
        cls = self.kernel.registry.get("secsandbox.devices", type_name)
        ids = []
        for _ in range(count):
            self._counter += 1
            device_id = f"{type_name}-{self._counter}"
            device: DevicePlugin = cls(device_id, config)
            self.devices[device_id] = device
            self._states[device_id] = {}
            # One persistent RNG per device, derived from the root seed,
            # so each device's behaviour is independently reproducible.
            self._rngs[device_id] = self.kernel.rng(f"device:{device_id}")
            device.on_join(self._ctx(device_id))
            self.kernel.emit("device.lifecycle", source=device_id,
                             action="join", type=type_name)
            ids.append(device_id)
        self.kernel.bus.dispatch()
        return ids

    def remove_device(self, device_id: str) -> None:
        device = self.devices[device_id]
        device.on_leave(self._ctx(device_id))
        self.devices.pop(device_id)
        self._states.pop(device_id, None)
        self._rngs.pop(device_id, None)
        self.kernel.emit("device.lifecycle", source=device_id,
                         action="leave", type=device.type_name)
        self.kernel.bus.dispatch()

    # Fault modes: "crash" = no activity at all; "silent" = no emissions
    # but still receives; "flaky" = randomly skips ~half its ticks.
    FAIL_MODES = ("crash", "silent", "flaky")

    def fail_device(self, device_id: str, mode: str = "crash") -> None:
        if mode not in self.FAIL_MODES:
            raise KeyError(f"unknown fail mode: {mode} (known: {self.FAIL_MODES})")
        device = self.devices[device_id]
        self._states[device_id]["failed"] = mode
        self.kernel.emit("device.lifecycle", source=device_id,
                         action="fail", mode=mode, type=device.type_name)
        self.kernel.bus.dispatch()

    def update_device(self, device_id: str, config: dict[str, Any]) -> None:
        device = self.devices[device_id]
        device.config.update(config)
        self.kernel.emit("device.lifecycle", source=device_id,
                         action="update", type=device.type_name,
                         config=config)
        self.kernel.bus.dispatch()

    def recover_device(self, device_id: str) -> None:
        self._states[device_id].pop("failed", None)
        self.kernel.emit("device.lifecycle", source=device_id, action="recover",
                         type=self.devices[device_id].type_name)
        self.kernel.bus.dispatch()

    def describe(self, device_id: str) -> dict[str, Any]:
        device = self.devices[device_id]
        return {
            "device_id": device_id,
            **device.metadata(),
            "vulnerabilities": [v.to_dict() for v in device.vulnerabilities()],
            "failed": self._states[device_id].get("failed"),
        }

    def list_devices(self) -> list[dict[str, Any]]:
        return [self.describe(did) for did in self.devices]

    # -- tick ---------------------------------------------------------------

    def on_tick(self, kernel: Kernel) -> None:
        for device_id, device in list(self.devices.items()):
            failed = self._states[device_id].get("failed")
            if failed in ("crash", "silent"):
                continue
            if failed == "flaky" and self._rngs[device_id].random() < 0.5:
                continue
            device.on_tick(self._ctx(device_id))

    # -- internals ------------------------------------------------------------

    def _ctx(self, device_id: str) -> DeviceContext:
        kernel = self.kernel

        def publish(event_type: str, data: dict[str, Any]) -> None:
            device = self.devices.get(device_id)
            if device is not None and event_type.startswith("telemetry"):
                data = {**data, "device_type": device.type_name,
                        "sensitivity": device.data_profile().tags()}
                if self.minimiser is not None:
                    data = self.minimiser(device_id, data)
            kernel.emit(event_type, source=device_id, **data)

        def send(dst: str, payload: dict[str, Any]) -> None:
            kernel.emit("net.send", source=device_id, src=device_id,
                        dst=dst, payload=payload)

        return DeviceContext(
            device_id=device_id,
            tick=kernel.tick,
            rng=self._rngs[device_id],
            state=self._states[device_id],
            publish=publish,
            send=send,
        )

    def _on_delivered(self, event: Event) -> None:
        dst = event.data.get("dst")
        device = self.devices.get(dst)
        if device is None or self._states[dst].get("failed") == "crash":
            return
        device.on_receive(self._ctx(dst), event.data.get("payload", {}))

    def _on_attached(self, event: Event) -> None:
        device_id = event.data.get("device")
        if device_id in self._states:
            self._states[device_id]["uplink"] = event.data.get("uplink")
