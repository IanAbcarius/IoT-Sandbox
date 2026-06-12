"""DevicePlugin interface (ARCHITECTURE §4.1) and its key types."""

from __future__ import annotations

import random
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from typing import Any, Callable


@dataclass
class DataProfile:
    """Sensitivity tags for the data a device generates."""

    health: bool = False
    location: bool = False
    behavioral: bool = False
    identity: bool = False

    def tags(self) -> list[str]:
        return [k for k, v in asdict(self).items() if v]


@dataclass
class VulnSpec:
    """A declared, exploitable weakness an attack plugin can target."""

    name: str  # e.g. "unauthenticated_firmware_update"
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DeviceContext:
    """Per-tick context handed to a device plugin.

    Carries the simulated clock, the device's seeded RNG, a scoped bus
    publisher (source is fixed to the device id), a packet sender, and
    the device's own mutable state.
    """

    device_id: str
    tick: int
    rng: random.Random
    state: dict[str, Any]
    publish: Callable[[str, dict[str, Any]], None]
    send: Callable[[str, dict[str, Any]], None]  # send(dst_id, payload)


class DevicePlugin(ABC):
    """Base class for simulated devices.

    Subclasses set `type_name`, emit telemetry from `on_tick` via
    `ctx.publish`, and may declare vulnerabilities and a data profile.
    """

    type_name: str = "abstract"

    def __init__(self, device_id: str, config: dict[str, Any] | None = None):
        self.device_id = device_id
        self.config = config or {}

    def metadata(self) -> dict[str, Any]:
        return {
            "type": self.type_name,
            "version": "1.0",
            "capabilities": [],
            "data_profile": asdict(self.data_profile()),
        }

    def on_join(self, ctx: DeviceContext) -> None:  # noqa: B027
        pass

    @abstractmethod
    def on_tick(self, ctx: DeviceContext) -> None:
        """Advance internal state and emit telemetry via ctx.publish/send."""

    def on_receive(self, ctx: DeviceContext, packet: dict[str, Any]) -> None:  # noqa: B027
        pass

    def on_leave(self, ctx: DeviceContext) -> None:  # noqa: B027
        pass

    def vulnerabilities(self) -> list[VulnSpec]:
        return []

    def data_profile(self) -> DataProfile:
        return DataProfile()
