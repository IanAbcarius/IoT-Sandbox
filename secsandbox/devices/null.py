"""Trivial "null" device: does nothing but tick. Used to validate the
plugin discovery and tick plumbing end-to-end."""

from __future__ import annotations

from secsandbox.devices.base import DeviceContext, DevicePlugin


class NullDevice(DevicePlugin):
    type_name = "null"

    def on_tick(self, ctx: DeviceContext) -> None:
        ctx.state["ticks_seen"] = ctx.state.get("ticks_seen", 0) + 1
        ctx.publish("telemetry.raw", {"ticks_seen": ctx.state["ticks_seen"]})
