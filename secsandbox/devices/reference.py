"""Reference device plugins (MODULES §1).

Behaviours are deliberately simple but configurable; fidelity can grow
later without interface changes. Each device declares a data profile
(stamped onto its telemetry as sensitivity tags) and the
vulnerabilities attack plugins may exploit.
"""

from __future__ import annotations

from secsandbox.devices.base import (DataProfile, DeviceContext, DevicePlugin,
                                     VulnSpec)


class TempSensor(DevicePlugin):
    """Periodic scalar telemetry, low power."""

    type_name = "temp-sensor"

    def on_tick(self, ctx: DeviceContext) -> None:
        interval = int(self.config.get("interval", 5))
        if ctx.tick % interval != 0:
            return
        base = float(self.config.get("base", 20.0))
        temp = ctx.state.setdefault("temp", base)
        # Mean-reverting fluctuation: stationary, so long runs stay
        # within the distribution a detector trained on.
        temp += 0.1 * (base - temp) + ctx.rng.gauss(0, 0.2)
        ctx.state["temp"] = temp
        reading = {"metric": "temperature", "value": round(temp, 3)}
        ctx.publish("telemetry.raw", reading)
        if uplink := ctx.state.get("uplink"):
            ctx.send(uplink, {"kind": "telemetry", **reading})

    def vulnerabilities(self) -> list[VulnSpec]:
        return [VulnSpec("unauthenticated_firmware_update",
                         "accepts firmware blobs from anyone"),
                VulnSpec("unencrypted_traffic", "frames sent in cleartext")]


class HealthWearable(DevicePlugin):
    """High-rate vitals + location; mobile."""

    type_name = "health-wearable"

    def on_tick(self, ctx: DeviceContext) -> None:
        hr = ctx.state.setdefault("heart_rate", 72.0)
        hr += 0.05 * (72.0 - hr) + ctx.rng.gauss(0, 1.5)
        hr = min(180.0, max(40.0, hr))
        ctx.state["heart_rate"] = hr
        lat = ctx.state.setdefault("lat", 48.0) + ctx.rng.gauss(0, 1e-4)
        lon = ctx.state.setdefault("lon", 11.0) + ctx.rng.gauss(0, 1e-4)
        ctx.state["lat"], ctx.state["lon"] = lat, lon
        reading = {
            "metric": "vitals",
            "heart_rate": round(hr, 1),
            "spo2": round(min(100.0, 97 + ctx.rng.gauss(0, 0.5)), 1),
            "location": {"lat": round(lat, 6), "lon": round(lon, 6)},
        }
        ctx.publish("telemetry.raw", reading)
        if uplink := ctx.state.get("uplink"):
            ctx.send(uplink, {"kind": "telemetry", **reading})

    def data_profile(self) -> DataProfile:
        return DataProfile(health=True, location=True)

    def vulnerabilities(self) -> list[VulnSpec]:
        return [VulnSpec("weak_session_keys", "session keys replayable"),
                VulnSpec("unencrypted_traffic", "frames sent in cleartext")]


class SmartActuator(DevicePlugin):
    """Receives commands; has physical state."""

    type_name = "smart-actuator"

    def on_tick(self, ctx: DeviceContext) -> None:
        if ctx.tick % int(self.config.get("interval", 10)) != 0:
            return
        ctx.publish("telemetry.summary", {
            "metric": "actuator_state",
            "state": ctx.state.get("on", False),
            "actuations": ctx.state.get("actuations", 0),
        })

    def on_receive(self, ctx: DeviceContext, packet: dict) -> None:
        if packet.get("kind") != "command":
            return
        action = packet.get("action")
        if action == "toggle":
            ctx.state["on"] = not ctx.state.get("on", False)
        elif action in ("on", "off"):
            ctx.state["on"] = action == "on"
        ctx.state["actuations"] = ctx.state.get("actuations", 0) + 1
        ctx.publish("device.actuation", {"action": action,
                                         "state": ctx.state["on"]})

    def data_profile(self) -> DataProfile:
        return DataProfile(behavioral=True)

    def vulnerabilities(self) -> list[VulnSpec]:
        return [VulnSpec("unauthenticated_commands",
                         "executes any received command"),
                VulnSpec("no_rate_limiting", "no inbound rate limiting")]


class Gateway(DevicePlugin):
    """Aggregates/forwards traffic from child devices."""

    type_name = "gateway"

    def on_tick(self, ctx: DeviceContext) -> None:
        if ctx.tick % int(self.config.get("interval", 10)) != 0:
            return
        seen = ctx.state.get("packets_seen", 0)
        ctx.publish("telemetry.summary", {
            "metric": "gateway_throughput",
            "packets_seen": seen - ctx.state.get("packets_reported", 0),
        })
        ctx.state["packets_reported"] = seen

    def on_receive(self, ctx: DeviceContext, packet: dict) -> None:
        ctx.state["packets_seen"] = ctx.state.get("packets_seen", 0) + 1

    def vulnerabilities(self) -> list[VulnSpec]:
        return [VulnSpec("no_rate_limiting", "forwards unbounded traffic")]


class EdgeNode(DevicePlugin):
    """Local compute node; can host AI learners (a local model slot)."""

    type_name = "edge-node"

    def on_tick(self, ctx: DeviceContext) -> None:
        load = ctx.state.get("cpu_load", 0.2)
        load += 0.1 * (0.2 - load) + ctx.rng.gauss(0, 0.05)
        load = max(0.0, min(1.0, load))
        ctx.state["cpu_load"] = load
        if ctx.tick % int(self.config.get("interval", 5)) == 0:
            ctx.publish("telemetry.raw", {"metric": "cpu_load",
                                          "value": round(load, 3)})

    def metadata(self) -> dict:
        meta = super().metadata()
        meta["capabilities"] = ["model_host"]
        return meta

    def vulnerabilities(self) -> list[VulnSpec]:
        return [VulnSpec("unvalidated_model_updates",
                         "accepts model updates without validation"),
                VulnSpec("tamperable_training_data",
                         "local training data can be corrupted")]
