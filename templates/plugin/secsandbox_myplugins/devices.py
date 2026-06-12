"""Example device plugin: a smart camera with a sensitive data profile
and a declared vulnerability an attack can pair with."""

from secsandbox.devices.base import (DataProfile, DeviceContext, DevicePlugin,
                                     VulnSpec)


class SmartCamera(DevicePlugin):
    type_name = "smart-camera"

    def on_tick(self, ctx: DeviceContext) -> None:
        # Use ctx.rng only — determinism depends on it.
        if ctx.tick % int(self.config.get("interval", 3)) != 0:
            return
        motion = ctx.rng.random() < 0.1
        ctx.publish("telemetry.raw", {"metric": "motion", "value": motion})
        if uplink := ctx.state.get("uplink"):
            ctx.send(uplink, {"kind": "telemetry", "motion": motion})

    def data_profile(self) -> DataProfile:
        return DataProfile(behavioral=True, identity=True)

    def vulnerabilities(self) -> list[VulnSpec]:
        return [VulnSpec("unauthenticated_firmware_update",
                         "accepts firmware blobs from anyone")]
