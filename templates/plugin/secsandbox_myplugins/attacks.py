"""Example attack plugin: pairs with the camera's declared
`unauthenticated_firmware_update` vulnerability and records ground
truth for scoring."""

from secsandbox.attacks.base import AttackPlan, AttackPlugin


class FirmwareTrojan(AttackPlugin):
    name = "firmware-trojan"
    category = "data_poisoning"
    requires_vuln = "unauthenticated_firmware_update"

    def plan(self, scenario_ctx, params) -> AttackPlan:
        return AttackPlan(name=self.name, category=self.category,
                          targets=scenario_ctx["targets"], params=params)

    def activate(self, ctx) -> None:
        # One-shot: push a malicious "firmware update" to each target.
        for target in ctx.targets:
            ctx.send(ctx.params.get("src", "hub"), target,
                     {"kind": "firmware", "image": "trojaned"})
            ctx.label(target, payload="trojaned-firmware")

    def step(self, ctx) -> None:
        pass
