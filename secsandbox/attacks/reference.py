"""Reference attack plugins (MODULES §4).

Every plugin records authoritative ground-truth labels via ctx.label —
kept separate from the defender's view so detections can be scored.
All effects are simulated and sandbox-internal.
"""

from __future__ import annotations

from typing import Any

from secsandbox.attacks.base import AttackPlan, AttackPlugin
from secsandbox.bus import Event


class PacketFlood(AttackPlugin):
    """DoS: saturates targets' inbound links with junk packets."""

    name = "packet-flood"
    category = "dos"
    requires_vuln = "no_rate_limiting"

    def params_schema(self) -> dict[str, Any]:
        return {"rate": "packets per tick per target (default 30)",
                "src": "origin node (default hub/core)"}

    def plan(self, scenario_ctx, params) -> AttackPlan:
        return AttackPlan(name=self.name, category=self.category,
                          targets=scenario_ctx["targets"], params=params)

    def step(self, ctx) -> None:
        rate = int(ctx.params.get("rate", 30))
        src = ctx.params.get("src") or self._origin(ctx)
        for target in ctx.targets:
            for _ in range(rate):
                ctx.send(src, target, {"kind": "flood"})
            ctx.label(target, packets=rate)

    @staticmethod
    def _origin(ctx) -> str:
        nodes = ctx.nodes()
        for candidate in ("hub", "core"):
            if candidate in nodes:
                return candidate
        return nodes[0] if nodes else "hub"


class MitmRelay(AttackPlugin):
    """MITM: taps the targets' links; the network layer then emits
    `net.observed` for every frame crossing them."""

    name = "mitm-relay"
    category = "mitm"
    requires_vuln = "unencrypted_traffic"

    def plan(self, scenario_ctx, params) -> AttackPlan:
        return AttackPlan(name=self.name, category=self.category,
                          targets=scenario_ctx["targets"], params=params)

    def activate(self, ctx) -> None:
        for target in ctx.targets:
            ctx.tap(target, True)

    def observe_types(self) -> list[str]:
        return ["net.observed"]

    def on_event(self, ctx, event: Event) -> None:
        # Each frame actually seen is a malicious observation.
        for endpoint in (event.data.get("src"), event.data.get("dst")):
            if endpoint in ctx.targets:
                ctx.label(endpoint, frame=event.data.get("payload", {}).get("kind"))
                break

    def step(self, ctx) -> None:
        pass

    def deactivate(self, ctx) -> None:
        for target in ctx.targets:
            ctx.tap(target, False)


class FrameReplay(AttackPlugin):
    """Replay: captures frames delivered to targets, then re-emits them."""

    name = "frame-replay"
    category = "replay"
    requires_vuln = "weak_session_keys"

    def __init__(self, attack_id, params=None):
        super().__init__(attack_id, params)
        self._captured: list[dict[str, Any]] = []

    def plan(self, scenario_ctx, params) -> AttackPlan:
        return AttackPlan(name=self.name, category=self.category,
                          targets=scenario_ctx["targets"], params=params)

    def observe_types(self) -> list[str]:
        return ["net.delivered"]

    def on_event(self, ctx, event: Event) -> None:
        if event.data.get("dst") in ctx.targets and len(self._captured) < 100:
            self._captured.append({"src": event.data.get("src"),
                                   "dst": event.data.get("dst"),
                                   "payload": dict(event.data.get("payload", {}))})

    def step(self, ctx) -> None:
        if not self._captured:
            return
        for _ in range(int(ctx.params.get("rate", 1))):
            frame = ctx.rng.choice(self._captured)
            ctx.send(frame["src"], frame["dst"], dict(frame["payload"]))
            ctx.label(frame["dst"], replayed=frame["payload"].get("kind"))


class ModelPoisoning(AttackPlugin):
    """Data poisoning: fake learners submit crafted model updates each
    federated round, steering the global model away from the truth."""

    name = "model-poisoning"
    category = "data_poisoning"
    requires_vuln = "unvalidated_model_updates"

    def plan(self, scenario_ctx, params) -> AttackPlan:
        return AttackPlan(name=self.name, category=self.category,
                          targets=scenario_ctx["targets"], params=params)

    def observe_types(self) -> list[str]:
        return ["fl.round.start"]

    def on_event(self, ctx, event: Event) -> None:
        import numpy as np
        params = np.asarray(event.data["params"], dtype=float)
        boost = float(ctx.params.get("boost", 5.0))
        count = max(1, round(float(ctx.params.get("malicious_fraction", 0.2))
                             * max(len(ctx.targets), 1)))
        rnd = event.data["round"]
        for i in range(count):
            # Push the global model in a random adversarial direction,
            # scaled to dominate honest (clipped) updates.
            noise = [ctx.rng.gauss(0, 1) for _ in range(len(params))]
            poisoned = [boost * n - 0.5 * p for n, p in zip(noise, params)]
            learner_id = f"{ctx.attack_id}-fake-{i}"
            ctx.publish("model.update", {
                "learner": learner_id,
                "round": rnd,
                "params": poisoned,
                "num_samples": int(ctx.params.get("claimed_samples", 300)),
                "epsilon_spent": 0.0,
            })
            ctx.label(ctx.targets[i % len(ctx.targets)] if ctx.targets else learner_id,
                      round=rnd, fake_learner=learner_id)

    def step(self, ctx) -> None:
        pass


class LabelFlip(AttackPlugin):
    """Data poisoning: corrupts a fraction of targets' local training
    labels (consumed by device-bound learners)."""

    name = "label-flip"
    category = "data_poisoning"
    requires_vuln = "tamperable_training_data"

    def activate(self, ctx) -> None:
        fraction = float(ctx.params.get("fraction", 0.5))
        for target in ctx.targets:
            ctx.publish("attack.label_flip",
                        {"target": target, "fraction": fraction})
            ctx.label(target, fraction=fraction)

    def plan(self, scenario_ctx, params) -> AttackPlan:
        return AttackPlan(name=self.name, category=self.category,
                          targets=scenario_ctx["targets"], params=params)

    def step(self, ctx) -> None:
        pass


class EvasionInput(AttackPlugin):
    """Adversarial ML: malicious traffic shaped to stay under the
    detector's threshold (tests false-negative accounting)."""

    name = "evasion-input"
    category = "adversarial_ml"
    requires_vuln = "no_rate_limiting"

    def plan(self, scenario_ctx, params) -> AttackPlan:
        return AttackPlan(name=self.name, category=self.category,
                          targets=scenario_ctx["targets"], params=params)

    def step(self, ctx) -> None:
        period = int(ctx.params.get("period", 5))  # low and slow: stay
        if period > 1 and ctx.tick % period:       # inside the benign
            return                                 # traffic envelope
        rate = int(ctx.params.get("rate", 1))
        src = PacketFlood._origin(ctx)
        for target in ctx.targets:
            for _ in range(rate):
                ctx.send(src, target, {"kind": "telemetry"})  # mimics benign
            ctx.label(target, packets=rate, evasive=True)


class TopologyScan(AttackPlugin):
    """Recon: probes reachability node by node to map the network."""

    name = "topology-scan"
    category = "recon"
    requires_vuln = None

    def __init__(self, attack_id, params=None):
        super().__init__(attack_id, params)
        self._index = 0

    def plan(self, scenario_ctx, params) -> AttackPlan:
        return AttackPlan(name=self.name, category=self.category,
                          targets=scenario_ctx["targets"], params=params)

    def step(self, ctx) -> None:
        nodes = ctx.nodes()
        if not nodes:
            return
        src = ctx.params.get("src") or nodes[0]
        per_tick = int(ctx.params.get("rate", 3))
        for _ in range(per_tick):
            probe = nodes[self._index % len(nodes)]
            self._index += 1
            if probe == src:
                continue
            ctx.send(src, probe, {"kind": "probe"})
            ctx.publish("attack.scan", {"probe": probe, "src": src})
            ctx.label(probe, probe_from=src)
