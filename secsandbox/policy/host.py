"""Policy host: wires a PolicyEngine plugin onto the bus.

Consumes `detection` signals, publishes enforceable `policy.decision`
events (the network layer enforces quarantine), emits `audit` events,
and provides the telemetry minimisation/consent filter applied at the
device boundary."""

from __future__ import annotations

from typing import Any

from secsandbox.bus import Event
from secsandbox.kernel import Kernel
from secsandbox.policy.base import PolicyEngine


class PolicyHost:
    def __init__(self, kernel: Kernel):
        self.kernel = kernel
        self.impl: PolicyEngine | None = None
        kernel.bus.subscribe("policy-host", "detection", self._on_detection)

    def load(self, spec: dict[str, Any]) -> None:
        cls = self.kernel.registry.get("secsandbox.policy",
                                       spec.get("engine", "default"))
        self.impl = cls()
        self.impl.load(spec)
        self.kernel.emit("policy.loaded", spec=spec)
        self.kernel.bus.dispatch()

    def audit(self) -> list[dict[str, Any]]:
        if self.impl is None:
            return []
        return [a.to_dict() for a in self.impl.audit()]

    # -- signals --------------------------------------------------------------

    def _on_detection(self, event: Event) -> None:
        if self.impl is None:
            return
        decision = self.impl.evaluate({
            "kind": "detection",
            "subject": event.data.get("subject", ""),
            "score": event.data.get("score"),
            "tick": event.tick,
        })
        self.kernel.emit("policy.decision", source="policy-host",
                         decision=decision.decision, subject=decision.subject,
                         reason=decision.reason)
        self.kernel.emit("audit", source="policy-host",
                         decision=decision.decision, subject=decision.subject,
                         reason=decision.reason)

    # -- device-boundary privacy filter ---------------------------------------------

    def minimise_telemetry(self, device_id: str,
                           data: dict[str, Any]) -> dict[str, Any]:
        if self.impl is None or not data.get("sensitivity"):
            return data
        if not self.impl.consent_check(device_id, "telemetry"):
            # No consent: strip sensitive payload entirely.
            stripped = {k: v for k, v in data.items()
                        if k in ("metric", "device_type", "sensitivity")}
            stripped["consent_blocked"] = True
            return stripped
        return self.impl.minimise(data, "telemetry")
