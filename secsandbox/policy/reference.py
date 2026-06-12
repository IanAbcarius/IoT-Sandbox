"""Reference policy engine: Zero-Trust evaluation driven by AI
detections, consent gating, and data minimisation at the device
boundary, with an immutable audit log."""

from __future__ import annotations

from typing import Any

from secsandbox.policy.base import AuditEvent, PolicyDecision, PolicyEngine


class ReferencePolicyEngine(PolicyEngine):
    name = "default"

    def __init__(self):
        self._spec: dict[str, Any] = {}
        self._suspicion: dict[str, int] = {}
        self._audit: list[AuditEvent] = []

    # -- configuration -----------------------------------------------------

    def load(self, policy_spec: dict[str, Any]) -> None:
        self._spec = dict(policy_spec)

    @property
    def zta(self) -> str:
        return self._spec.get("zta", "strict")          # strict|moderate|off

    @property
    def consent(self) -> str:
        return self._spec.get("consent", "optional")    # required|optional

    @property
    def minimisation(self) -> str:
        return self._spec.get("minimisation", "off")    # aggressive|off

    # -- ZTA ------------------------------------------------------------------

    def evaluate(self, request: dict[str, Any]) -> PolicyDecision:
        """Evaluate an access/trust request. Detection signals raise the
        subject's risk; strict ZTA quarantines on first detection,
        moderate after repeated detections, off never."""
        subject = request.get("subject", "")
        kind = request.get("kind", "access")
        decision = PolicyDecision(decision="allow", subject=subject,
                                  reason="default-allow")
        if kind == "detection" and self.zta != "off":
            self._suspicion[subject] = self._suspicion.get(subject, 0) + 1
            threshold = 1 if self.zta == "strict" else int(
                self._spec.get("suspicion_threshold", 3))
            if self._suspicion[subject] >= threshold:
                decision = PolicyDecision(
                    decision="quarantine", subject=subject,
                    reason=f"zta:{self.zta}: {self._suspicion[subject]} "
                           f"detection(s)",
                    data={"score": request.get("score")})
            else:
                decision = PolicyDecision(
                    decision="stepup", subject=subject,
                    reason=f"zta:{self.zta}: suspicion "
                           f"{self._suspicion[subject]}/{threshold}")
        elif kind == "access" and self.zta != "off":
            if self._suspicion.get(subject, 0) > 0:
                decision = PolicyDecision(decision="deny", subject=subject,
                                          reason="subject under suspicion")
        self._audit.append(AuditEvent(
            tick=int(request.get("tick", 0)), decision=decision.decision,
            subject=subject, reason=decision.reason,
            data={"kind": kind}))
        return decision

    def audit(self) -> list[AuditEvent]:
        return list(self._audit)

    # -- privacy obligations -----------------------------------------------------

    def consent_check(self, subject: str, purpose: str) -> bool:
        if self.consent != "required":
            return True
        consented = self._spec.get("consented_subjects")
        if consented is None:
            return bool(self._spec.get("default_consent", True))
        return subject in consented

    def minimise(self, data: dict[str, Any], purpose: str) -> dict[str, Any]:
        """Transform telemetry to the least sensitive sufficient form."""
        if self.minimisation != "aggressive":
            return data
        out = dict(data)
        if isinstance(out.get("location"), dict):
            out["location"] = {k: round(float(v), 1)
                               for k, v in out["location"].items()}
        for vital in ("heart_rate", "spo2"):
            if isinstance(out.get(vital), (int, float)):
                out[vital] = round(float(out[vital]) / 5.0) * 5.0
        out["minimised"] = True
        return out
