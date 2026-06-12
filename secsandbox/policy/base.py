"""PolicyEngine interface (ARCHITECTURE §4.5) and key types."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from typing import Any

DECISIONS = ("allow", "deny", "quarantine", "stepup")


@dataclass
class PolicyDecision:
    decision: str                  # allow | deny | quarantine | stepup
    subject: str = ""
    reason: str = ""
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class AuditEvent:
    tick: int
    decision: str
    subject: str
    reason: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PolicyEngine(ABC):
    """Base class for policy engines (ZTA, consent, minimisation)."""

    name: str = "abstract"

    @abstractmethod
    def load(self, policy_spec: dict[str, Any]) -> None: ...

    @abstractmethod
    def evaluate(self, request: dict[str, Any]) -> PolicyDecision: ...

    def on_signal(self, ctx, signal) -> None:  # noqa: B027
        """Consume AI detections / trust signals."""

    @abstractmethod
    def audit(self) -> list[AuditEvent]:
        """Immutable decision log."""

    def minimise(self, data: dict[str, Any], purpose: str) -> dict[str, Any]:
        return data

    def consent_check(self, subject: str, purpose: str) -> bool:
        return True
