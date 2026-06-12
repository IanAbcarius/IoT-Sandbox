"""AttackPlugin interface (ARCHITECTURE §4.4) and key types.

Containment: attack plugins act only on simulated, sandbox-internal
targets. The network layer has no real egress.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from typing import Any

CATEGORIES = ("dos", "mitm", "replay", "data_poisoning", "adversarial_ml", "recon")


@dataclass
class AttackPlan:
    name: str
    category: str
    targets: list[str]
    start_tick: int = 0
    duration: int = 0  # 0 = until stopped
    params: dict[str, Any] = field(default_factory=dict)


@dataclass
class GroundTruthLabel:
    """Authoritative record of one malicious action, kept separate from
    the defender's view so detections can be scored."""

    tick: int
    attack_id: str
    category: str
    target: str
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AttackPlugin(ABC):
    """Base class for attack plugins.

    `requires_vuln` names the declared device vulnerability this attack
    exercises; the injector only accepts targets that declare it. This
    is how attack/defence pairs are wired without coupling code.
    """

    name: str = "abstract"
    category: str = "abstract"
    requires_vuln: str | None = None

    def __init__(self, attack_id: str, params: dict[str, Any] | None = None):
        self.attack_id = attack_id
        self.params = params or {}
        self.labels: list[GroundTruthLabel] = []

    def metadata(self) -> dict[str, Any]:
        return {"name": self.name, "category": self.category,
                "params_schema": self.params_schema()}

    def params_schema(self) -> dict[str, Any]:
        return {}

    @abstractmethod
    def plan(self, scenario_ctx: dict[str, Any],
             params: dict[str, Any]) -> AttackPlan: ...

    def activate(self, ctx) -> None:  # noqa: B027
        pass

    @abstractmethod
    def step(self, ctx) -> None:
        """Emit this tick's malicious activity (and ground-truth labels)."""

    def deactivate(self, ctx) -> None:  # noqa: B027
        pass

    def observe_types(self) -> list[str]:
        """Event-type patterns this attack wants while active (e.g. a
        replay attack capturing frames)."""
        return []

    def on_event(self, ctx, event) -> None:  # noqa: B027
        """Receive events matching observe_types() while active."""

    def label(self, tick: int, target: str, **detail) -> None:
        self.labels.append(GroundTruthLabel(
            tick=tick, attack_id=self.attack_id, category=self.category,
            target=target, detail=detail))

    def ground_truth(self) -> list[GroundTruthLabel]:
        return list(self.labels)
