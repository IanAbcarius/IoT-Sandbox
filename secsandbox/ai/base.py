"""AIModule interface (ARCHITECTURE §4.3) and key types.

One interface covers federated learning, RL responders, anomaly/IDS
detectors, and XAI wrappers; a module implements only the subset
relevant to its `kind`.
"""

from __future__ import annotations

from abc import ABC
from dataclasses import dataclass, field
from typing import Any

from secsandbox.bus import Event


@dataclass
class Decision:
    """An inference output: a detection, action, or score."""

    kind: str                      # e.g. "detection", "action"
    score: float = 0.0
    subject: str = ""              # device/node the decision concerns
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class Explanation:
    """XAI output: per-feature attributions for a decision."""

    decision_id: str
    attributions: dict[str, float]
    method: str = ""


@dataclass
class TrainResult:
    loss: float = 0.0
    accuracy: float = 0.0
    rounds: int = 0
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class ModelUpdate:
    """A model update published by an FL learner (never raw data)."""

    learner_id: str
    round: int
    params: Any
    num_samples: int = 0


class AIModule(ABC):
    """Base class for pluggable AI modules.

    kind ∈ {fl, rl, anomaly, xai, hybrid};
    role ∈ {coordinator, learner, detector, responder, explainer}.
    """

    name: str = "abstract"
    kind: str = "abstract"
    role: str = ""

    def __init__(self, module_id: str, config: dict[str, Any] | None = None):
        self.module_id = module_id
        self.config = config or {}

    def metadata(self) -> dict[str, Any]:
        return {"name": self.name, "kind": self.kind, "role": self.role,
                "capabilities": self.capabilities()}

    def capabilities(self) -> list[str]:
        return []

    def subscribe(self) -> list[str]:
        """Event-type patterns this module wants to receive."""
        return []

    def on_event(self, ctx, event: Event) -> None:  # noqa: B027
        """Streaming observation / inference."""

    def train(self, ctx, batch: Any = None) -> TrainResult:
        raise NotImplementedError(f"{self.name} does not support train()")

    def infer(self, ctx, input: Any) -> Decision:
        raise NotImplementedError(f"{self.name} does not support infer()")

    def explain(self, ctx, decision: Any) -> Explanation:
        raise NotImplementedError(f"{self.name} does not support explain()")

    # -- federated hooks (optional) ------------------------------------

    def get_params(self) -> Any:
        raise NotImplementedError

    def set_params(self, params: Any) -> None:
        raise NotImplementedError

    def local_update(self, ctx) -> ModelUpdate:
        raise NotImplementedError

    def aggregate(self, updates: list[ModelUpdate]) -> Any:
        raise NotImplementedError
