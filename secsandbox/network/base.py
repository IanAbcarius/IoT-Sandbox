"""NetworkTopology interface (ARCHITECTURE §4.2) and key types."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from typing import Any, Optional


@dataclass
class Link:
    """Attributes of a network link."""

    latency: int = 0          # extra ticks before delivery
    loss: float = 0.0         # drop probability per traversal
    bandwidth: float = 1.0    # relative capacity (used by DoS modelling)
    trust: float = 1.0        # used by the policy layer
    observed: bool = False    # an eavesdropper sees traffic on this link

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Delivery:
    """Outcome of attempting to deliver a packet."""

    outcome: str              # delivered | dropped | delayed | observed
    src: str = ""
    dst: str = ""
    delay: int = 0
    payload: dict[str, Any] = field(default_factory=dict)
    observers: list[str] = field(default_factory=list)


class NetworkTopology(ABC):
    """Base class for topology generators / network models."""

    kind: str = "abstract"

    @abstractmethod
    def build(self, spec: dict[str, Any]) -> None:
        """Construct the graph from a spec (star | mesh | hierarchical | hybrid)."""

    @abstractmethod
    def add_node(self, node_id: str, **attrs) -> None: ...

    @abstractmethod
    def remove_node(self, node_id: str) -> None: ...

    @abstractmethod
    def add_link(self, a: str, b: str, link: Optional[Link] = None) -> None: ...

    @abstractmethod
    def route(self, src: str, dst: str) -> Optional[list[str]]:
        """Return the node path from src to dst, or None if unreachable."""

    @abstractmethod
    def deliver(self, src: str, dst: str, payload: dict[str, Any],
                rng) -> Delivery: ...

    @abstractmethod
    def partition(self, set_a: list[str], set_b: list[str]) -> None:
        """Cut all links between the two node sets."""

    @abstractmethod
    def snapshot(self) -> dict[str, Any]:
        """Serialisable view of the current topology state."""
