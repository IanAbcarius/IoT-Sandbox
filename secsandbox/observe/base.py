"""Observer interface (ARCHITECTURE §4.6)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from secsandbox.bus import Event


class Observer(ABC):
    """Base class for observers: record events, push metrics, export results."""

    name: str = "abstract"

    def subscribe(self) -> list[str]:
        """Event-type patterns this observer wants. Default: everything."""
        return ["*"]

    @abstractmethod
    def on_event(self, event: Event) -> None: ...

    def metric(self, name: str, value: float,
               labels: dict[str, str] | None = None) -> None:  # noqa: B027
        pass

    def flush(self) -> Any:
        """Write results; returns an artifact reference (e.g. a path)."""
        return None
