"""Typed events carried on the internal bus.

Events are plain, JSON-serialisable values. They carry only logical
(simulated) time so that recorded runs replay identically.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Event:
    """A single bus event.

    type:   dotted event type, e.g. "telemetry.raw", "net.delivered".
    tick:   simulated tick at which the event was published.
    source: id of the publishing component (device id, module id, ...).
    data:   JSON-serialisable payload.
    """

    type: str
    tick: int
    source: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "tick": self.tick,
            "source": self.source,
            "data": self.data,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Event":
        return cls(type=d["type"], tick=d["tick"], source=d["source"],
                   data=d.get("data", {}))


def type_matches(pattern: str, event_type: str) -> bool:
    """Match an event type against a subscription pattern.

    Patterns are exact types ("detection"), prefixes with a trailing
    wildcard ("telemetry.*"), or "*" for everything.
    """
    if pattern == "*":
        return True
    if pattern.endswith(".*"):
        prefix = pattern[:-2]
        return event_type == prefix or event_type.startswith(prefix + ".")
    return event_type == pattern
