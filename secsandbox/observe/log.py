"""Structured event log observer: records every bus event it sees and
flushes a replayable NDJSON artifact."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from secsandbox.bus import Event
from secsandbox.observe.base import Observer


class EventLogObserver(Observer):
    name = "event-log"

    def __init__(self, path: str | Path = "events.ndjson",
                 patterns: list[str] | None = None):
        self.path = str(path)
        self.patterns = patterns or ["*"]
        self.events: list[dict[str, Any]] = []

    def subscribe(self) -> list[str]:
        return list(self.patterns)

    def on_event(self, event: Event) -> None:
        self.events.append(event.to_dict())

    def flush(self) -> str:
        import json
        path = Path(self.path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(json.dumps(e, default=str)
                                  for e in self.events))
        return str(path)
