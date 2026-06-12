"""Typed pub/sub event bus.

Components never call each other directly: they publish events and
subscribe to event-type patterns. Delivery is queued and drained at
well-defined points by the kernel (ordered, deterministic). The bus can
record every published event for replay, and supports a subscription
ACL hook used to enforce privacy boundaries (e.g. an FL coordinator may
not receive other devices' raw telemetry).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Callable, Optional

from secsandbox.bus.events import Event, type_matches

Handler = Callable[[Event], None]
AclCheck = Callable[[str, Event], bool]

_MAX_CASCADE = 100_000  # safety valve against publish/handle loops


@dataclass
class _Subscription:
    subscriber_id: str
    pattern: str
    handler: Handler


class EventBus:
    def __init__(self, record: bool = False):
        self._subs: list[_Subscription] = []
        self._queue: deque[Event] = deque()
        self._acl: Optional[AclCheck] = None
        self.recording: bool = record
        self.recorded: list[Event] = []

    # -- subscriptions -------------------------------------------------

    def subscribe(self, subscriber_id: str, pattern: str, handler: Handler) -> None:
        """Subscribe a handler to an event-type pattern.

        Subscribers are invoked in subscription order, which keeps
        delivery deterministic.
        """
        self._subs.append(_Subscription(subscriber_id, pattern, handler))

    def unsubscribe(self, subscriber_id: str) -> None:
        self._subs = [s for s in self._subs if s.subscriber_id != subscriber_id]

    def set_acl(self, check: Optional[AclCheck]) -> None:
        """Install an ACL hook: check(subscriber_id, event) -> allowed."""
        self._acl = check

    def subscriptions(self) -> list[tuple[str, str]]:
        return [(s.subscriber_id, s.pattern) for s in self._subs]

    # -- publishing ----------------------------------------------------

    def publish(self, event: Event) -> None:
        """Queue an event for delivery; recorded immediately so the
        record reflects canonical publish order."""
        if self.recording:
            self.recorded.append(event)
        self._queue.append(event)

    def dispatch(self) -> int:
        """Drain the queue, delivering each event to matching, ACL-allowed
        subscribers in subscription order. Events published by handlers
        are delivered in the same drain (cascade). Returns the number of
        events delivered."""
        delivered = 0
        while self._queue:
            if delivered > _MAX_CASCADE:
                raise RuntimeError("event cascade exceeded safety limit")
            event = self._queue.popleft()
            for sub in list(self._subs):
                if not type_matches(sub.pattern, event.type):
                    continue
                if self._acl is not None and not self._acl(sub.subscriber_id, event):
                    continue
                sub.handler(event)
            delivered += 1
        return delivered

    # -- recording / replay ---------------------------------------------

    def replay(self, events: list[Event]) -> None:
        """Re-publish a recorded event stream through this bus, delivering
        to current subscribers. Used to replay a run tick-for-tick."""
        for event in events:
            self.publish(event)
        self.dispatch()
