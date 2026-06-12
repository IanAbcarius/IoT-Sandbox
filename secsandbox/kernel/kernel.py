"""Sandbox kernel: run lifecycle, discrete clock, tick loop, seeding.

The kernel owns the event bus and a list of tick participants. Each
tick it emits `tick.start`, lets every participant act (in priority
order, draining the bus after each), then emits `tick.end`. All
randomness flows from one root seed via named child RNGs.
"""

from __future__ import annotations

import random
from typing import Protocol

from secsandbox.bus import Event, EventBus
from secsandbox.kernel.registry import PluginRegistry
from secsandbox.kernel.seeds import child_rng

KERNEL_SOURCE = "kernel"


class TickParticipant(Protocol):
    def on_tick(self, kernel: "Kernel") -> None: ...


class Kernel:
    def __init__(self, seed: int = 0, name: str = "sandbox",
                 record: bool = True, registry: PluginRegistry | None = None):
        self.seed = seed
        self.name = name
        self.tick = 0
        self.state = "created"  # created -> running -> stopped
        self.bus = EventBus(record=record)
        self.registry = registry if registry is not None else PluginRegistry()
        self._participants: list[tuple[int, int, object]] = []
        self._participant_count = 0

    # -- seeding --------------------------------------------------------

    def rng(self, component: str) -> random.Random:
        """Derive a deterministic, component-scoped RNG from the root seed."""
        return child_rng(self.seed, component)

    # -- participants ----------------------------------------------------

    def add_participant(self, participant: TickParticipant, priority: int = 50) -> None:
        """Register a tick participant. Lower priority runs first; ties
        run in registration order."""
        self._participants.append((priority, self._participant_count, participant))
        self._participant_count += 1
        self._participants.sort(key=lambda t: (t[0], t[1]))

    # -- lifecycle --------------------------------------------------------

    def emit(self, event_type: str, source: str = KERNEL_SOURCE, **data) -> None:
        self.bus.publish(Event(type=event_type, tick=self.tick, source=source,
                               data=data))

    def start(self) -> None:
        if self.state != "created":
            raise RuntimeError(f"cannot start kernel in state {self.state}")
        self.state = "running"
        self.emit("run.start", name=self.name, seed=self.seed)
        self.bus.dispatch()

    def step(self, ticks: int = 1) -> int:
        """Advance the simulated clock by `ticks`. Returns the new tick."""
        if self.state != "running":
            raise RuntimeError(f"cannot step kernel in state {self.state}")
        for _ in range(ticks):
            self.tick += 1
            self.emit("tick.start")
            self.bus.dispatch()
            for _, _, participant in self._participants:
                participant.on_tick(self)
                self.bus.dispatch()
            self.emit("tick.end")
            self.bus.dispatch()
        return self.tick

    def stop(self) -> None:
        if self.state == "stopped":
            return
        self.emit("run.stop", final_tick=self.tick)
        self.bus.dispatch()
        self.state = "stopped"
