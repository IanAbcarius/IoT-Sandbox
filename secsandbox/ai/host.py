"""AI module host.

Attaches AIModule plugins to a sandbox: wires their subscriptions onto
the event bus, provides each with a scoped context, and enforces the
privacy-boundary subscription ACL (an FL module may publish
`model.update` but can never receive another device's raw telemetry).
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from functools import partial
from typing import Any, Callable, Optional

from secsandbox.ai.base import AIModule, Explanation, TrainResult
from secsandbox.bus import Event
from secsandbox.kernel import Kernel
from secsandbox.kernel.seeds import child_seed
from secsandbox.observe.metrics import MetricsRegistry


@dataclass
class AIContext:
    """Context handed to AI modules on every hook call."""

    module_id: str
    tick: int
    rng: random.Random
    seed: int                      # the run's root seed
    publish: Callable[[str, dict[str, Any]], None]
    dispatch: Callable[[], int]
    metric: Callable[..., None]    # metric(name, value, labels=None) -> gauge
    inc: Callable[..., None]       # inc(name, labels=None) -> counter
    get_module: Callable[[str], Optional[AIModule]]


class AIHost:
    def __init__(self, kernel: Kernel, metrics: MetricsRegistry):
        self.kernel = kernel
        self.metrics = metrics
        self.modules: dict[str, AIModule] = {}
        self._rngs: dict[str, random.Random] = {}
        self._counter = 0
        kernel.bus.set_acl(self._acl)

    # -- attachment ------------------------------------------------------

    def attach(self, name: str, kind: str | None = None,
               role: str | None = None,
               config: dict[str, Any] | None = None) -> str:
        cls = self.kernel.registry.get("secsandbox.ai", name)
        self._counter += 1
        module_id = f"ai-{self._counter}-{name}"
        module: AIModule = cls(module_id, config)
        if kind and kind != module.kind:
            raise KeyError(f"module '{name}' has kind '{module.kind}', not '{kind}'")
        if role:
            module.role = role
        module.seed = child_seed(self.kernel.seed, module_id)
        self.modules[module_id] = module
        self._rngs[module_id] = self.kernel.rng(f"ai:{module_id}")
        for pattern in module.subscribe():
            self.kernel.bus.subscribe(module_id, pattern,
                                      partial(self._deliver, module_id))
        self.kernel.emit("ai.attached", source=module_id, name=name,
                         kind=module.kind, role=module.role)
        self.kernel.bus.dispatch()
        return module_id

    def detach(self, module_id: str) -> None:
        self.modules.pop(module_id)
        self._rngs.pop(module_id, None)
        self.kernel.bus.unsubscribe(module_id)
        self.kernel.emit("ai.detached", source=module_id)
        self.kernel.bus.dispatch()

    # -- module operations ---------------------------------------------------

    def train(self, module_id: str, batch: dict[str, Any] | None = None) -> TrainResult:
        module = self.modules[module_id]
        return module.train(self._ctx(module_id), batch)

    def explain(self, module_id: str, decision: str) -> Explanation:
        module = self.modules[module_id]
        return module.explain(self._ctx(module_id), decision)

    # -- internals ---------------------------------------------------------------

    def _deliver(self, module_id: str, event: Event) -> None:
        module = self.modules.get(module_id)
        if module is not None:
            module.on_event(self._ctx(module_id), event)

    def _ctx(self, module_id: str) -> AIContext:
        kernel = self.kernel
        metrics = self.metrics

        def publish(event_type: str, data: dict[str, Any]) -> None:
            kernel.emit(event_type, source=module_id, **data)

        def metric(name: str, value: float, labels=None) -> None:
            metrics.set_gauge(name, value, labels)

        def inc(name: str, labels=None) -> None:
            metrics.inc(name, 1.0, labels)

        return AIContext(
            module_id=module_id,
            tick=kernel.tick,
            rng=self._rngs[module_id],
            seed=kernel.seed,
            publish=publish,
            dispatch=kernel.bus.dispatch,
            metric=metric,
            inc=inc,
            get_module=self.modules.get,
        )

    def _acl(self, subscriber_id: str, event: Event) -> bool:
        """Privacy boundary: FL modules never receive raw telemetry from
        devices other than the one they are bound to (coordinators have
        no binding, so they receive none at all)."""
        module = self.modules.get(subscriber_id)
        if module is None:
            return True  # not an AI module; not our concern
        if event.type == "telemetry.raw" and module.kind == "fl":
            return event.source == module.config.get("device")
        return True
