"""The single Engine API.

The CLI, the REST API, and the MCP server are all thin adapters over
this class, so behaviour is identical regardless of how the sandbox is
driven. The engine manages named sandbox runs; each run wraps a kernel
plus the subsystems wired onto its event bus.
"""

from __future__ import annotations

from typing import Any

from dataclasses import asdict

from secsandbox.ai.host import AIHost
from secsandbox.devices.sim import DeviceSimulator
from secsandbox.devices.traffic import TrafficGenerator
from secsandbox.kernel.kernel import Kernel
from secsandbox.kernel.registry import PluginRegistry
from secsandbox.network.manager import NetworkManager
from secsandbox.observe.metrics import MetricsRegistry

# Tick-participant priorities (lower runs first within a tick), matching
# the tick model in ARCHITECTURE §2.
PRIO_DEVICES = 10
PRIO_TRAFFIC = 20
PRIO_ATTACKS = 30
PRIO_NETWORK = 40


class EngineError(Exception):
    """A user-facing engine error (unknown id, bad request, ...)."""


class Sandbox:
    """One sandbox run: a kernel plus the subsystems attached to it."""

    def __init__(self, sandbox_id: str, name: str, seed: int,
                 registry: PluginRegistry | None = None):
        self.sandbox_id = sandbox_id
        self.kernel = Kernel(seed=seed, name=name, record=True,
                             registry=registry)
        self.metrics = MetricsRegistry()
        self.devices = DeviceSimulator(self.kernel)
        self.traffic = TrafficGenerator(self.kernel)
        self.network = NetworkManager(self.kernel)
        self.ai = AIHost(self.kernel, self.metrics)
        self.kernel.add_participant(self.devices, priority=PRIO_DEVICES)
        self.kernel.add_participant(self.traffic, priority=PRIO_TRAFFIC)
        self.kernel.add_participant(self.network, priority=PRIO_NETWORK)
        self.kernel.start()

    def status(self) -> dict[str, Any]:
        return {
            "sandbox_id": self.sandbox_id,
            "name": self.kernel.name,
            "seed": self.kernel.seed,
            "tick": self.kernel.tick,
            "state": self.kernel.state,
            "devices": len(self.devices.devices),
            "topology": (self.network.topology.spec.get("kind")
                         if self.network.topology else None),
            "events_recorded": len(self.kernel.bus.recorded),
        }


class Engine:
    def __init__(self, registry: PluginRegistry | None = None):
        self.registry = registry if registry is not None else PluginRegistry()
        self.sandboxes: dict[str, Sandbox] = {}
        self._counter = 0

    # -- helpers -----------------------------------------------------------

    def _sandbox(self, sandbox_id: str) -> Sandbox:
        try:
            return self.sandboxes[sandbox_id]
        except KeyError:
            raise EngineError(f"unknown sandbox: {sandbox_id}") from None

    def default_sandbox_id(self) -> str | None:
        """The sole/most recent sandbox id, for CLI convenience."""
        return next(reversed(self.sandboxes), None)

    # -- sandbox lifecycle ----------------------------------------------------

    def sandbox_up(self, name: str | None = None,
                   seed: int | None = None) -> dict[str, Any]:
        self._counter += 1
        sandbox_id = f"sb-{self._counter:04d}"
        sandbox = Sandbox(sandbox_id, name or sandbox_id,
                          seed if seed is not None else 0,
                          registry=self.registry)
        self.sandboxes[sandbox_id] = sandbox
        return {"sandbox_id": sandbox_id}

    def sandbox_down(self, sandbox_id: str) -> dict[str, Any]:
        sandbox = self._sandbox(sandbox_id)
        sandbox.kernel.stop()
        del self.sandboxes[sandbox_id]
        return {"status": "down"}

    def sandbox_status(self, sandbox_id: str) -> dict[str, Any]:
        return self._sandbox(sandbox_id).status()

    def sandbox_step(self, sandbox_id: str, ticks: int = 1) -> dict[str, Any]:
        sandbox = self._sandbox(sandbox_id)
        new_tick = sandbox.kernel.step(ticks)
        return {"tick": new_tick}

    # -- devices ---------------------------------------------------------------

    def device_add(self, sandbox_id: str, type: str, count: int = 1,
                   config: dict[str, Any] | None = None) -> dict[str, Any]:
        sandbox = self._sandbox(sandbox_id)
        try:
            ids = sandbox.devices.add_device(type, count, config)
        except KeyError as exc:
            raise EngineError(str(exc)) from None
        return {"device_ids": ids}

    def device_list(self, sandbox_id: str) -> list[dict[str, Any]]:
        return self._sandbox(sandbox_id).devices.list_devices()

    def device_show(self, sandbox_id: str, device_id: str) -> dict[str, Any]:
        sandbox = self._sandbox(sandbox_id)
        if device_id not in sandbox.devices.devices:
            raise EngineError(f"unknown device: {device_id}")
        return sandbox.devices.describe(device_id)

    def device_remove(self, sandbox_id: str, device_id: str) -> dict[str, Any]:
        sandbox = self._sandbox(sandbox_id)
        if device_id not in sandbox.devices.devices:
            raise EngineError(f"unknown device: {device_id}")
        sandbox.devices.remove_device(device_id)
        return {"status": "removed"}

    def device_fail(self, sandbox_id: str, device_id: str,
                    mode: str = "crash") -> dict[str, Any]:
        sandbox = self._sandbox(sandbox_id)
        if device_id not in sandbox.devices.devices:
            raise EngineError(f"unknown device: {device_id}")
        try:
            sandbox.devices.fail_device(device_id, mode)
        except KeyError as exc:
            raise EngineError(str(exc)) from None
        return {"status": "failed", "mode": mode}

    def device_update(self, sandbox_id: str, device_id: str,
                      config: dict[str, Any]) -> dict[str, Any]:
        sandbox = self._sandbox(sandbox_id)
        if device_id not in sandbox.devices.devices:
            raise EngineError(f"unknown device: {device_id}")
        sandbox.devices.update_device(device_id, config)
        return {"status": "updated"}

    # -- network -----------------------------------------------------------

    def net_build(self, sandbox_id: str, kind: str, nodes: int = 1,
                  layout: dict[str, Any] | None = None,
                  link_defaults: dict[str, Any] | None = None) -> dict[str, Any]:
        sandbox = self._sandbox(sandbox_id)
        spec: dict[str, Any] = {"kind": kind, "nodes": nodes,
                                "layout": layout or {}}
        if link_defaults:
            spec["link_defaults"] = link_defaults
        try:
            return sandbox.network.build(spec)
        except (ValueError, KeyError) as exc:
            raise EngineError(str(exc)) from None

    def net_show(self, sandbox_id: str) -> dict[str, Any]:
        return self._sandbox(sandbox_id).network.snapshot()

    def net_partition(self, sandbox_id: str, set_a: list[str],
                      set_b: list[str]) -> dict[str, Any]:
        self._sandbox(sandbox_id).network.partition(set_a, set_b)
        return {"status": "partitioned"}

    # -- AI modules -----------------------------------------------------------

    def ai_attach(self, sandbox_id: str, name: str, kind: str | None = None,
                  role: str | None = None,
                  config: dict[str, Any] | None = None) -> dict[str, Any]:
        sandbox = self._sandbox(sandbox_id)
        try:
            module_id = sandbox.ai.attach(name, kind=kind, role=role,
                                          config=config)
        except KeyError as exc:
            raise EngineError(str(exc)) from None
        return {"module_id": module_id}

    def ai_detach(self, sandbox_id: str, module_id: str) -> dict[str, Any]:
        sandbox = self._sandbox(sandbox_id)
        if module_id not in sandbox.ai.modules:
            raise EngineError(f"unknown AI module: {module_id}")
        sandbox.ai.detach(module_id)
        return {"status": "detached"}

    def ai_train(self, sandbox_id: str, module_id: str,
                 rounds: int | None = None,
                 batch: dict[str, Any] | None = None) -> dict[str, Any]:
        sandbox = self._sandbox(sandbox_id)
        if module_id not in sandbox.ai.modules:
            raise EngineError(f"unknown AI module: {module_id}")
        merged = dict(batch or {})
        if rounds is not None:
            merged["rounds"] = rounds
        try:
            result = sandbox.ai.train(module_id, merged)
        except NotImplementedError as exc:
            raise EngineError(str(exc)) from None
        return asdict(result)

    def ai_explain(self, sandbox_id: str, module_id: str,
                   decision: str = "latest") -> dict[str, Any]:
        sandbox = self._sandbox(sandbox_id)
        if module_id not in sandbox.ai.modules:
            raise EngineError(f"unknown AI module: {module_id}")
        try:
            explanation = sandbox.ai.explain(module_id, decision)
        except (KeyError, NotImplementedError) as exc:
            raise EngineError(str(exc)) from None
        return asdict(explanation)

    # -- observability ----------------------------------------------------------

    def metrics_get(self, sandbox_id: str) -> dict[str, Any]:
        return self._sandbox(sandbox_id).metrics.snapshot()

    # -- events -------------------------------------------------------------

    def events(self, sandbox_id: str, type: str | None = None,
               since: int = 0) -> list[dict[str, Any]]:
        sandbox = self._sandbox(sandbox_id)
        out = []
        for ev in sandbox.kernel.bus.recorded:
            if ev.tick < since:
                continue
            if type and not ev.type.startswith(type):
                continue
            out.append(ev.to_dict())
        return out
