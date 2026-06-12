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
from secsandbox.attacks.injector import AttackInjector
from secsandbox.devices.sim import DeviceSimulator
from secsandbox.devices.traffic import TrafficGenerator
from secsandbox.kernel.kernel import Kernel
from secsandbox.kernel.registry import PluginRegistry
from secsandbox.network.manager import NetworkManager
from secsandbox.observe.metrics import MetricsRegistry
from secsandbox.policy.host import PolicyHost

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
        self.attacks = AttackInjector(self.kernel, self.network, self.devices)
        self.policy = PolicyHost(self.kernel)
        self.kernel.add_participant(self.devices, priority=PRIO_DEVICES)
        self.kernel.add_participant(self.traffic, priority=PRIO_TRAFFIC)
        self.kernel.add_participant(self.attacks, priority=PRIO_ATTACKS)
        self.kernel.add_participant(self.network, priority=PRIO_NETWORK)
        self.kernel.start()

    def attach_observer(self, observer) -> None:
        """Hook point: subscribe an Observer (custom sink/exporter
        bridge, e.g. Prometheus/MLflow) to this run's bus."""
        self._observer_count = getattr(self, "_observer_count", 0) + 1
        sub_id = f"observer:{observer.name}:{self._observer_count}"
        for pattern in observer.subscribe():
            self.kernel.bus.subscribe(sub_id, pattern, observer.on_event)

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
        self.scenarios: dict[str, Any] = {}
        self.experiments: dict[str, dict[str, Any]] = {}
        self._counter = 0
        self._scenario_counter = 0
        self._experiment_counter = 0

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

    # -- attacks ----------------------------------------------------------------

    def attack_inject(self, sandbox_id: str, name: str,
                      category: str | None = None,
                      targets: list[str] | None = None,
                      params: dict[str, Any] | None = None,
                      start_tick: int = 0, duration: int = 0) -> dict[str, Any]:
        sandbox = self._sandbox(sandbox_id)
        try:
            attack_id = sandbox.attacks.inject(
                name, targets=targets, params=params,
                start_tick=start_tick, duration=duration, category=category)
        except KeyError as exc:
            raise EngineError(str(exc)) from None
        return {"attack_id": attack_id}

    def attack_list(self, sandbox_id: str) -> list[dict[str, Any]]:
        return self._sandbox(sandbox_id).attacks.list_attacks()

    def attack_stop(self, sandbox_id: str, attack_id: str) -> dict[str, Any]:
        sandbox = self._sandbox(sandbox_id)
        if attack_id not in sandbox.attacks.attacks:
            raise EngineError(f"unknown attack: {attack_id}")
        sandbox.attacks.stop(attack_id)
        return {"status": "stopped"}

    def attack_ground_truth(self, sandbox_id: str) -> list[dict[str, Any]]:
        return self._sandbox(sandbox_id).attacks.ground_truth()

    # -- policy ----------------------------------------------------------------

    def policy_load(self, sandbox_id: str,
                    spec: dict[str, Any]) -> dict[str, Any]:
        sandbox = self._sandbox(sandbox_id)
        try:
            sandbox.policy.load(spec)
        except KeyError as exc:
            raise EngineError(str(exc)) from None
        sandbox.devices.minimiser = sandbox.policy.minimise_telemetry
        return {"status": "loaded"}

    def policy_audit(self, sandbox_id: str) -> list[dict[str, Any]]:
        return self._sandbox(sandbox_id).policy.audit()

    # -- scenarios & experiments --------------------------------------------------

    def scenario_validate(self, document: dict[str, Any] | str) -> dict[str, Any]:
        from secsandbox.scenario.model import validate_scenario
        return validate_scenario(document, registry=self.registry)

    def scenario_load(self, document: dict[str, Any] | str) -> dict[str, Any]:
        from secsandbox.scenario.model import parse_scenario, validate_scenario
        result = validate_scenario(document, registry=self.registry)
        if not result["valid"]:
            raise EngineError("invalid scenario: " + "; ".join(result["errors"]))
        scenario = parse_scenario(document)
        self._scenario_counter += 1
        scenario_id = f"scn-{self._scenario_counter:04d}"
        self.scenarios[scenario_id] = scenario
        return {"scenario_id": scenario_id}

    def experiment_run(self, scenario_id: str, repeats: int = 1,
                       seeds: list[int] | None = None) -> dict[str, Any]:
        from secsandbox.experiment.runner import ExperimentRunner
        if scenario_id not in self.scenarios:
            raise EngineError(f"unknown scenario: {scenario_id}")
        scenario = self.scenarios[scenario_id]
        self._experiment_counter += 1
        experiment_id = f"exp-{self._experiment_counter:04d}"
        record = ExperimentRunner(self).run(experiment_id, scenario,
                                            repeats=repeats, seeds=seeds)
        self.experiments[experiment_id] = record
        return {"experiment_id": experiment_id}

    def experiment_show(self, experiment_id: str) -> dict[str, Any]:
        if experiment_id not in self.experiments:
            raise EngineError(f"unknown experiment: {experiment_id}")
        record = self.experiments[experiment_id]
        return {k: record[k] for k in
                ("experiment_id", "scenario", "seeds", "repeats", "summary",
                 "artifacts")}

    def experiment_results(self, experiment_id: str,
                           format: str = "json") -> dict[str, Any]:
        if experiment_id not in self.experiments:
            raise EngineError(f"unknown experiment: {experiment_id}")
        record = self.experiments[experiment_id]
        if format == "json":
            return record
        if format == "csv":
            path = record["artifacts"].get("csv")
            if path is None:
                raise EngineError("experiment was not exported as CSV")
            from pathlib import Path
            return {"format": "csv", "path": path,
                    "content": Path(path).read_text()}
        raise EngineError(f"unknown results format: {format}")

    # -- observability ----------------------------------------------------------

    def metrics_get(self, sandbox_id: str) -> dict[str, Any]:
        return self._sandbox(sandbox_id).metrics.snapshot()

    def metrics_text(self, sandbox_id: str) -> str:
        """Prometheus exposition format for scrape-based dashboards."""
        return self._sandbox(sandbox_id).metrics.to_prometheus_text()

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
