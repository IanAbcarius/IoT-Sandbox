"""Attack injector: loads attack plugins and applies them against
simulated targets on a schedule, keeping authoritative ground-truth
labels separate from the defender's view.

Containment: targets are sandbox-internal device/node ids only; attack
plugins can only publish events onto the in-process bus.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from functools import partial
from typing import Any, Callable, Optional

from secsandbox.attacks.base import CATEGORIES, AttackPlugin
from secsandbox.bus import Event
from secsandbox.kernel import Kernel


@dataclass
class AttackContext:
    """Context handed to attack plugins each hook call."""

    attack_id: str
    tick: int
    rng: random.Random
    targets: list[str]
    params: dict[str, Any]
    publish: Callable[[str, dict[str, Any]], None]
    send: Callable[[str, str, dict[str, Any]], None]   # send(src, dst, payload)
    nodes: Callable[[], list[str]]                     # all topology nodes
    tap: Callable[[str, bool], None]                   # eavesdrop a device's links
    label: Callable[..., None]                         # record ground truth


@dataclass
class _ScheduledAttack:
    attack_id: str
    plugin: AttackPlugin
    targets: list[str]
    start_tick: int
    duration: int        # 0 = until stopped
    state: str = "scheduled"   # scheduled -> active -> finished


class AttackInjector:
    def __init__(self, kernel: Kernel, network, devices):
        self.kernel = kernel
        self.network = network
        self.devices = devices
        self.attacks: dict[str, _ScheduledAttack] = {}
        self._rngs: dict[str, random.Random] = {}
        self._counter = 0

    # -- scheduling ---------------------------------------------------------

    def inject(self, name: str, targets: list[str] | None = None,
               params: dict[str, Any] | None = None, start_tick: int = 0,
               duration: int = 0,
               category: str | None = None) -> str:
        cls = self.kernel.registry.get("secsandbox.attacks", name)
        if category and category != cls.category:
            raise KeyError(
                f"attack '{name}' has category '{cls.category}', not '{category}'")
        self._counter += 1
        attack_id = f"atk-{self._counter}-{name}"
        plugin: AttackPlugin = cls(attack_id, params)
        resolved = self._resolve_targets(plugin, targets or [])
        scheduled = _ScheduledAttack(
            attack_id=attack_id, plugin=plugin, targets=resolved,
            start_tick=max(start_tick, 0), duration=duration)
        plugin.plan({"targets": resolved}, plugin.params)
        self.attacks[attack_id] = scheduled
        self._rngs[attack_id] = self.kernel.rng(f"attack:{attack_id}")
        self.kernel.emit("attack.scheduled", source=attack_id, name=name,
                         category=plugin.category, targets=resolved,
                         start_tick=scheduled.start_tick)
        self.kernel.bus.dispatch()
        return attack_id

    def _resolve_targets(self, plugin: AttackPlugin,
                         requested: list[str]) -> list[str]:
        """Expand type names to device ids and enforce the vuln/attack
        pairing: attacks may only target devices that *declare* the
        vulnerability the attack exercises."""
        required = getattr(plugin, "requires_vuln", None)
        all_devices = self.devices.devices

        expanded: list[str] = []
        for entry in requested:
            if entry in all_devices:
                expanded.append(entry)
            else:
                matches = [did for did, dev in all_devices.items()
                           if dev.type_name == entry]
                if not matches:
                    raise KeyError(f"unknown attack target: {entry}")
                expanded.extend(matches)
        if not requested:
            expanded = list(all_devices)

        if required is None:
            return expanded
        eligible = [did for did in expanded
                    if any(v.name == required
                           for v in all_devices[did].vulnerabilities())]
        if requested and len(eligible) < len(expanded):
            missing = sorted(set(expanded) - set(eligible))
            raise KeyError(
                f"targets {missing} do not declare vulnerability "
                f"'{required}' required by '{plugin.name}'")
        if not eligible:
            raise KeyError(
                f"no eligible targets declare vulnerability '{required}' "
                f"required by '{plugin.name}'")
        return eligible

    def list_attacks(self) -> list[dict[str, Any]]:
        return [{
            "attack_id": a.attack_id,
            "name": a.plugin.name,
            "category": a.plugin.category,
            "targets": a.targets,
            "start_tick": a.start_tick,
            "duration": a.duration,
            "state": a.state,
            "labels": len(a.plugin.labels),
        } for a in self.attacks.values()]

    def stop(self, attack_id: str) -> None:
        attack = self.attacks[attack_id]
        if attack.state == "active":
            self._finish(attack)
        else:
            attack.state = "finished"

    def ground_truth(self) -> list[dict[str, Any]]:
        labels = []
        for attack in self.attacks.values():
            labels.extend(l.to_dict() for l in attack.plugin.ground_truth())
        labels.sort(key=lambda l: (l["tick"], l["attack_id"], l["target"]))
        return labels

    # -- tick ------------------------------------------------------------------

    def on_tick(self, kernel: Kernel) -> None:
        for attack in list(self.attacks.values()):
            if (attack.state == "scheduled"
                    and kernel.tick >= attack.start_tick):
                attack.state = "active"
                ctx = self._ctx(attack)
                attack.plugin.activate(ctx)
                for pattern in getattr(attack.plugin, "observe_types", lambda: [])():
                    kernel.bus.subscribe(attack.attack_id, pattern,
                                         partial(self._deliver, attack.attack_id))
                kernel.emit("attack.started", source=attack.attack_id,
                            name=attack.plugin.name,
                            category=attack.plugin.category,
                            targets=attack.targets)
            if attack.state == "active":
                if (attack.duration
                        and kernel.tick >= attack.start_tick + attack.duration):
                    self._finish(attack)
                else:
                    attack.plugin.step(self._ctx(attack))

    def _finish(self, attack: _ScheduledAttack) -> None:
        attack.plugin.deactivate(self._ctx(attack))
        self.kernel.bus.unsubscribe(attack.attack_id)
        attack.state = "finished"
        self.kernel.emit("attack.finished", source=attack.attack_id,
                         name=attack.plugin.name)

    # -- internals ----------------------------------------------------------------

    def _deliver(self, attack_id: str, event: Event) -> None:
        attack = self.attacks.get(attack_id)
        if attack is not None and attack.state == "active":
            attack.plugin.on_event(self._ctx(attack), event)

    def _ctx(self, attack: _ScheduledAttack) -> AttackContext:
        kernel = self.kernel
        attack_id = attack.attack_id

        def publish(event_type: str, data: dict[str, Any]) -> None:
            kernel.emit(event_type, source=attack_id, **data)

        def send(src: str, dst: str, payload: dict[str, Any]) -> None:
            kernel.emit("net.send", source=attack_id, src=src, dst=dst,
                        payload=payload)

        def nodes() -> list[str]:
            if self.network.topology is None:
                return []
            return sorted(self.network.topology.graph.nodes)

        def tap(device_id: str, on: bool) -> None:
            self.network.set_tap(device_id, on)

        def label(target: str, **detail) -> None:
            attack.plugin.label(kernel.tick, target, **detail)

        return AttackContext(
            attack_id=attack_id,
            tick=kernel.tick,
            rng=self._rngs[attack_id],
            targets=attack.targets,
            params=attack.plugin.params,
            publish=publish,
            send=send,
            nodes=nodes,
            tap=tap,
            label=label,
        )
