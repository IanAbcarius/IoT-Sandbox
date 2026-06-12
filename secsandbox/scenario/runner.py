"""Scenario planner/runner: turns a validated scenario into a concrete,
reproducible run through the same Engine API the CLI/REST/MCP use."""

from __future__ import annotations

from typing import Any

from secsandbox.experiment.scoring import score_run
from secsandbox.scenario.model import Scenario


def run_scenario(engine, scenario: Scenario,
                 seed: int | None = None) -> dict[str, Any]:
    """Execute one scenario run; returns its scored results."""
    run_seed = scenario.seed if seed is None else seed
    sid = engine.sandbox_up(name=scenario.name, seed=run_seed)["sandbox_id"]
    try:
        engine.sandboxes[sid].traffic.command_rate = scenario.traffic.command_rate
        engine.net_build(sid, kind=scenario.topology.kind,
                         nodes=scenario.topology.nodes,
                         layout=scenario.topology.layout,
                         link_defaults=scenario.topology.link_defaults or None)
        device_count = 0
        for spec in scenario.devices:
            engine.device_add(sid, type=spec.type, count=spec.count,
                              config=spec.config or None)
            device_count += spec.count

        if scenario.policy is not None:
            engine.policy_load(sid, {**scenario.policy.model_dump(exclude={"extra"}),
                                     **scenario.policy.extra})

        # Attach AI modules; explainers (attaches_to) resolve after their
        # targets, so order them last.
        name_to_ids: dict[str, list[str]] = {}
        ordered = sorted(scenario.ai_modules, key=lambda m: m.attaches_to is not None)
        sandbox = engine.sandboxes[sid]
        for module in ordered:
            config = dict(module.config)
            if module.attaches_to:
                config["attaches_to"] = name_to_ids[module.attaches_to][0]
            if module.bind:
                bound = [did for did, dev in sandbox.devices.devices.items()
                         if dev.type_name == module.bind]
                ids = []
                for did in bound:
                    result = engine.ai_attach(sid, name=module.name,
                                              kind=module.kind, role=module.role,
                                              config={**config, "device": did})
                    ids.append(result["module_id"])
            else:
                result = engine.ai_attach(sid, name=module.name,
                                          kind=module.kind, role=module.role,
                                          config=config)
                ids = [result["module_id"]]
            name_to_ids.setdefault(module.name, []).extend(ids)

        for attack in scenario.attacks:
            engine.attack_inject(sid, name=attack.name,
                                 category=attack.category,
                                 targets=attack.targets or None,
                                 params=attack.params,
                                 start_tick=attack.start_tick,
                                 duration=attack.duration)

        engine.sandbox_step(sid, ticks=scenario.duration_ticks)

        events = engine.events(sid)
        labels = engine.attack_ground_truth(sid)
        scores: dict[str, Any] = score_run(events, labels,
                                           scenario.duration_ticks,
                                           device_count)
        snap = engine.metrics_get(sid)
        gauges = snap["gauges"]
        for key in ("model_accuracy", "model_loss"):
            if key in gauges:
                scores[key] = gauges[key]
        epsilons = [v for k, v in gauges.items()
                    if k.startswith("privacy_epsilon_spent")]
        if epsilons:
            scores["privacy_epsilon_spent"] = max(epsilons)

        selected = ({k: scores.get(k) for k in scenario.metrics}
                    if scenario.metrics else dict(scores))
        result = {
            "scenario": scenario.name,
            "seed": run_seed,
            "duration_ticks": scenario.duration_ticks,
            "metrics": selected,
            "all_scores": scores,
            "ground_truth_labels": len(labels),
            "events": len(events),
        }
        if "ndjson" in scenario.export.formats:
            # Carried to the experiment runner, which writes the
            # replayable per-run event log artifact.
            result["_events"] = events
        return result
    finally:
        engine.sandbox_down(sid)
