"""MCP server: exposes the sandbox to AI agents as tools, resources,
and prompts. A thin adapter over the same Engine API the CLI and REST
API use — it holds no simulation logic of its own.

Containment: the engine is simulation-only. Targets are sandbox-internal
device/node ids, the network layer has no real egress, and attacks are
limited to the registered simulation plugins.

Run with:  python -m secsandbox.mcp.server   (stdio transport)
"""

from __future__ import annotations

import json
from typing import Any, Optional

from mcp.server.fastmcp import FastMCP

from secsandbox.kernel.engine import Engine


def create_server(engine: Engine | None = None) -> FastMCP:
    mcp = FastMCP(
        "iot-secsandbox",
        instructions=(
            "Drive simulated IoT security experiments: build networks of "
            "simulated devices, attach AI detectors/learners, inject "
            "simulated attacks, and read scored results. Everything is "
            "sandbox-internal; nothing touches real systems."),
    )
    eng = engine if engine is not None else Engine()

    # -- sandbox lifecycle -------------------------------------------------

    @mcp.tool()
    def sandbox_up(name: Optional[str] = None, seed: Optional[int] = None) -> dict:
        """Create and start a new sandbox run."""
        return eng.sandbox_up(name=name, seed=seed)

    @mcp.tool()
    def sandbox_down(sandbox_id: str) -> dict:
        """Tear down a sandbox run."""
        return eng.sandbox_down(sandbox_id)

    @mcp.tool()
    def sandbox_status(sandbox_id: str) -> dict:
        """Show a sandbox's run state."""
        return eng.sandbox_status(sandbox_id)

    @mcp.tool()
    def sandbox_step(sandbox_id: str, ticks: int = 1) -> dict:
        """Advance the simulated clock by `ticks`."""
        return eng.sandbox_step(sandbox_id, ticks=ticks)

    # -- devices -----------------------------------------------------------------

    @mcp.tool()
    def device_add(sandbox_id: str, type: str, count: int = 1,
                   config: Optional[dict] = None) -> dict:
        """Add `count` simulated devices of `type` to the sandbox."""
        return eng.device_add(sandbox_id, type=type, count=count, config=config)

    @mcp.tool()
    def device_list(sandbox_id: str) -> list:
        """List simulated devices."""
        return eng.device_list(sandbox_id)

    @mcp.tool()
    def device_show(sandbox_id: str, device_id: str) -> dict:
        """Show one device: metadata, vulnerabilities, failure state."""
        return eng.device_show(sandbox_id, device_id)

    @mcp.tool()
    def device_remove(sandbox_id: str, device_id: str) -> dict:
        """Remove a simulated device."""
        return eng.device_remove(sandbox_id, device_id)

    @mcp.tool()
    def device_fail(sandbox_id: str, device_id: str, mode: str = "crash") -> dict:
        """Fail a device (modes: crash, silent, flaky)."""
        return eng.device_fail(sandbox_id, device_id, mode=mode)

    # -- network --------------------------------------------------------------------

    @mcp.tool()
    def net_build(sandbox_id: str, kind: str, nodes: int = 1,
                  layout: Optional[dict] = None,
                  link_defaults: Optional[dict] = None) -> dict:
        """Build the network topology (star|mesh|hierarchical|hybrid)."""
        return eng.net_build(sandbox_id, kind=kind, nodes=nodes, layout=layout,
                             link_defaults=link_defaults)

    @mcp.tool()
    def net_show(sandbox_id: str) -> dict:
        """Show the current topology state."""
        return eng.net_show(sandbox_id)

    @mcp.tool()
    def net_partition(sandbox_id: str, set_a: list[str], set_b: list[str]) -> dict:
        """Cut all links between two node sets (network split)."""
        return eng.net_partition(sandbox_id, set_a=set_a, set_b=set_b)

    # -- AI modules ----------------------------------------------------------------------

    @mcp.tool()
    def ai_attach(sandbox_id: str, name: str, kind: Optional[str] = None,
                  role: Optional[str] = None,
                  config: Optional[dict] = None) -> dict:
        """Attach an AI module (detector, FL coordinator/learner, explainer)."""
        return eng.ai_attach(sandbox_id, name=name, kind=kind, role=role,
                             config=config)

    @mcp.tool()
    def ai_detach(sandbox_id: str, module_id: str) -> dict:
        """Detach an AI module."""
        return eng.ai_detach(sandbox_id, module_id)

    @mcp.tool()
    def ai_train(sandbox_id: str, module_id: str,
                 rounds: Optional[int] = None,
                 batch: Optional[dict] = None) -> dict:
        """Train an AI module (e.g. run federated rounds)."""
        return eng.ai_train(sandbox_id, module_id, rounds=rounds, batch=batch)

    @mcp.tool()
    def ai_explain(sandbox_id: str, module_id: str,
                   decision: str = "latest") -> dict:
        """Get an XAI explanation (feature attributions) for a decision."""
        return eng.ai_explain(sandbox_id, module_id, decision=decision)

    # -- attacks (simulated, sandbox-internal only) -------------------------------------------

    @mcp.tool()
    def attack_inject(sandbox_id: str, name: str,
                      category: Optional[str] = None,
                      targets: Optional[list[str]] = None,
                      params: Optional[dict] = None,
                      start_tick: int = 0, duration: int = 0) -> dict:
        """Schedule a simulated attack against sandbox-internal targets.
        Targets must be registered simulated devices declaring the
        vulnerability the attack exercises."""
        return eng.attack_inject(sandbox_id, name=name, category=category,
                                 targets=targets, params=params,
                                 start_tick=start_tick, duration=duration)

    @mcp.tool()
    def attack_list(sandbox_id: str) -> list:
        """List scheduled/active attacks."""
        return eng.attack_list(sandbox_id)

    @mcp.tool()
    def attack_stop(sandbox_id: str, attack_id: str) -> dict:
        """Stop an attack."""
        return eng.attack_stop(sandbox_id, attack_id)

    # -- scenarios & experiments ------------------------------------------------------------------

    @mcp.tool()
    def scenario_validate(document: dict | str) -> dict:
        """Validate a declarative scenario (YAML text or JSON object)."""
        return eng.scenario_validate(document)

    @mcp.tool()
    def scenario_load(document: dict | str) -> dict:
        """Load a declarative scenario; returns a scenario_id."""
        return eng.scenario_load(document)

    @mcp.tool()
    def experiment_run(scenario_id: str, repeats: int = 1,
                       seeds: Optional[list[int]] = None) -> dict:
        """Run an experiment from a loaded scenario; returns experiment_id."""
        return eng.experiment_run(scenario_id, repeats=repeats, seeds=seeds)

    @mcp.tool()
    def experiment_show(experiment_id: str) -> dict:
        """Show an experiment's summary (metric means/stds, artifacts)."""
        return eng.experiment_show(experiment_id)

    @mcp.tool()
    def results_export(experiment_id: str, format: str = "json") -> dict:
        """Export full experiment results (json|csv)."""
        return eng.experiment_results(experiment_id, format=format)

    # -- policy & observability ----------------------------------------------------------------------

    @mcp.tool()
    def policy_load(sandbox_id: str, spec: dict) -> dict:
        """Load a policy spec (zta, consent, minimisation)."""
        return eng.policy_load(sandbox_id, spec)

    @mcp.tool()
    def policy_audit(sandbox_id: str) -> list:
        """Read the immutable policy decision log."""
        return eng.policy_audit(sandbox_id)

    @mcp.tool()
    def metrics_get(sandbox_id: str) -> dict:
        """Get the live metrics snapshot."""
        return eng.metrics_get(sandbox_id)

    @mcp.tool()
    def events_get(sandbox_id: str, type: Optional[str] = None,
                   since: int = 0) -> list:
        """Read recorded bus events (optionally filtered by type prefix)."""
        return eng.events(sandbox_id, type=type, since=since)

    # -- resources --------------------------------------------------------------------------

    @mcp.resource("sandbox://{sandbox_id}/state")
    def sandbox_state(sandbox_id: str) -> str:
        """Live run state of a sandbox."""
        return json.dumps(eng.sandbox_status(sandbox_id), default=str)

    @mcp.resource("sandbox://{sandbox_id}/events")
    def sandbox_events(sandbox_id: str) -> str:
        """Structured event log (NDJSON)."""
        return "\n".join(json.dumps(e, default=str)
                         for e in eng.events(sandbox_id))

    @mcp.resource("experiment://{experiment_id}/results")
    def experiment_resource(experiment_id: str) -> str:
        """Result artifacts of an experiment."""
        return json.dumps(eng.experiment_results(experiment_id), default=str)

    # -- prompts ----------------------------------------------------------------------------

    @mcp.prompt()
    def design_scenario(goal: str = "evaluate an anomaly detector under DoS") -> str:
        """Guided template for authoring a scenario file."""
        from secsandbox.scenario.model import scenario_json_schema
        return (
            f"Design an IoT-SecSandbox scenario to: {goal}.\n\n"
            "Produce a YAML document with top-level key `scenario` "
            "following this JSON schema:\n\n"
            f"{json.dumps(scenario_json_schema(), indent=2)}\n\n"
            f"Available device types: {eng.registry.names('secsandbox.devices')}\n"
            f"Available AI modules: {eng.registry.names('secsandbox.ai')}\n"
            f"Available attacks: {eng.registry.names('secsandbox.attacks')}\n\n"
            "Validate it with the scenario_validate tool, load it with "
            "scenario_load, then run it with experiment_run.")

    @mcp.prompt()
    def diagnose_run(experiment_id: str) -> str:
        """Walk metrics and the audit log to explain an outcome."""
        return (
            f"Diagnose experiment {experiment_id}: call experiment_show for "
            "the metric summary, then results_export for per-run detail. "
            "Explain detection precision/recall/F1, MTTD and MTTR, whether "
            "quarantine mitigated the attack (mitigated_labels), and any "
            "model accuracy / privacy budget trends. Suggest one concrete "
            "change to improve the defence.")

    return mcp


server = create_server()

if __name__ == "__main__":
    server.run(transport="stdio")
