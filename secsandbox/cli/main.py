"""Typer CLI: verb-noun commands mirroring the REST API and MCP tools.

All output is JSON on stdout so the three control planes can be
compared mechanically.
"""

from __future__ import annotations

import json
from typing import Any, Optional

import typer

from secsandbox.cli.client import get_client
from secsandbox.kernel.engine import EngineError

app = typer.Typer(help="IoT-SecSandbox: simulated IoT security experiments.",
                  no_args_is_help=True)
device_app = typer.Typer(help="Manage simulated devices.", no_args_is_help=True)
net_app = typer.Typer(help="Manage the simulated network topology.", no_args_is_help=True)
ai_app = typer.Typer(help="Attach and drive AI modules.", no_args_is_help=True)
attack_app = typer.Typer(help="Inject simulated attacks.", no_args_is_help=True)
scenario_app = typer.Typer(help="Validate and load declarative scenarios.", no_args_is_help=True)
policy_app = typer.Typer(help="Load policies and read the audit log.", no_args_is_help=True)
experiment_app = typer.Typer(help="Inspect experiments.", no_args_is_help=True)
results_app = typer.Typer(help="Export experiment results.", no_args_is_help=True)

app.add_typer(device_app, name="device")
app.add_typer(net_app, name="net")
app.add_typer(ai_app, name="ai")
app.add_typer(attack_app, name="attack")
app.add_typer(scenario_app, name="scenario")
app.add_typer(policy_app, name="policy")
app.add_typer(experiment_app, name="experiment")
app.add_typer(results_app, name="results")


def emit(data: Any) -> None:
    typer.echo(json.dumps(data, indent=2, default=str))


def run_op(op: str, *args: Any, **kwargs: Any) -> Any:
    try:
        return get_client().call(op, *args, **kwargs)
    except EngineError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from None


def resolve_sandbox(sandbox_id: Optional[str]) -> str:
    if sandbox_id:
        return sandbox_id
    default = run_op("default_sandbox_id")
    if default is None:
        typer.echo("error: no sandbox is up (run `sandbox up`)", err=True)
        raise typer.Exit(code=1)
    return default


# -- sandbox lifecycle ---------------------------------------------------

@app.command()
def up(name: Optional[str] = typer.Option(None, help="Run name."),
       seed: Optional[int] = typer.Option(None, help="Root seed (default 0).")):
    """Create and start a new sandbox run."""
    emit(run_op("sandbox_up", name=name, seed=seed))


@app.command()
def down(sandbox_id: Optional[str] = typer.Argument(None)):
    """Tear down a sandbox run."""
    emit(run_op("sandbox_down", resolve_sandbox(sandbox_id)))


@app.command()
def status(sandbox_id: Optional[str] = typer.Argument(None)):
    """Show run state."""
    emit(run_op("sandbox_status", resolve_sandbox(sandbox_id)))


@app.command()
def step(sandbox_id: Optional[str] = typer.Argument(None),
         ticks: int = typer.Option(1, help="Ticks to advance.")):
    """Advance the simulated clock."""
    emit(run_op("sandbox_step", resolve_sandbox(sandbox_id), ticks=ticks))


@app.command()
def logs(sandbox_id: Optional[str] = typer.Argument(None),
         type: Optional[str] = typer.Option(None, help="Event type prefix filter."),
         since: int = typer.Option(0, help="Only events at/after this tick.")):
    """Dump recorded events (NDJSON)."""
    events = run_op("events", resolve_sandbox(sandbox_id), type=type, since=since)
    for ev in events:
        typer.echo(json.dumps(ev, default=str))


# -- devices ------------------------------------------------------------

@device_app.command("add")
def device_add(type: str = typer.Argument(..., help="Registered device type."),
               sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id"),
               count: int = typer.Option(1),
               config: Optional[str] = typer.Option(None, help="JSON config.")):
    """Add simulated devices."""
    cfg = json.loads(config) if config else None
    emit(run_op("device_add", resolve_sandbox(sandbox_id), type=type,
                count=count, config=cfg))


@device_app.command("list")
def device_list(sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """List devices."""
    emit(run_op("device_list", resolve_sandbox(sandbox_id)))


@device_app.command("show")
def device_show(device_id: str,
                sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """Show one device."""
    emit(run_op("device_show", resolve_sandbox(sandbox_id), device_id))


@device_app.command("remove")
def device_remove(device_id: str,
                  sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """Remove a device."""
    emit(run_op("device_remove", resolve_sandbox(sandbox_id), device_id))


@device_app.command("fail")
def device_fail(device_id: str,
                mode: str = typer.Option("crash"),
                sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """Fail a device."""
    emit(run_op("device_fail", resolve_sandbox(sandbox_id), device_id, mode=mode))


# -- network ---------------------------------------------------------------

@net_app.command("build")
def net_build(kind: str = typer.Argument(..., help="star|mesh|hierarchical|hybrid"),
              nodes: int = typer.Option(1, help="Infrastructure node count."),
              layout: Optional[str] = typer.Option(None, help="JSON layout, e.g. '{\"gateways\": 5, \"edges\": 10}'."),
              link_defaults: Optional[str] = typer.Option(None, help="JSON link defaults."),
              sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """Build the network topology."""
    emit(run_op("net_build", resolve_sandbox(sandbox_id), kind=kind, nodes=nodes,
                layout=json.loads(layout) if layout else None,
                link_defaults=json.loads(link_defaults) if link_defaults else None))


@net_app.command("show")
def net_show(sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """Show topology state."""
    emit(run_op("net_show", resolve_sandbox(sandbox_id)))


@net_app.command("partition")
def net_partition(set_a: str = typer.Argument(..., help="JSON list of node ids."),
                  set_b: str = typer.Argument(..., help="JSON list of node ids."),
                  sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """Partition the network."""
    emit(run_op("net_partition", resolve_sandbox(sandbox_id),
                set_a=json.loads(set_a), set_b=json.loads(set_b)))


# -- stubs (implemented in later phases) -----------------------------------


@ai_app.command("attach")
def ai_attach(name: str = typer.Argument(..., help="Registered AI module name."),
              kind: Optional[str] = typer.Option(None),
              role: Optional[str] = typer.Option(None),
              config: Optional[str] = typer.Option(None, help="JSON config."),
              sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """Attach an AI module."""
    emit(run_op("ai_attach", resolve_sandbox(sandbox_id), name=name, kind=kind,
                role=role, config=json.loads(config) if config else None))


@ai_app.command("detach")
def ai_detach(module_id: str,
              sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """Detach an AI module."""
    emit(run_op("ai_detach", resolve_sandbox(sandbox_id), module_id))


@ai_app.command("train")
def ai_train(module_id: str,
             rounds: Optional[int] = typer.Option(None),
             sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """Train an AI module."""
    emit(run_op("ai_train", resolve_sandbox(sandbox_id), module_id,
                rounds=rounds))


@ai_app.command("explain")
def ai_explain(module_id: str,
               decision: str = typer.Argument("latest"),
               sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """Explain a decision."""
    emit(run_op("ai_explain", resolve_sandbox(sandbox_id), module_id,
                decision=decision))


@attack_app.command("inject")
def attack_inject(name: str = typer.Argument(..., help="Registered attack name."),
                  category: Optional[str] = typer.Option(None),
                  targets: Optional[str] = typer.Option(None, help="JSON list of device ids/types."),
                  params: Optional[str] = typer.Option(None, help="JSON params."),
                  start_tick: int = typer.Option(0),
                  duration: int = typer.Option(0, help="Ticks; 0 = until stopped."),
                  sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """Schedule an attack against simulated targets."""
    emit(run_op("attack_inject", resolve_sandbox(sandbox_id), name=name,
                category=category,
                targets=json.loads(targets) if targets else None,
                params=json.loads(params) if params else None,
                start_tick=start_tick, duration=duration))


@attack_app.command("list")
def attack_list(sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """List attacks."""
    emit(run_op("attack_list", resolve_sandbox(sandbox_id)))


@attack_app.command("stop")
def attack_stop(attack_id: str,
                sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """Stop an attack."""
    emit(run_op("attack_stop", resolve_sandbox(sandbox_id), attack_id))


def _read_document(path: str) -> str:
    from pathlib import Path
    p = Path(path)
    if not p.exists():
        typer.echo(f"error: no such file: {path}", err=True)
        raise typer.Exit(code=1)
    return p.read_text()


@scenario_app.command("validate")
def scenario_validate(file: str = typer.Argument(..., help="Scenario YAML/JSON file.")):
    """Validate a scenario document."""
    result = run_op("scenario_validate", _read_document(file))
    emit(result)
    if not result["valid"]:
        raise typer.Exit(code=1)


@scenario_app.command("load")
def scenario_load(file: str = typer.Argument(..., help="Scenario YAML/JSON file.")):
    """Load a scenario document."""
    emit(run_op("scenario_load", _read_document(file)))


@app.command("run")
def run_cmd(scenario_id: Optional[str] = typer.Option(None, help="A loaded scenario id."),
            file: Optional[str] = typer.Option(None, help="Scenario file (loads then runs)."),
            repeats: int = typer.Option(1),
            seeds: Optional[str] = typer.Option(None, help="Comma-separated seeds.")):
    """Run an experiment from a loaded scenario."""
    if scenario_id is None:
        if file is None:
            typer.echo("error: provide --scenario-id or --file", err=True)
            raise typer.Exit(code=1)
        scenario_id = run_op("scenario_load", _read_document(file))["scenario_id"]
    seed_list = [int(s) for s in seeds.split(",")] if seeds else None
    emit(run_op("experiment_run", scenario_id, repeats=repeats, seeds=seed_list))


@experiment_app.command("show")
def experiment_show(experiment_id: str):
    """Show an experiment summary."""
    emit(run_op("experiment_show", experiment_id))


@results_app.command("export")
def results_export(experiment_id: str,
                   format: str = typer.Option("json", help="json|csv")):
    """Export experiment results."""
    emit(run_op("experiment_results", experiment_id, format=format))


@policy_app.command("load")
def policy_load(spec: str = typer.Argument(..., help="JSON policy spec or a file path."),
                sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """Load a policy spec."""
    from pathlib import Path
    text = Path(spec).read_text() if Path(spec).exists() else spec
    emit(run_op("policy_load", resolve_sandbox(sandbox_id), json.loads(text)))


@policy_app.command("audit")
def policy_audit(sandbox_id: Optional[str] = typer.Option(None, "--sandbox-id")):
    """Show the policy audit log."""
    emit(run_op("policy_audit", resolve_sandbox(sandbox_id)))


@app.command()
def metrics(sandbox_id: Optional[str] = typer.Argument(None)):
    """Show metric snapshot."""
    emit(run_op("metrics_get", resolve_sandbox(sandbox_id)))


if __name__ == "__main__":
    app()
