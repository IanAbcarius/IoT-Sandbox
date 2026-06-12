import asyncio
import json

import pytest

from secsandbox.kernel.engine import Engine
from secsandbox.mcp.server import create_server


def call(server, name, args=None):
    """Invoke an MCP tool; list-valued results come back as one content
    block per element."""
    blocks = asyncio.run(server.call_tool(name, args or {}))
    parsed = []
    for block in blocks:
        try:
            parsed.append(json.loads(block.text))
        except ValueError:
            parsed.append(block.text)
    return parsed[0] if len(parsed) == 1 else parsed


@pytest.fixture()
def server():
    return create_server(Engine())


def test_tool_catalogue_mirrors_cli(server):
    tools = {t.name for t in asyncio.run(server.list_tools())}
    expected = {"sandbox_up", "sandbox_down", "sandbox_status", "sandbox_step",
                "device_add", "device_list", "device_show", "device_remove",
                "device_fail",
                "net_build", "net_show", "net_partition",
                "ai_attach", "ai_detach", "ai_train", "ai_explain",
                "attack_inject", "attack_list", "attack_stop",
                "scenario_validate", "scenario_load",
                "experiment_run", "experiment_show", "results_export",
                "policy_load", "policy_audit", "metrics_get", "events_get"}
    assert expected <= tools


def test_agent_drives_full_experiment_via_mcp_alone(server, tmp_path):
    """Phase 5 exit criterion: an agent can author/load a scenario, run
    an experiment, and read results purely through MCP tools."""
    doc = {
        "scenario": {
            "name": "mcp-exp", "seed": 4, "duration_ticks": 250,
            "topology": {"kind": "star"},
            "devices": [
                {"type": "temp-sensor", "count": 3, "config": {"interval": 1}},
                {"type": "smart-actuator", "count": 1},
            ],
            "ai_modules": [{"name": "autoencoder-ids",
                            "config": {"window": 5, "warmup": 100}}],
            "policy": {"zta": "strict"},
            "attacks": [{"name": "packet-flood", "start_tick": 150,
                         "duration": 40, "targets": ["smart-actuator"],
                         "params": {"rate": 40}}],
            "export": {"formats": ["json"], "path": str(tmp_path)},
        }
    }
    validation = call(server, "scenario_validate", {"document": doc})
    assert validation["valid"] is True
    scenario_id = call(server, "scenario_load", {"document": doc})["scenario_id"]
    eid = call(server, "experiment_run",
               {"scenario_id": scenario_id})["experiment_id"]
    summary = call(server, "experiment_show", {"experiment_id": eid})
    assert summary["summary"]["detection_f1"]["mean"] > 0.5
    results = call(server, "results_export", {"experiment_id": eid})
    assert results["runs"][0]["metrics"]["detection_f1"] > 0.5


def test_interactive_tools_and_resources(server):
    sid = call(server, "sandbox_up", {"seed": 9})["sandbox_id"]
    call(server, "net_build", {"sandbox_id": sid, "kind": "star"})
    call(server, "device_add", {"sandbox_id": sid, "type": "health-wearable"})
    call(server, "sandbox_step", {"sandbox_id": sid, "ticks": 5})

    status = call(server, "sandbox_status", {"sandbox_id": sid})
    assert status["tick"] == 5

    events = call(server, "events_get",
                  {"sandbox_id": sid, "type": "telemetry"})
    assert len(events) == 5

    state = asyncio.run(server.read_resource(f"sandbox://{sid}/state"))
    assert json.loads(state[0].content)["tick"] == 5
    log = asyncio.run(server.read_resource(f"sandbox://{sid}/events"))
    assert "telemetry.raw" in log[0].content


def test_containment_attacks_limited_to_simulated_targets(server):
    from mcp.server.fastmcp.exceptions import ToolError

    sid = call(server, "sandbox_up", {})["sandbox_id"]
    call(server, "device_add", {"sandbox_id": sid, "type": "smart-actuator"})
    # Non-sandbox targets are rejected; the tool surfaces an error.
    with pytest.raises(ToolError, match="unknown attack target"):
        asyncio.run(server.call_tool(
            "attack_inject", {"sandbox_id": sid, "name": "packet-flood",
                              "targets": ["10.0.0.1"]}))


def test_prompts_available(server):
    prompts = {p.name for p in asyncio.run(server.list_prompts())}
    assert {"design_scenario", "diagnose_run"} <= prompts
    prompt = asyncio.run(server.get_prompt("design_scenario",
                                           {"goal": "test DoS"}))
    assert "scenario" in prompt.messages[0].content.text
