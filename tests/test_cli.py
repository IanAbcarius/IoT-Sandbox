import json

import pytest
from typer.testing import CliRunner

from secsandbox.cli.main import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("SECSANDBOX_STATE", str(tmp_path / "engine.pkl"))


def invoke(*args):
    return runner.invoke(app, list(args))


def test_up_status_step_down_roundtrip():
    result = invoke("up", "--seed", "5")
    assert result.exit_code == 0, result.output
    sandbox_id = json.loads(result.output)["sandbox_id"]

    result = invoke("status", sandbox_id)
    status = json.loads(result.output)
    assert status["seed"] == 5
    assert status["tick"] == 0
    assert status["state"] == "running"

    result = invoke("step", sandbox_id, "--ticks", "7")
    assert json.loads(result.output)["tick"] == 7

    result = invoke("down", sandbox_id)
    assert json.loads(result.output)["status"] == "down"

    result = invoke("status", sandbox_id)
    assert result.exit_code == 1


def test_default_sandbox_resolution():
    invoke("up")
    result = invoke("status")
    assert result.exit_code == 0
    assert json.loads(result.output)["tick"] == 0


def test_no_sandbox_error():
    result = invoke("status")
    assert result.exit_code == 1


def test_device_add_and_logs():
    invoke("up", "--seed", "1")
    result = invoke("device", "add", "null", "--count", "2")
    assert result.exit_code == 0, result.output
    ids = json.loads(result.output)["device_ids"]
    assert len(ids) == 2

    invoke("step", "--ticks", "3")
    result = invoke("logs", "--type", "telemetry")
    lines = [json.loads(l) for l in result.output.strip().splitlines()]
    assert len(lines) == 6

    result = invoke("device", "list")
    assert len(json.loads(result.output)) == 2


def test_ai_workflow_via_cli_survives_persistence():
    """AI modules (numpy/sklearn state) must survive the CLI's pickle
    round-trip between invocations."""
    invoke("up", "--seed", "3")
    invoke("device", "add", "temp-sensor", "--count", "2")
    coord = json.loads(invoke("ai", "attach", "fedavg-coordinator").output)["module_id"]
    invoke("ai", "attach", "dp-learner", "--config",
           '{"device": "temp-sensor-1", "dp_epsilon": 3.0}')
    result = invoke("ai", "train", coord, "--rounds", "2")
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["rounds"] == 2

    result = invoke("metrics")
    assert "model_accuracy" in json.loads(result.output)["gauges"]


def test_unimplemented_commands_are_stubbed():
    invoke("up")
    for args in (["attack", "inject"], ["scenario", "validate"], ["run"],
                 ["policy", "load"]):
        result = invoke(*args)
        assert result.exit_code == 3, args


def test_deterministic_cli_runs(tmp_path, monkeypatch):
    outputs = []
    for run_dir in ("a", "b"):
        monkeypatch.setenv("SECSANDBOX_STATE", str(tmp_path / run_dir / "e.pkl"))
        invoke("up", "--seed", "9")
        invoke("device", "add", "null")
        invoke("step", "--ticks", "5")
        outputs.append(invoke("logs").output)
    assert outputs[0] == outputs[1]
