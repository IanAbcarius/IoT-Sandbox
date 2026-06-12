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


def test_unimplemented_commands_are_stubbed():
    invoke("up")
    for args in (["net", "build"], ["ai", "attach"], ["attack", "inject"],
                 ["scenario", "validate"], ["run"], ["metrics"],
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
