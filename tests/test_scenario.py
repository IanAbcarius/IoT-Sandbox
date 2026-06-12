import json
from pathlib import Path

import pytest

from secsandbox.kernel.engine import Engine, EngineError
from secsandbox.scenario.model import parse_scenario, scenario_json_schema

SCENARIOS = Path(__file__).parent.parent / "scenarios"


def dos_scenario(tmp_path, **overrides) -> str:
    doc = {
        "scenario": {
            "name": "dos-test",
            "seed": 42,
            "duration_ticks": 300,
            "topology": {"kind": "star"},
            "devices": [
                {"type": "temp-sensor", "count": 3, "config": {"interval": 1}},
                {"type": "smart-actuator", "count": 1},
            ],
            "ai_modules": [
                {"name": "autoencoder-ids", "kind": "anomaly",
                 "config": {"window": 5, "warmup": 100}},
            ],
            "policy": {"zta": "strict"},
            "attacks": [
                {"name": "packet-flood", "category": "dos",
                 "start_tick": 150, "duration": 50,
                 "targets": ["smart-actuator"], "params": {"rate": 40}},
            ],
            "metrics": ["detection_precision", "detection_recall",
                        "detection_f1", "mttd", "mttr",
                        "false_positive_rate"],
            "export": {"formats": ["json", "csv"],
                       "path": str(tmp_path / "results")},
            **overrides,
        }
    }
    return json.dumps(doc)


def test_schema_published():
    schema = scenario_json_schema()
    assert "scenario" in schema["properties"]


def test_validate_catches_errors():
    engine = Engine()
    assert engine.scenario_validate("scenario: {name: x}")["valid"] is False

    bad_plugin = {"scenario": {"name": "x", "duration_ticks": 10,
                               "topology": {"kind": "star"},
                               "devices": [{"type": "warp-drive"}]}}
    result = engine.scenario_validate(bad_plugin)
    assert result["valid"] is False
    assert "warp-drive" in result["errors"][0]

    with pytest.raises(EngineError):
        engine.scenario_load(bad_plugin)


def test_shipped_example_scenarios_are_valid():
    engine = Engine()
    for path in SCENARIOS.glob("*.yaml"):
        result = engine.scenario_validate(path.read_text())
        assert result["valid"], (path.name, result["errors"])


def test_dos_scenario_end_to_end_scored(tmp_path):
    """Phase 4 exit criterion: one scenario file produces a complete,
    reproducible attack/defence run with scored results."""
    engine = Engine()
    sid = engine.scenario_load(dos_scenario(tmp_path))["scenario_id"]
    eid = engine.experiment_run(sid)["experiment_id"]

    summary = engine.experiment_show(eid)
    metrics = summary["summary"]
    assert metrics["detection_recall"]["mean"] > 0.5
    assert metrics["detection_f1"]["mean"] > 0.5
    assert metrics["mttd"]["mean"] >= 0
    assert metrics["mttr"]["mean"] >= 0  # strict ZTA quarantined the target

    record = engine.experiment_results(eid)
    assert record["runs"][0]["ground_truth_labels"] == 50

    # Artifacts written in both formats.
    assert Path(summary["artifacts"]["json"]).exists()
    csv_result = engine.experiment_results(eid, format="csv")
    assert "detection_f1" in csv_result["content"]


def test_same_scenario_and_seed_yields_identical_metrics(tmp_path):
    def run_metrics():
        engine = Engine()
        sid = engine.scenario_load(dos_scenario(tmp_path))["scenario_id"]
        eid = engine.experiment_run(sid)["experiment_id"]
        return engine.experiment_results(eid)["runs"][0]["metrics"]

    assert run_metrics() == run_metrics()


def test_multi_seed_sweep(tmp_path):
    engine = Engine()
    sid = engine.scenario_load(dos_scenario(tmp_path))["scenario_id"]
    eid = engine.experiment_run(sid, seeds=[1, 2, 3])["experiment_id"]
    record = engine.experiment_results(eid)
    assert [r["seed"] for r in record["runs"]] == [1, 2, 3]
    assert record["repeats"] == 3


def test_fl_scenario_with_binding_runs(tmp_path):
    text = (SCENARIOS / "fl-under-poisoning.yaml").read_text()
    scenario = parse_scenario(text)
    scenario.duration_ticks = 200
    scenario.attacks[0].start_tick = 100
    scenario.export.path = str(tmp_path / "results")

    engine = Engine()
    from secsandbox.scenario.runner import run_scenario
    result = run_scenario(engine, scenario)
    metrics = result["metrics"]
    assert metrics["model_accuracy"] is not None
    assert metrics["privacy_epsilon_spent"] > 0
    assert metrics["ground_truth_labels"] > 0
