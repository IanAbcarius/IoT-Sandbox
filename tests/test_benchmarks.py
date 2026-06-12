"""Benchmark suite goldens: the canonical scenarios must reproduce the
committed baseline metrics (within float tolerance for cross-platform
numeric variation)."""

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from run_benchmarks import ABS_TOL, BASELINES, BENCH_DIR, compare  # noqa: E402

from secsandbox.kernel.engine import Engine
from secsandbox.scenario.model import parse_scenario
from secsandbox.scenario.runner import run_scenario


@pytest.fixture(scope="module")
def results():
    out = {}
    for path in sorted(BENCH_DIR.glob("*.yaml")):
        scenario = parse_scenario(path.read_text())
        out[scenario.name] = run_scenario(Engine(), scenario)["metrics"]
    return out


def test_benchmarks_match_baselines(results):
    baselines = json.loads(BASELINES.read_text())
    assert set(results) == set(baselines)
    failures = compare(results, baselines)
    assert not failures, "\n".join(failures)


def test_benchmark_story_is_qualitatively_sound(results):
    b1 = results["b1-dos-detection"]
    assert b1["detection_f1"] == pytest.approx(1.0, abs=ABS_TOL)
    assert b1["mitigated_labels"] > 40  # quarantine neutralised the flood

    clean = results["b2-fl-clean"]["model_accuracy"]
    poisoned = results["b3-fl-poisoning"]["model_accuracy"]
    assert clean > 0.8
    assert poisoned < clean - 0.1  # poisoning measurably hurts the model

    b4 = results["b4-evasion-false-negatives"]
    assert b4["ground_truth_labels"] > 0
    assert b4["detection_recall"] == 0.0  # evasion fully missed (by design)
