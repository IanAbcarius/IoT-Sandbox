#!/usr/bin/env python
"""Run the canonical benchmark suite and compare against (or update)
the committed baselines.

    python scripts/run_benchmarks.py            # run + compare
    python scripts/run_benchmarks.py --update   # refresh baselines.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
BENCH_DIR = ROOT / "scenarios" / "benchmarks"
BASELINES = ROOT / "benchmarks" / "baselines.json"

ABS_TOL = 0.08  # float tolerance across BLAS/platform variation


def run_suite() -> dict[str, dict]:
    from secsandbox.kernel.engine import Engine
    from secsandbox.scenario.model import parse_scenario
    from secsandbox.scenario.runner import run_scenario

    results = {}
    for path in sorted(BENCH_DIR.glob("*.yaml")):
        scenario = parse_scenario(path.read_text())
        result = run_scenario(Engine(), scenario)
        results[scenario.name] = result["metrics"]
        print(f"{scenario.name}: "
              + json.dumps(result["metrics"], default=str))
    return results


def compare(results: dict, baselines: dict) -> list[str]:
    failures = []
    for name, metrics in baselines.items():
        if name not in results:
            failures.append(f"{name}: missing from run")
            continue
        for metric, expected in metrics.items():
            actual = results[name].get(metric)
            if expected is None or isinstance(expected, bool):
                if actual != expected:
                    failures.append(f"{name}.{metric}: {actual} != {expected}")
            elif isinstance(expected, (int, float)):
                if actual is None or abs(actual - expected) > ABS_TOL:
                    failures.append(
                        f"{name}.{metric}: {actual} not within "
                        f"{ABS_TOL} of {expected}")
    return failures


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
    results = run_suite()
    if "--update" in sys.argv:
        BASELINES.parent.mkdir(parents=True, exist_ok=True)
        BASELINES.write_text(json.dumps(results, indent=2, default=str) + "\n")
        print(f"baselines written to {BASELINES}")
        sys.exit(0)
    failures = compare(results, json.loads(BASELINES.read_text()))
    if failures:
        print("\nBASELINE DEVIATIONS:")
        print("\n".join(failures))
        sys.exit(1)
    print("\nall benchmarks within baseline tolerances")
