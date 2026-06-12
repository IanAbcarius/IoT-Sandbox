"""Experiment runner: repetitions, multi-seed sweeps, metric collection,
and result artifacts (JSON/CSV)."""

from __future__ import annotations

import statistics
from pathlib import Path
from typing import Any

from secsandbox.observe.export import (write_csv, write_json, write_ndjson,
                                       write_parquet)
from secsandbox.scenario.model import Scenario
from secsandbox.scenario.runner import run_scenario


class ExperimentRunner:
    def __init__(self, engine):
        self.engine = engine

    def run(self, experiment_id: str, scenario: Scenario, repeats: int = 1,
            seeds: list[int] | None = None) -> dict[str, Any]:
        if seeds:
            run_seeds = list(seeds)
        else:
            run_seeds = [scenario.seed + i for i in range(repeats)]
        runs = []
        event_logs: list[list[dict[str, Any]]] = []
        for index, seed in enumerate(run_seeds):
            result = run_scenario(self.engine, scenario, seed=seed)
            event_logs.append(result.pop("_events", []))
            runs.append({"run": index, **result})

        record = {
            "experiment_id": experiment_id,
            "scenario": scenario.name,
            "seeds": run_seeds,
            "repeats": len(run_seeds),
            "runs": runs,
            "summary": self._summarise(runs),
        }
        record["artifacts"] = self._export(record, scenario, event_logs)
        return record

    @staticmethod
    def _summarise(runs: list[dict[str, Any]]) -> dict[str, dict[str, float]]:
        """Mean/std/min/max for each numeric metric across runs."""
        summary: dict[str, dict[str, float]] = {}
        keys = {k for run in runs for k, v in run["metrics"].items()
                if isinstance(v, (int, float))}
        for key in sorted(keys):
            values = [run["metrics"][key] for run in runs
                      if isinstance(run["metrics"].get(key), (int, float))]
            if not values:
                continue
            summary[key] = {
                "mean": statistics.fmean(values),
                "std": statistics.pstdev(values) if len(values) > 1 else 0.0,
                "min": min(values),
                "max": max(values),
            }
        return summary

    @staticmethod
    def _export(record: dict[str, Any], scenario: Scenario,
                event_logs: list[list[dict[str, Any]]]) -> dict[str, str]:
        base = Path(scenario.export.path) / record["experiment_id"]
        artifacts: dict[str, str] = {}
        formats = scenario.export.formats or ["json"]
        rows = [{"experiment_id": record["experiment_id"],
                 "scenario": run["scenario"], "run": run["run"],
                 "seed": run["seed"], **run["metrics"]}
                for run in record["runs"]]
        if "json" in formats:
            artifacts["json"] = write_json(base / "results.json", record)
        if "csv" in formats:
            artifacts["csv"] = write_csv(base / "results.csv", rows)
        if "parquet" in formats:
            artifacts["parquet"] = write_parquet(base / "results.parquet", rows)
        if "ndjson" in formats:
            for run, events in zip(record["runs"], event_logs):
                artifacts[f"ndjson-run{run['run']}"] = write_ndjson(
                    base / f"events-run{run['run']}.ndjson", events)
        return artifacts
