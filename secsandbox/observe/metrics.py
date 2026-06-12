"""Metrics registry: Prometheus-style counters, gauges, and histograms,
snapshot-able and exportable per run."""

from __future__ import annotations

from typing import Any


def _key(name: str, labels: dict[str, str] | None) -> str:
    if not labels:
        return name
    inner = ",".join(f"{k}={labels[k]}" for k in sorted(labels))
    return f"{name}{{{inner}}}"


class MetricsRegistry:
    def __init__(self):
        self.counters: dict[str, float] = {}
        self.gauges: dict[str, float] = {}
        self.histograms: dict[str, list[float]] = {}

    def inc(self, name: str, value: float = 1.0,
            labels: dict[str, str] | None = None) -> None:
        k = _key(name, labels)
        self.counters[k] = self.counters.get(k, 0.0) + value

    def set_gauge(self, name: str, value: float,
                  labels: dict[str, str] | None = None) -> None:
        self.gauges[_key(name, labels)] = float(value)

    def observe(self, name: str, value: float,
                labels: dict[str, str] | None = None) -> None:
        self.histograms.setdefault(_key(name, labels), []).append(float(value))

    def snapshot(self) -> dict[str, Any]:
        hists = {}
        for k, values in self.histograms.items():
            hists[k] = {
                "count": len(values),
                "sum": sum(values),
                "min": min(values),
                "max": max(values),
                "mean": sum(values) / len(values),
            }
        return {"counters": dict(self.counters), "gauges": dict(self.gauges),
                "histograms": hists}
