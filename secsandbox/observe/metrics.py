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

    def to_prometheus_text(self) -> str:
        """Prometheus exposition format — the scrape/Grafana hook point."""
        import re

        def fmt(key: str) -> str:
            # name{k=v,...} -> name{k="v",...}
            return re.sub(r"([{,]\s*[\w.]+)=([^,}]+)", r'\1="\2"', key)

        lines = []
        for key, value in sorted(self.counters.items()):
            lines.append(f"{fmt(key)} {value}")
        for key, value in sorted(self.gauges.items()):
            lines.append(f"{fmt(key)} {value}")
        for key, values in sorted(self.histograms.items()):
            base, _, labels = key.partition("{")
            labels = ("{" + labels) if labels else ""
            lines.append(f"{base}_count{fmt(labels) if labels else ''} {len(values)}")
            lines.append(f"{base}_sum{fmt(labels) if labels else ''} {sum(values)}")
        return "\n".join(lines) + "\n"
