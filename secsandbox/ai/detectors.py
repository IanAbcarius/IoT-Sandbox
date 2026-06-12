"""Reference anomaly/intrusion detectors.

Both detectors consume the same generic per-device traffic features
(so they are not coupled to any device schema): per window of W ticks,
each active device yields [telemetry_count, packet_count, mean_value,
max_value]. During warmup the vectors form the training set; after
fitting, each window is scored and high scores raise `detection`
events with a decision id the XAI hook can explain.
"""

from __future__ import annotations

import warnings
from typing import Any

import numpy as np

from secsandbox.ai.base import AIModule, Decision
from secsandbox.bus import Event

FEATURES = ("telemetry_count", "packet_count", "mean_value", "max_value")
_MAX_DECISIONS = 1000


def _numeric_values(data: dict[str, Any]) -> list[float]:
    out = []
    for value in data.values():
        if isinstance(value, bool):
            continue
        if isinstance(value, (int, float)):
            out.append(float(value))
    return out


class StreamingDetector(AIModule):
    """Shared streaming pipeline; subclasses provide fit/score."""

    kind = "anomaly"
    role = "detector"
    seed: int = 0

    def __init__(self, module_id: str, config: dict[str, Any] | None = None):
        super().__init__(module_id, config)
        self.window = int(self.config.get("window", 10))
        self.warmup = int(self.config.get("warmup", 100))
        self.threshold_k = float(self.config.get("threshold_k", 4.0))
        self._acc: dict[str, dict[str, Any]] = {}
        self._train: list[np.ndarray] = []
        self._fitted = False
        self._mu: np.ndarray | None = None
        self._sigma: np.ndarray | None = None
        self._threshold = 0.0
        self.decisions: dict[str, dict[str, Any]] = {}
        self.last_decision_id: str | None = None
        self._decision_count = 0

    def capabilities(self) -> list[str]:
        return ["detect", "explain_basis"]

    def subscribe(self) -> list[str]:
        return ["telemetry.*", "net.delivered", "tick.end"]

    # -- streaming ---------------------------------------------------------

    def on_event(self, ctx, event: Event) -> None:
        if event.type == "tick.end":
            if event.tick > 0 and event.tick % self.window == 0:
                self._roll(ctx, event.tick)
            return
        if event.type.startswith("telemetry"):
            acc = self._dev(event.source)
            acc["telemetry"] += 1
            acc["values"].extend(_numeric_values(event.data))
        elif event.type == "net.delivered":
            dst = event.data.get("dst")
            if dst:
                self._dev(dst)["packets"] += 1

    def _dev(self, device_id: str) -> dict[str, Any]:
        return self._acc.setdefault(device_id,
                                    {"telemetry": 0, "packets": 0, "values": []})

    def _roll(self, ctx, tick: int) -> None:
        vectors = {}
        for device_id, acc in self._acc.items():
            values = acc["values"]
            vectors[device_id] = np.array([
                acc["telemetry"],
                acc["packets"],
                float(np.mean(values)) if values else 0.0,
                float(np.max(values)) if values else 0.0,
            ])
        self._acc = {}
        if not self._fitted:
            self._train.extend(vectors.values())
            if tick >= self.warmup and len(self._train) >= 10:
                self._fit_pipeline()
            return
        for device_id in sorted(vectors):
            self._evaluate(ctx, device_id, vectors[device_id], tick)

    def _fit_pipeline(self) -> None:
        X = np.vstack(self._train)
        self._mu = X.mean(axis=0)
        self._sigma = X.std(axis=0)
        self._sigma[self._sigma < 1e-9] = 1.0
        train_scores = self._fit((X - self._mu) / self._sigma)
        self._threshold = float(np.mean(train_scores)
                                + self.threshold_k * np.std(train_scores)
                                + 1e-6)
        self._fitted = True
        self._train = []

    def _evaluate(self, ctx, device_id: str, vec: np.ndarray, tick: int) -> None:
        score = float(self._score((vec - self._mu) / self._sigma))
        if score <= self._threshold:
            return
        self._decision_count += 1
        decision_id = f"{self.module_id}-d{self._decision_count}"
        record = {
            "decision_id": decision_id,
            "subject": device_id,
            "score": score,
            "threshold": self._threshold,
            "tick": tick,
            "features": vec.tolist(),
        }
        if len(self.decisions) >= _MAX_DECISIONS:
            self.decisions.pop(next(iter(self.decisions)))
        self.decisions[decision_id] = record
        self.last_decision_id = decision_id
        ctx.publish("detection", {**record, "detector": self.name})
        ctx.inc("detections_total", {"detector": self.name})

    # -- AIModule hooks -----------------------------------------------------

    def train(self, ctx, batch: Any = None):
        from secsandbox.ai.base import TrainResult
        if self._train:
            self._fit_pipeline()
        return TrainResult(rounds=1,
                           extra={"fitted": self._fitted,
                                  "threshold": self._threshold})

    def infer(self, ctx, input: Any) -> Decision:
        vec = np.asarray(input, dtype=float)
        if not self._fitted:
            return Decision(kind="detection", score=0.0,
                            data={"fitted": False})
        score = float(self._score((vec - self._mu) / self._sigma))
        return Decision(kind="detection", score=score,
                        data={"threshold": self._threshold,
                              "anomalous": score > self._threshold})

    def attribution_basis(self, record: dict[str, Any]) -> dict[str, float]:
        """Per-feature contributions for a stored decision (XAI hook)."""
        vec = np.asarray(record["features"], dtype=float)
        z = np.abs((vec - self._mu) / self._sigma)
        total = float(z.sum()) or 1.0
        return {name: float(v) / total for name, v in zip(FEATURES, z)}

    # -- subclass surface -------------------------------------------------

    def _fit(self, X: np.ndarray) -> np.ndarray:
        """Fit the model on standardized X; return train scores."""
        raise NotImplementedError

    def _score(self, x: np.ndarray) -> float:
        raise NotImplementedError


class AutoencoderIDS(StreamingDetector):
    """Reconstruction-error intrusion detection (small MLP autoencoder)."""

    name = "autoencoder-ids"

    def _fit(self, X: np.ndarray) -> np.ndarray:
        from sklearn.neural_network import MLPRegressor
        self._model = MLPRegressor(hidden_layer_sizes=(8,), max_iter=2000,
                                   random_state=self.seed % (2**31))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            self._model.fit(X, X)
        return self._errors(X)

    def _errors(self, X: np.ndarray) -> np.ndarray:
        recon = self._model.predict(X)
        if recon.ndim == 1:
            recon = recon.reshape(X.shape)
        return ((X - recon) ** 2).mean(axis=1)

    def _score(self, x: np.ndarray) -> float:
        return float(self._errors(x.reshape(1, -1))[0])

    def attribution_basis(self, record: dict[str, Any]) -> dict[str, float]:
        vec = np.asarray(record["features"], dtype=float)
        xs = ((vec - self._mu) / self._sigma).reshape(1, -1)
        recon = self._model.predict(xs).reshape(1, -1)
        errs = ((xs - recon) ** 2)[0]
        total = float(errs.sum()) or 1.0
        return {name: float(e) / total for name, e in zip(FEATURES, errs)}


class IForestBaseline(StreamingDetector):
    """Classical isolation-forest baseline for comparison.

    Uses sklearn's standard decision boundary (decision_function < 0).
    Deliberately noisier than the autoencoder — isolation forests rank
    interior-rare training points above beyond-range outliers, which is
    exactly the kind of weakness a benchmark baseline should expose.
    """

    name = "iforest-baseline"

    def _fit(self, X: np.ndarray) -> np.ndarray:
        from sklearn.ensemble import IsolationForest
        self._model = IsolationForest(n_estimators=100,
                                      random_state=self.seed % (2**31))
        self._model.fit(X)
        return -self._model.decision_function(X)

    def _fit_pipeline(self) -> None:
        super()._fit_pipeline()
        # Override the statistical threshold with sklearn's boundary:
        # decision_function < 0 means anomalous, i.e. score > 0.
        self._threshold = 0.0

    def _score(self, x: np.ndarray) -> float:
        return float(-self._model.decision_function(x.reshape(1, -1))[0])
