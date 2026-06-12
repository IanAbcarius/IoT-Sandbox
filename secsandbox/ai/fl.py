"""Federated learning over the event bus: FedAvg coordinator and
DP-capable learners.

The task is a synthetic logistic-regression problem derived from the
run's root seed, so every run is reproducible. Learners train on local
data only and publish parameter *deltas* (`model.update` events) —
never raw data; the bus ACL additionally bars FL modules from other
devices' raw telemetry, so the privacy claim is testable.

Differential privacy on learners uses the Gaussian mechanism: the
local update is clipped to an L2 norm and per-coordinate Gaussian
noise is added; epsilon spend is accounted per round with basic
composition (eps_round = sqrt(2 ln(1.25/delta)) / noise_multiplier).
"""

from __future__ import annotations

import math
from typing import Any

import numpy as np

from secsandbox.ai.base import AIModule, ModelUpdate, TrainResult
from secsandbox.bus import Event
from secsandbox.kernel.seeds import child_seed

DIM = 5  # feature dimension (plus a bias term)


def _sigmoid(z: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))


def task_weights(root_seed: int) -> np.ndarray:
    """The hidden true model all parties try to learn, shared via the
    root seed (not via the bus)."""
    rng = np.random.default_rng(child_seed(root_seed, "fl-task"))
    return rng.normal(size=DIM + 1)


def gen_data(rng: np.random.Generator, w_star: np.ndarray,
             n: int) -> tuple[np.ndarray, np.ndarray]:
    X = rng.normal(size=(n, DIM))
    Xb = np.hstack([X, np.ones((n, 1))])
    y = (_sigmoid(Xb @ w_star) > 0.5).astype(float)
    return Xb, y


def _accuracy_loss(w: np.ndarray, X: np.ndarray,
                   y: np.ndarray) -> tuple[float, float]:
    p = _sigmoid(X @ w)
    acc = float(((p > 0.5) == (y > 0.5)).mean())
    eps = 1e-9
    loss = float(-(y * np.log(p + eps) + (1 - y) * np.log(1 - p + eps)).mean())
    return acc, loss


class DPLearner(AIModule):
    """FL learner with optional differential privacy."""

    name = "dp-learner"
    kind = "fl"
    role = "learner"
    seed: int = 0

    def __init__(self, module_id: str, config: dict[str, Any] | None = None):
        super().__init__(module_id, config)
        self.epsilon_spent = 0.0
        self.params: np.ndarray | None = None
        self._data: tuple[np.ndarray, np.ndarray] | None = None
        self._round = 0

    def capabilities(self) -> list[str]:
        return ["federated", "dp"]

    def subscribe(self) -> list[str]:
        # attack.label_flip models local-training-data corruption on the
        # device this learner is bound to (declared vulnerability
        # `tamperable_training_data`).
        return ["fl.round.start", "attack.label_flip"]

    # -- DP parameters ---------------------------------------------------

    def _dp(self) -> tuple[float, float, float]:
        """Return (clip, noise_multiplier, per_round_epsilon)."""
        clip = float(self.config.get("clip", 1.0))
        delta = float(self.config.get("dp_delta", 1e-5))
        if "dp_epsilon" in self.config:
            eps = float(self.config["dp_epsilon"])
            z = math.sqrt(2 * math.log(1.25 / delta)) / eps
            return clip, z, eps
        z = float(self.config.get("noise_multiplier", 0.0))
        if z <= 0:
            return clip, 0.0, 0.0
        eps = math.sqrt(2 * math.log(1.25 / delta)) / z
        return clip, z, eps

    # -- local training ----------------------------------------------------

    def _local_data(self) -> tuple[np.ndarray, np.ndarray]:
        if self._data is None:
            n = int(self.config.get("local_samples", 300))
            rng = np.random.default_rng(
                child_seed(self._root_seed, f"fl-data:{self.module_id}"))
            self._data = gen_data(rng, task_weights(self._root_seed), n)
        return self._data

    def _compute_update(self, global_params: np.ndarray) -> tuple[np.ndarray, int]:
        X, y = self._local_data()
        w = global_params.copy()
        lr = float(self.config.get("lr", 0.5))
        for _ in range(int(self.config.get("epochs", 5))):
            grad = X.T @ (_sigmoid(X @ w) - y) / len(y)
            w -= lr * grad
        delta = w - global_params

        clip, z, eps = self._dp()
        norm = float(np.linalg.norm(delta))
        if norm > clip:
            delta = delta * (clip / norm)
        if z > 0:
            noise_rng = np.random.default_rng(
                child_seed(self._root_seed,
                           f"fl-noise:{self.module_id}:{self._round}"))
            delta = delta + noise_rng.normal(0, z * clip, size=delta.shape)
            self.epsilon_spent += eps
        return delta, len(y)

    # -- event hook -----------------------------------------------------------

    def on_event(self, ctx, event: Event) -> None:
        if event.type == "attack.label_flip":
            if event.data.get("target") == self.config.get("device"):
                self._root_seed = ctx.seed
                self._flip_labels(float(event.data.get("fraction", 0.5)))
            return
        if event.type != "fl.round.start":
            return
        self._root_seed = ctx.seed
        self._round = int(event.data["round"])
        global_params = np.asarray(event.data["params"], dtype=float)
        delta, n = self._compute_update(global_params)
        self.params = global_params + delta
        ctx.publish("model.update", {
            "learner": self.module_id,
            "round": self._round,
            "params": delta.tolist(),
            "num_samples": n,
            "epsilon_spent": self.epsilon_spent,
        })
        ctx.metric("privacy_epsilon_spent", self.epsilon_spent,
                   {"learner": self.module_id})

    def _flip_labels(self, fraction: float) -> None:
        X, y = self._local_data()
        rng = np.random.default_rng(
            child_seed(self._root_seed, f"fl-flip:{self.module_id}"))
        idx = rng.choice(len(y), size=int(fraction * len(y)), replace=False)
        y = y.copy()
        y[idx] = 1.0 - y[idx]
        self._data = (X, y)

    # -- federated hooks --------------------------------------------------------

    def get_params(self) -> Any:
        return None if self.params is None else self.params.tolist()

    def set_params(self, params: Any) -> None:
        self.params = np.asarray(params, dtype=float)

    def local_update(self, ctx) -> ModelUpdate:
        self._root_seed = ctx.seed
        base = self.params if self.params is not None else np.zeros(DIM + 1)
        delta, n = self._compute_update(base)
        return ModelUpdate(learner_id=self.module_id, round=self._round,
                           params=delta.tolist(), num_samples=n)


class FedAvgCoordinator(AIModule):
    """FedAvg coordinator: broadcasts global params, aggregates updates."""

    name = "fedavg-coordinator"
    kind = "fl"
    role = "coordinator"
    seed: int = 0

    def __init__(self, module_id: str, config: dict[str, Any] | None = None):
        super().__init__(module_id, config)
        self.params = np.zeros(DIM + 1)
        self.round = 0
        self._updates: list[dict[str, Any]] = []
        self._round_open = False
        self._test: tuple[np.ndarray, np.ndarray] | None = None
        self.history: list[dict[str, float]] = []

    def capabilities(self) -> list[str]:
        return ["federated", "aggregate"]

    def subscribe(self) -> list[str]:
        # tick.start/tick.end drive scenario-scheduled rounds when
        # config.train_every is set.
        return ["model.update", "tick.start", "tick.end"]

    def on_event(self, ctx, event: Event) -> None:
        if event.type == "model.update":
            if self._round_open and event.data.get("round") == self.round:
                self._updates.append(dict(event.data))
        elif event.type == "tick.start":
            every = int(self.config.get("train_every", 0))
            if every and event.tick > 0 and event.tick % every == 0:
                self._begin_round(ctx)
        elif event.type == "tick.end" and self._round_open:
            self._finalize_round(ctx)

    def _begin_round(self, ctx) -> None:
        self.round += 1
        self._updates = []
        self._round_open = True
        ctx.publish("fl.round.start",
                    {"round": self.round, "params": self.params.tolist()})

    def _finalize_round(self, ctx) -> dict[str, float]:
        X_test, y_test = self._test_set(ctx.seed)
        if self._updates:
            self.params = self.aggregate(self._updates)
        acc, loss = _accuracy_loss(self.params, X_test, y_test)
        epsilons = [u.get("epsilon_spent", 0.0) for u in self._updates]
        record = {"round": self.round, "accuracy": acc, "loss": loss,
                  "participants": len(self._updates),
                  "max_epsilon_spent": max(epsilons, default=0.0)}
        self.history.append(record)
        self._round_open = False
        ctx.publish("fl.round.end", record)
        ctx.metric("model_accuracy", acc)
        ctx.metric("model_loss", loss)
        return record

    def _test_set(self, root_seed: int) -> tuple[np.ndarray, np.ndarray]:
        if self._test is None:
            rng = np.random.default_rng(child_seed(root_seed, "fl-test"))
            self._test = gen_data(rng, task_weights(root_seed), 1000)
        return self._test

    def aggregate(self, updates: list[Any]) -> np.ndarray:
        """Sample-weighted FedAvg over parameter deltas."""
        deltas = np.array([np.asarray(u["params"], dtype=float) for u in updates])
        weights = np.array([float(u.get("num_samples", 1)) for u in updates])
        weights = weights / weights.sum()
        return self.params + (deltas * weights[:, None]).sum(axis=0)

    def train(self, ctx, batch: Any = None) -> TrainResult:
        rounds = int((batch or {}).get("rounds", self.config.get("rounds", 5)))
        record = {"accuracy": 0.0, "loss": 0.0}
        for _ in range(rounds):
            self._begin_round(ctx)
            ctx.dispatch()  # learners respond within this drain
            record = self._finalize_round(ctx)
            ctx.dispatch()
        return TrainResult(loss=record["loss"], accuracy=record["accuracy"],
                           rounds=rounds,
                           extra={"history": self.history[-rounds:]})

    def get_params(self) -> Any:
        return self.params.tolist()

    def set_params(self, params: Any) -> None:
        self.params = np.asarray(params, dtype=float)
