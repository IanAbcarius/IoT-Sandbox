"""CLI engine-state persistence.

The CLI runs one command per process, so engine state is pickled to a
state file between invocations. Everything the engine holds (kernels,
RNGs, plugin instances) is plain picklable Python by design.
"""

from __future__ import annotations

import os
import pickle
from pathlib import Path

from secsandbox.kernel.engine import Engine

STATE_ENV = "SECSANDBOX_STATE"
DEFAULT_STATE = ".secsandbox/engine.pkl"


def state_path() -> Path:
    return Path(os.environ.get(STATE_ENV, DEFAULT_STATE))


def load_engine() -> Engine:
    path = state_path()
    if path.exists():
        with path.open("rb") as f:
            return pickle.load(f)
    return Engine()


def save_engine(engine: Engine) -> None:
    path = state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        pickle.dump(engine, f)


def clear_state() -> None:
    path = state_path()
    if path.exists():
        path.unlink()
