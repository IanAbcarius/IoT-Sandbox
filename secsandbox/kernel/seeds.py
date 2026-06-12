"""Deterministic seeding.

One root seed governs a run. Each subsystem/component derives a child
seed from (root_seed, name), so every component is independently
reproducible. Derivation uses SHA-256, which is stable across processes
and platforms (unlike hash()).
"""

from __future__ import annotations

import hashlib
import random


def child_seed(root_seed: int, name: str) -> int:
    digest = hashlib.sha256(f"{root_seed}:{name}".encode()).digest()
    return int.from_bytes(digest[:8], "big")


def child_rng(root_seed: int, name: str) -> random.Random:
    return random.Random(child_seed(root_seed, name))
