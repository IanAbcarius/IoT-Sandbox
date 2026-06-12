"""Property-based determinism checks: any seed yields an identical run
when repeated."""

from hypothesis import given, settings
from hypothesis import strategies as st

from secsandbox.kernel.engine import Engine


def run_events(seed: int, ticks: int):
    engine = Engine()
    sid = engine.sandbox_up(seed=seed)["sandbox_id"]
    engine.device_add(sid, type="null", count=2)
    engine.sandbox_step(sid, ticks=ticks)
    return engine.events(sid)


@settings(max_examples=20, deadline=None)
@given(seed=st.integers(min_value=0, max_value=2**32 - 1),
       ticks=st.integers(min_value=1, max_value=20))
def test_same_seed_same_run(seed, ticks):
    assert run_events(seed, ticks) == run_events(seed, ticks)
