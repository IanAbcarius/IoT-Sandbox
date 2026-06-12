"""Client layer the CLI talks through.

The CLI never touches engine internals: every command issues a named
operation through a client. LocalClient executes against a pickled
local engine; Phase 5 adds an HTTP client that sends the same
operations to the REST API, keeping one source of truth.
"""

from __future__ import annotations

from typing import Any

from secsandbox.cli import state


class LocalClient:
    """Runs engine operations in-process against the persisted state."""

    def call(self, op: str, *args: Any, **kwargs: Any) -> Any:
        engine = state.load_engine()
        result = getattr(engine, op)(*args, **kwargs)
        state.save_engine(engine)
        return result


def get_client() -> LocalClient:
    return LocalClient()
