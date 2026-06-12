"""XAI hook: an explainer module that attaches to another module's
decisions and returns per-feature attributions.

The method is per-feature reconstruction-error / deviation attribution
provided by the target detector's `attribution_basis` — a deliberately
lightweight stand-in for SHAP/Captum that exercises the same hook; a
SHAP-based explainer would plug in identically.
"""

from __future__ import annotations

from typing import Any

from secsandbox.ai.base import AIModule, Explanation
from secsandbox.bus import Event


class AttributionExplainer(AIModule):
    name = "attribution-explainer"
    kind = "xai"
    role = "explainer"

    def capabilities(self) -> list[str]:
        return ["explain"]

    def subscribe(self) -> list[str]:
        return ["detection"]

    def on_event(self, ctx, event: Event) -> None:
        # Track the most recent detection so "latest" can be explained.
        self.config["_latest"] = event.data.get("decision_id")

    def explain(self, ctx, decision: Any) -> Explanation:
        target_id = self.config.get("attaches_to")
        target = ctx.get_module(target_id) if target_id else None
        if target is None:
            raise KeyError(f"explainer not attached to a module: {target_id!r}")
        decision_id = decision
        if decision in (None, "latest"):
            decision_id = self.config.get("_latest") or getattr(
                target, "last_decision_id", None)
        record = getattr(target, "decisions", {}).get(decision_id)
        if record is None:
            raise KeyError(f"unknown decision: {decision_id!r}")
        attributions = target.attribution_basis(record)
        return Explanation(decision_id=decision_id,
                           attributions=attributions,
                           method="per_feature_attribution")
