"""Plugin registry.

Plugins are discovered from Python entry-point groups so third parties
can ship plugins as separate packages, and can also be registered
directly (used by tests and by the engine for built-in references).
"""

from __future__ import annotations

from importlib.metadata import entry_points

GROUPS = (
    "secsandbox.devices",
    "secsandbox.topologies",
    "secsandbox.ai",
    "secsandbox.attacks",
    "secsandbox.policy",
    "secsandbox.observers",
)


class PluginRegistryError(KeyError):
    pass


class PluginRegistry:
    def __init__(self, discover: bool = True):
        self._plugins: dict[str, dict[str, type]] = {g: {} for g in GROUPS}
        if discover:
            self.discover()

    def discover(self) -> None:
        for group in GROUPS:
            for ep in entry_points(group=group):
                self._plugins[group][ep.name] = ep.load()

    def register(self, group: str, name: str, cls: type) -> None:
        if group not in self._plugins:
            raise PluginRegistryError(f"unknown plugin group: {group}")
        self._plugins[group][name] = cls

    def get(self, group: str, name: str) -> type:
        try:
            return self._plugins[group][name]
        except KeyError:
            known = ", ".join(sorted(self._plugins.get(group, {}))) or "<none>"
            raise PluginRegistryError(
                f"no plugin '{name}' in group '{group}' (known: {known})"
            ) from None

    def names(self, group: str) -> list[str]:
        return sorted(self._plugins.get(group, {}))
