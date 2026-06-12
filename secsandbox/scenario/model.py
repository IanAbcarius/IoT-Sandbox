"""Declarative scenario schema (Pydantic) and validation.

A scenario is data, not code: the same document plus the same seed
produces the same run. The published JSON schema is available via
`scenario_json_schema()`.
"""

from __future__ import annotations

from typing import Any, Optional

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator

from secsandbox.attacks.base import CATEGORIES


class TopologySpec(BaseModel):
    kind: str
    nodes: int = 1
    layout: dict[str, Any] = Field(default_factory=dict)
    link_defaults: dict[str, Any] = Field(default_factory=dict)

    @field_validator("kind")
    @classmethod
    def _known_kind(cls, v: str) -> str:
        if v not in ("star", "mesh", "hierarchical", "hybrid"):
            raise ValueError(f"unknown topology kind: {v}")
        return v


class DeviceSpec(BaseModel):
    type: str
    count: int = 1
    config: dict[str, Any] = Field(default_factory=dict)


class AIModuleSpec(BaseModel):
    name: str
    kind: Optional[str] = None
    role: Optional[str] = None
    config: dict[str, Any] = Field(default_factory=dict)
    attaches_to: Optional[str] = None   # another module's name
    bind: Optional[str] = None          # device type: one instance per device


class PolicySpec(BaseModel):
    engine: str = "default"
    zta: str = "strict"
    consent: str = "optional"
    minimisation: str = "off"
    extra: dict[str, Any] = Field(default_factory=dict)


class AttackSpec(BaseModel):
    name: str
    category: Optional[str] = None
    start_tick: int = 0
    duration: int = 0
    targets: list[str] = Field(default_factory=list)
    params: dict[str, Any] = Field(default_factory=dict)

    @field_validator("category")
    @classmethod
    def _known_category(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and v not in CATEGORIES:
            raise ValueError(f"unknown attack category: {v}")
        return v


class TrafficSpec(BaseModel):
    command_rate: float = 0.05   # background command traffic probability/tick


class ExportSpec(BaseModel):
    formats: list[str] = Field(default_factory=lambda: ["json"])
    path: str = "./results"


class Scenario(BaseModel):
    name: str
    seed: int = 0
    duration_ticks: int
    topology: TopologySpec
    traffic: TrafficSpec = Field(default_factory=TrafficSpec)
    devices: list[DeviceSpec] = Field(default_factory=list)
    ai_modules: list[AIModuleSpec] = Field(default_factory=list)
    policy: Optional[PolicySpec] = None
    attacks: list[AttackSpec] = Field(default_factory=list)
    metrics: list[str] = Field(default_factory=list)
    export: ExportSpec = Field(default_factory=ExportSpec)


class ScenarioDoc(BaseModel):
    scenario: Scenario


def scenario_json_schema() -> dict[str, Any]:
    return ScenarioDoc.model_json_schema()


def parse_scenario(text_or_dict: str | dict[str, Any]) -> Scenario:
    """Parse + validate a YAML/JSON scenario document. Raises ValueError
    with readable messages on invalid input."""
    if isinstance(text_or_dict, str):
        doc = yaml.safe_load(text_or_dict)
    else:
        doc = text_or_dict
    if not isinstance(doc, dict):
        raise ValueError("scenario document must be a mapping")
    try:
        return ScenarioDoc.model_validate(doc).scenario
    except ValidationError as exc:
        raise ValueError(str(exc)) from None


def validate_scenario(text_or_dict: str | dict[str, Any],
                      registry=None) -> dict[str, Any]:
    """Validate a document; returns {valid, errors}. With a registry,
    also checks that referenced plugins exist."""
    errors: list[str] = []
    try:
        scenario = parse_scenario(text_or_dict)
    except ValueError as exc:
        return {"valid": False, "errors": [str(exc)]}

    if registry is not None:
        for device in scenario.devices:
            if device.type not in registry.names("secsandbox.devices"):
                errors.append(f"unknown device type: {device.type}")
        for module in scenario.ai_modules:
            if module.name not in registry.names("secsandbox.ai"):
                errors.append(f"unknown AI module: {module.name}")
        for attack in scenario.attacks:
            if attack.name not in registry.names("secsandbox.attacks"):
                errors.append(f"unknown attack: {attack.name}")
        module_names = {m.name for m in scenario.ai_modules}
        for module in scenario.ai_modules:
            if module.attaches_to and module.attaches_to not in module_names:
                errors.append(
                    f"module '{module.name}' attaches_to unknown module "
                    f"'{module.attaches_to}'")
    return {"valid": not errors, "errors": errors}
