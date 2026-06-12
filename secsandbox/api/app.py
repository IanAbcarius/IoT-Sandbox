"""REST API: a thin FastAPI adapter over the single Engine API.

Every endpoint maps 1:1 to a CLI verb-noun command and an MCP tool.
Auth is a research-grade bearer token (SECSANDBOX_TOKEN, default
"dev-token"). Run with:

    uvicorn secsandbox.api.app:app --port 8080
"""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from secsandbox.kernel.engine import Engine, EngineError

_bearer = HTTPBearer(auto_error=False)


def expected_token() -> str:
    return os.environ.get("SECSANDBOX_TOKEN", "dev-token")


async def require_token(
        credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer)):
    if credentials is None or credentials.credentials != expected_token():
        raise HTTPException(status_code=401, detail="invalid bearer token")


class SandboxUp(BaseModel):
    name: Optional[str] = None
    seed: Optional[int] = None


class SandboxDown(BaseModel):
    sandbox_id: str


class TickBody(BaseModel):
    ticks: int = 1


class DeviceAdd(BaseModel):
    type: str
    count: int = 1
    config: Optional[dict[str, Any]] = None


class FailBody(BaseModel):
    mode: str = "crash"


class TopologyBody(BaseModel):
    kind: str
    nodes: int = 1
    layout: Optional[dict[str, Any]] = None
    link_defaults: Optional[dict[str, Any]] = None


class PartitionBody(BaseModel):
    set_a: list[str]
    set_b: list[str]


class AIAttach(BaseModel):
    name: str
    kind: Optional[str] = None
    role: Optional[str] = None
    config: Optional[dict[str, Any]] = None


class AIDetach(BaseModel):
    module_id: str


class TrainBody(BaseModel):
    rounds: Optional[int] = None
    batch: Optional[dict[str, Any]] = None


class AttackBody(BaseModel):
    name: str
    category: Optional[str] = None
    targets: Optional[list[str]] = None
    params: Optional[dict[str, Any]] = None
    start_tick: int = 0
    duration: int = 0


class ScenarioBody(BaseModel):
    document: dict[str, Any] | str


class ExperimentBody(BaseModel):
    scenario_id: str
    repeats: int = 1
    seeds: Optional[list[int]] = None


def create_app(engine: Engine | None = None) -> FastAPI:
    app = FastAPI(title="IoT-SecSandbox API", version="1.0",
                  description="Simulated IoT security experiments. "
                              "All targets are sandbox-internal; no egress.")
    app.state.engine = engine if engine is not None else Engine()

    def eng(request: Request) -> Engine:
        return request.app.state.engine

    @app.exception_handler(EngineError)
    async def engine_error_handler(request: Request, exc: EngineError):
        from fastapi.responses import JSONResponse
        status = 404 if "unknown" in str(exc) else 400
        return JSONResponse(status_code=status, content={"detail": str(exc)})

    v1 = "/v1"
    dep = [Depends(require_token)]

    # -- sandbox lifecycle ----------------------------------------------

    @app.post(f"{v1}/sandbox/up", dependencies=dep)
    async def sandbox_up(body: SandboxUp, request: Request):
        return eng(request).sandbox_up(name=body.name, seed=body.seed)

    @app.post(f"{v1}/sandbox/down", dependencies=dep)
    async def sandbox_down(body: SandboxDown, request: Request):
        return eng(request).sandbox_down(body.sandbox_id)

    @app.get(f"{v1}/sandbox", dependencies=dep)
    async def sandbox_list(request: Request):
        return [s.status() for s in eng(request).sandboxes.values()]

    @app.get(v1 + "/sandbox/{sandbox_id}/status", dependencies=dep)
    async def sandbox_status(sandbox_id: str, request: Request):
        return eng(request).sandbox_status(sandbox_id)

    @app.post(v1 + "/sandbox/{sandbox_id}/tick", dependencies=dep)
    async def sandbox_tick(sandbox_id: str, body: TickBody, request: Request):
        return eng(request).sandbox_step(sandbox_id, ticks=body.ticks)

    # -- devices ------------------------------------------------------------

    @app.post(v1 + "/sandbox/{sandbox_id}/devices", dependencies=dep)
    async def device_add(sandbox_id: str, body: DeviceAdd, request: Request):
        return eng(request).device_add(sandbox_id, type=body.type,
                                       count=body.count, config=body.config)

    @app.get(v1 + "/sandbox/{sandbox_id}/devices", dependencies=dep)
    async def device_list(sandbox_id: str, request: Request):
        return eng(request).device_list(sandbox_id)

    @app.get(v1 + "/sandbox/{sandbox_id}/devices/{device_id}", dependencies=dep)
    async def device_show(sandbox_id: str, device_id: str, request: Request):
        return eng(request).device_show(sandbox_id, device_id)

    @app.delete(v1 + "/sandbox/{sandbox_id}/devices/{device_id}", dependencies=dep)
    async def device_remove(sandbox_id: str, device_id: str, request: Request):
        return eng(request).device_remove(sandbox_id, device_id)

    @app.post(v1 + "/sandbox/{sandbox_id}/devices/{device_id}/fail",
              dependencies=dep)
    async def device_fail(sandbox_id: str, device_id: str, body: FailBody,
                          request: Request):
        return eng(request).device_fail(sandbox_id, device_id, mode=body.mode)

    # -- network ----------------------------------------------------------------

    @app.post(v1 + "/sandbox/{sandbox_id}/topology", dependencies=dep)
    async def net_build(sandbox_id: str, body: TopologyBody, request: Request):
        return eng(request).net_build(sandbox_id, kind=body.kind,
                                      nodes=body.nodes, layout=body.layout,
                                      link_defaults=body.link_defaults)

    @app.get(v1 + "/sandbox/{sandbox_id}/topology", dependencies=dep)
    async def net_show(sandbox_id: str, request: Request):
        return eng(request).net_show(sandbox_id)

    @app.post(v1 + "/sandbox/{sandbox_id}/topology/partition", dependencies=dep)
    async def net_partition(sandbox_id: str, body: PartitionBody,
                            request: Request):
        return eng(request).net_partition(sandbox_id, set_a=body.set_a,
                                          set_b=body.set_b)

    # -- AI modules -----------------------------------------------------------------

    @app.post(v1 + "/sandbox/{sandbox_id}/ai/attach", dependencies=dep)
    async def ai_attach(sandbox_id: str, body: AIAttach, request: Request):
        return eng(request).ai_attach(sandbox_id, name=body.name,
                                      kind=body.kind, role=body.role,
                                      config=body.config)

    @app.post(v1 + "/sandbox/{sandbox_id}/ai/detach", dependencies=dep)
    async def ai_detach(sandbox_id: str, body: AIDetach, request: Request):
        return eng(request).ai_detach(sandbox_id, body.module_id)

    @app.post(v1 + "/sandbox/{sandbox_id}/ai/{module_id}/train",
              dependencies=dep)
    async def ai_train(sandbox_id: str, module_id: str, body: TrainBody,
                       request: Request):
        return eng(request).ai_train(sandbox_id, module_id,
                                     rounds=body.rounds, batch=body.batch)

    @app.get(v1 + "/sandbox/{sandbox_id}/ai/{module_id}/explain/{decision}",
             dependencies=dep)
    async def ai_explain(sandbox_id: str, module_id: str, decision: str,
                         request: Request):
        return eng(request).ai_explain(sandbox_id, module_id,
                                       decision=decision)

    # -- attacks ---------------------------------------------------------------------

    @app.post(v1 + "/sandbox/{sandbox_id}/attacks", dependencies=dep)
    async def attack_inject(sandbox_id: str, body: AttackBody,
                            request: Request):
        return eng(request).attack_inject(
            sandbox_id, name=body.name, category=body.category,
            targets=body.targets, params=body.params,
            start_tick=body.start_tick, duration=body.duration)

    @app.get(v1 + "/sandbox/{sandbox_id}/attacks", dependencies=dep)
    async def attack_list(sandbox_id: str, request: Request):
        return eng(request).attack_list(sandbox_id)

    @app.post(v1 + "/sandbox/{sandbox_id}/attacks/{attack_id}/stop",
              dependencies=dep)
    async def attack_stop(sandbox_id: str, attack_id: str, request: Request):
        return eng(request).attack_stop(sandbox_id, attack_id)

    # -- scenarios & experiments ----------------------------------------------------------

    @app.post(f"{v1}/scenarios/validate", dependencies=dep)
    async def scenario_validate(body: ScenarioBody, request: Request):
        return eng(request).scenario_validate(body.document)

    @app.post(f"{v1}/scenarios/load", dependencies=dep)
    async def scenario_load(body: ScenarioBody, request: Request):
        return eng(request).scenario_load(body.document)

    @app.post(f"{v1}/experiments/run", dependencies=dep)
    async def experiment_run(body: ExperimentBody, request: Request):
        return eng(request).experiment_run(body.scenario_id,
                                           repeats=body.repeats,
                                           seeds=body.seeds)

    @app.get(v1 + "/experiments/{experiment_id}", dependencies=dep)
    async def experiment_show(experiment_id: str, request: Request):
        return eng(request).experiment_show(experiment_id)

    @app.get(v1 + "/experiments/{experiment_id}/results", dependencies=dep)
    async def experiment_results(experiment_id: str, request: Request,
                                 format: str = Query("json")):
        return eng(request).experiment_results(experiment_id, format=format)

    # -- policy -----------------------------------------------------------------------

    @app.post(v1 + "/sandbox/{sandbox_id}/policy", dependencies=dep)
    async def policy_load(sandbox_id: str, spec: dict[str, Any],
                          request: Request):
        return eng(request).policy_load(sandbox_id, spec)

    @app.get(v1 + "/sandbox/{sandbox_id}/policy/audit", dependencies=dep)
    async def policy_audit(sandbox_id: str, request: Request):
        return eng(request).policy_audit(sandbox_id)

    # -- observability ------------------------------------------------------------------

    @app.get(v1 + "/sandbox/{sandbox_id}/metrics", dependencies=dep)
    async def metrics_get(sandbox_id: str, request: Request,
                          format: str = Query("json")):
        if format == "prometheus":
            return PlainTextResponse(eng(request).metrics_text(sandbox_id),
                                     media_type="text/plain; version=0.0.4")
        return eng(request).metrics_get(sandbox_id)

    @app.get(v1 + "/sandbox/{sandbox_id}/events", dependencies=dep)
    async def events_get(sandbox_id: str, request: Request,
                         type: Optional[str] = Query(None),
                         since: int = Query(0)):
        events = eng(request).events(sandbox_id, type=type, since=since)
        body = "\n".join(json.dumps(e, default=str) for e in events)
        return PlainTextResponse(body, media_type="application/x-ndjson")

    @app.get(v1 + "/sandbox/{sandbox_id}/stream", dependencies=dep)
    async def stream(sandbox_id: str, request: Request,
                     once: bool = Query(False)):
        """Server-Sent Events: pushes recorded events live. With
        ?once=true, flushes the current backlog and closes (useful for
        tests and snapshots)."""
        engine = eng(request)
        engine.sandbox_status(sandbox_id)  # 404 early if unknown

        async def gen():
            cursor = 0
            while True:
                recorded = engine.sandboxes[sandbox_id].kernel.bus.recorded \
                    if sandbox_id in engine.sandboxes else []
                while cursor < len(recorded):
                    event = recorded[cursor]
                    cursor += 1
                    yield ("event: " + event.type + "\n"
                           + "data: " + json.dumps(event.to_dict(), default=str)
                           + "\n\n")
                if once or sandbox_id not in engine.sandboxes:
                    return
                if await request.is_disconnected():
                    return
                await asyncio.sleep(0.05)

        return StreamingResponse(gen(), media_type="text/event-stream")

    return app


app = create_app()
