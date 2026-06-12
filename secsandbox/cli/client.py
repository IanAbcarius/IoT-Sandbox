"""Client layer the CLI talks through.

Every CLI command issues a named engine operation through a client:

- LocalClient executes in-process against a pickled local engine.
- HttpClient sends the same operation to a running REST API
  (set SECSANDBOX_URL, optionally SECSANDBOX_TOKEN), making the CLI a
  thin client over the same Engine API the server uses.
"""

from __future__ import annotations

import json
import os
from typing import Any

import httpx

from secsandbox.cli import state
from secsandbox.kernel.engine import EngineError


class LocalClient:
    """Runs engine operations in-process against the persisted state."""

    def call(self, op: str, *args: Any, **kwargs: Any) -> Any:
        engine = state.load_engine()
        result = getattr(engine, op)(*args, **kwargs)
        state.save_engine(engine)
        return result


class HttpClient:
    """Maps engine operations onto the REST API one-to-one."""

    def __init__(self, base_url: str, token: str | None = None):
        self.base = base_url.rstrip("/") + "/v1"
        self.headers = {"Authorization":
                        f"Bearer {token or os.environ.get('SECSANDBOX_TOKEN', 'dev-token')}"}

    def _request(self, method: str, path: str, body: dict | None = None,
                 params: dict | None = None) -> Any:
        response = httpx.request(method, self.base + path, json=body,
                                 params=params, headers=self.headers,
                                 timeout=300.0)
        if response.status_code >= 400:
            try:
                detail = response.json().get("detail", response.text)
            except ValueError:
                detail = response.text
            raise EngineError(str(detail))
        if "ndjson" in response.headers.get("content-type", ""):
            return [json.loads(line) for line in response.text.splitlines()
                    if line.strip()]
        return response.json()

    def call(self, op: str, *args: Any, **kwargs: Any) -> Any:
        method = getattr(self, op, None)
        if method is None:
            raise EngineError(f"operation not supported over HTTP: {op}")
        return method(*args, **kwargs)

    # -- operations (same names/signatures as Engine) --------------------

    def default_sandbox_id(self):
        sandboxes = self._request("GET", "/sandbox")
        return sandboxes[-1]["sandbox_id"] if sandboxes else None

    def sandbox_up(self, name=None, seed=None):
        return self._request("POST", "/sandbox/up",
                             {"name": name, "seed": seed})

    def sandbox_down(self, sandbox_id):
        return self._request("POST", "/sandbox/down",
                             {"sandbox_id": sandbox_id})

    def sandbox_status(self, sandbox_id):
        return self._request("GET", f"/sandbox/{sandbox_id}/status")

    def sandbox_step(self, sandbox_id, ticks=1):
        return self._request("POST", f"/sandbox/{sandbox_id}/tick",
                             {"ticks": ticks})

    def device_add(self, sandbox_id, type, count=1, config=None):
        return self._request("POST", f"/sandbox/{sandbox_id}/devices",
                             {"type": type, "count": count, "config": config})

    def device_list(self, sandbox_id):
        return self._request("GET", f"/sandbox/{sandbox_id}/devices")

    def device_show(self, sandbox_id, device_id):
        return self._request("GET",
                             f"/sandbox/{sandbox_id}/devices/{device_id}")

    def device_remove(self, sandbox_id, device_id):
        return self._request("DELETE",
                             f"/sandbox/{sandbox_id}/devices/{device_id}")

    def device_fail(self, sandbox_id, device_id, mode="crash"):
        return self._request("POST",
                             f"/sandbox/{sandbox_id}/devices/{device_id}/fail",
                             {"mode": mode})

    def net_build(self, sandbox_id, kind, nodes=1, layout=None,
                  link_defaults=None):
        return self._request("POST", f"/sandbox/{sandbox_id}/topology",
                             {"kind": kind, "nodes": nodes, "layout": layout,
                              "link_defaults": link_defaults})

    def net_show(self, sandbox_id):
        return self._request("GET", f"/sandbox/{sandbox_id}/topology")

    def net_partition(self, sandbox_id, set_a, set_b):
        return self._request("POST",
                             f"/sandbox/{sandbox_id}/topology/partition",
                             {"set_a": set_a, "set_b": set_b})

    def ai_attach(self, sandbox_id, name, kind=None, role=None, config=None):
        return self._request("POST", f"/sandbox/{sandbox_id}/ai/attach",
                             {"name": name, "kind": kind, "role": role,
                              "config": config})

    def ai_detach(self, sandbox_id, module_id):
        return self._request("POST", f"/sandbox/{sandbox_id}/ai/detach",
                             {"module_id": module_id})

    def ai_train(self, sandbox_id, module_id, rounds=None, batch=None):
        return self._request("POST",
                             f"/sandbox/{sandbox_id}/ai/{module_id}/train",
                             {"rounds": rounds, "batch": batch})

    def ai_explain(self, sandbox_id, module_id, decision="latest"):
        return self._request(
            "GET", f"/sandbox/{sandbox_id}/ai/{module_id}/explain/{decision}")

    def attack_inject(self, sandbox_id, name, category=None, targets=None,
                      params=None, start_tick=0, duration=0):
        return self._request("POST", f"/sandbox/{sandbox_id}/attacks",
                             {"name": name, "category": category,
                              "targets": targets, "params": params,
                              "start_tick": start_tick, "duration": duration})

    def attack_list(self, sandbox_id):
        return self._request("GET", f"/sandbox/{sandbox_id}/attacks")

    def attack_stop(self, sandbox_id, attack_id):
        return self._request("POST",
                             f"/sandbox/{sandbox_id}/attacks/{attack_id}/stop")

    def scenario_validate(self, document):
        return self._request("POST", "/scenarios/validate",
                             {"document": document})

    def scenario_load(self, document):
        return self._request("POST", "/scenarios/load",
                             {"document": document})

    def experiment_run(self, scenario_id, repeats=1, seeds=None):
        return self._request("POST", "/experiments/run",
                             {"scenario_id": scenario_id, "repeats": repeats,
                              "seeds": seeds})

    def experiment_show(self, experiment_id):
        return self._request("GET", f"/experiments/{experiment_id}")

    def experiment_results(self, experiment_id, format="json"):
        return self._request("GET", f"/experiments/{experiment_id}/results",
                             params={"format": format})

    def policy_load(self, sandbox_id, spec):
        return self._request("POST", f"/sandbox/{sandbox_id}/policy", spec)

    def policy_audit(self, sandbox_id):
        return self._request("GET", f"/sandbox/{sandbox_id}/policy/audit")

    def metrics_get(self, sandbox_id):
        return self._request("GET", f"/sandbox/{sandbox_id}/metrics")

    def events(self, sandbox_id, type=None, since=0):
        params = {"since": since}
        if type:
            params["type"] = type
        return self._request("GET", f"/sandbox/{sandbox_id}/events",
                             params=params)


def get_client() -> LocalClient | HttpClient:
    url = os.environ.get("SECSANDBOX_URL")
    if url:
        return HttpClient(url)
    return LocalClient()
