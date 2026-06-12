# IoT-SecSandbox — Architecture

> A modular, plugin-driven sandbox for developing and benchmarking
> AI-driven IoT cybersecurity methods. Architecture & design blueprint.

---

## 1. System Overview & Design Philosophy

IoT-SecSandbox is a **simulation-first research platform**. Nothing in it
touches real hardware or live networks; every device, packet, attack, and
defensive decision is simulated inside a deterministic, replayable engine.
This makes experiments reproducible, safe to run, and cheap to scale across
device populations that would be impractical to build physically.

### Design principles

1. **Everything is a plugin.** Device types, network topologies, attacks,
   AI modules, policy engines, and observers all implement a small, stable
   interface and are discovered at runtime. The core never hard-codes a
   concrete device or attack.
2. **One core, three control planes.** A single in-process engine API is the
   source of truth. The CLI, the REST API, and the MCP server are thin
   adapters over that same API, so behaviour is identical regardless of how
   the sandbox is driven.
3. **Declarative experiments.** A scenario is data (YAML/JSON), not code.
   The same scenario file produces the same run, which is the precondition
   for benchmarking.
4. **Event-driven backbone.** Components do not call each other directly.
   They publish and subscribe to a typed internal event bus. This is what
   lets an AI module "see" telemetry, an attacker inject traffic, and an
   observer record everything — without any of them knowing the others exist.
5. **Deterministic by default.** A single seed governs device behaviour,
   traffic generation, and attack timing. Determinism can be relaxed
   explicitly for stochastic studies.
6. **Research utility over production hardening.** Clarity, instrumentation,
   and extensibility are prioritised over throughput, HA, or security of the
   sandbox itself.

### Layered view

```
┌──────────────────────────────────────────────────────────────────┐
│  CONTROL PLANE                                                     │
│   CLI (sandbox ...)   REST API (/v1/...)   MCP Server (tools)      │
└───────────────┬───────────────┬───────────────┬───────────────────┘
                │               │               │
                └───────────────┴───────────────┘
                                │  (single Engine API)
┌───────────────────────────────▼───────────────────────────────────┐
│  ORCHESTRATION LAYER                                               │
│   Sandbox Kernel · Scenario Engine · Experiment Runner            │
└───────────────────────────────┬───────────────────────────────────┘
                                │  publishes / subscribes
┌───────────────────────────────▼───────────────────────────────────┐
│  EVENT BUS (typed, ordered, recordable)                           │
└──┬─────────────┬─────────────┬─────────────┬─────────────┬────────┘
   │             │             │             │             │
┌──▼───────┐ ┌───▼──────┐ ┌────▼─────┐ ┌─────▼─────┐ ┌─────▼──────┐
│ SIM      │ │ NETWORK  │ │ ATTACK   │ │ INTELLIG. │ │ POLICY     │
│ Devices  │ │ Topology │ │ Injector │ │ AI Modules│ │ ZTA / ACL  │
└──────────┘ └──────────┘ └──────────┘ └───────────┘ └────────────┘
                                │
┌───────────────────────────────▼───────────────────────────────────┐
│  OBSERVABILITY LAYER                                               │
│   Metrics Registry · Structured Event Log · Result Exporter       │
└───────────────────────────────┬───────────────────────────────────┘
                                │
┌───────────────────────────────▼───────────────────────────────────┐
│  STATE & STORAGE                                                  │
│   Run state store · Experiment DB (SQLite/DuckDB) · Artifact dir  │
└──────────────────────────────────────────────────────────────────┘
```

---

## 2. Component Breakdown & Responsibilities

| Component | Responsibility | Knows about |
|---|---|---|
| **Sandbox Kernel** | Owns the run lifecycle, the clock, the seed, the plugin registry, and the event bus. Starts/stops everything. | All interfaces (not implementations) |
| **Scenario Engine** | Parses declarative scenario files, validates them, and translates them into an ordered set of engine operations and scheduled events. | Kernel API, scenario schema |
| **Experiment Runner** | Wraps one or more scenario runs, manages repetitions/seeds, collects metrics, and writes results. | Scenario Engine, Observability |
| **Event Bus** | Typed pub/sub. Ordered delivery within a tick. Optionally records every event for replay. | Event schemas only |
| **Device Simulator** | Instantiates device plugins, advances their state each tick, emits telemetry, models vulnerabilities and data profiles. | `DevicePlugin`, bus |
| **Network Topology** | Models nodes/links, routing, latency, partitions; decides whether a packet is delivered, dropped, delayed, or observed. | `NetworkTopology`, bus |
| **Traffic Generator** | Produces normal background traffic and parameterised adversarial traffic shapes. | Device + Network interfaces |
| **Attack Injector** | Loads attack plugins and applies them against targets on a schedule. | `AttackPlugin`, bus |
| **AI Plugin Interface** | Standard contract for plugging models in; routes telemetry to modules and decisions back to the policy/network layers. | `AIModule`, bus |
| **Policy & Access Control** | Evaluates access/trust decisions (Zero Trust), enforces consent & data-minimisation rules, emits audit events. | `PolicyEngine`, bus |
| **Observability** | Registers metrics, captures the structured event log, exports CSV/JSON results, exposes hook points. | `Observer`, bus, metrics |
| **MCP Server** | Exposes engine operations as MCP tools for an AI agent. | REST/engine API |

### The tick model

The kernel drives a discrete simulated clock. Each **tick**:

1. Kernel advances simulated time and emits `tick.start`.
2. Devices update internal state and emit telemetry events.
3. Traffic generator + attack injector emit traffic/attack events.
4. Network topology resolves delivery of all in-flight packets.
5. AI modules consume the events visible to them and emit decisions.
6. Policy engine evaluates pending access/trust requests.
7. Observers record metrics and log events.
8. Kernel emits `tick.end`.

Wall-clock real-time mode is available (1 tick ≈ N ms) for interactive
demos, but benchmarking runs use as-fast-as-possible discrete stepping.

---

## 3. Data Flow

### 3.1 Telemetry → Detection → Response loop

```
 Device ──telemetry──▶ Event Bus ──▶ AI Module (anomaly/IDS)
                                          │
                                   detection event
                                          ▼
                                    Policy Engine ──audit──▶ Observability
                                          │
                                  allow / deny / quarantine
                                          ▼
                                  Network Topology (enforces)
                                          │
                                          ▼
                                    Device state change
```

A device emits telemetry. The bus fans it out to any subscribed AI module.
A detector raises a `detection` event with a score and (optionally) an XAI
explanation. The policy engine turns that into an enforceable decision
(allow / deny / quarantine / re-key). The network layer enforces it, and the
device's reachability changes. Every hop is recorded by observers.

### 3.2 Federated learning round

```
 Round start (Scenario Engine)
   ├─▶ Coordinator AI module broadcasts global model params over bus
   ├─▶ Each participating Device-bound learner trains on local data
   │      (Differential-privacy noise applied locally if configured)
   ├─▶ Learners publish model updates (never raw data) to coordinator
   ├─▶ Coordinator aggregates (FedAvg / robust aggregation)
   └─▶ New global model broadcast; metrics recorded (acc, loss, divergence)
```

Raw device data never leaves the device boundary on the bus; only model
updates do. This boundary is enforced by the bus event schema (a learner may
publish `model.update` but the coordinator cannot subscribe to raw
`telemetry.raw` of other devices), which lets the platform actually *test*
privacy claims rather than assume them.

### 3.3 Attack injection flow

```
 Scenario schedules attack at tick T against target set S
   └─▶ Attack Injector activates AttackPlugin
         ├─▶ Plugin emits malicious events (DoS floods / replayed frames /
         │     poisoned model updates / adversarial ML inputs)
         ├─▶ Network + Devices experience effects
         ├─▶ AI/Policy layer (hopefully) detects & responds
         └─▶ Observability records attack ground truth + defender response
              → enables precision/recall/MTTD/MTTR scoring
```

The injector always records **ground-truth labels** (what was malicious, when)
separately from the defender's view. That separation is what makes scoring
possible.

---

## 4. Module Interface Specifications

Interfaces are described in language-neutral pseudocode. The reference
implementation is Python (abstract base classes / Protocols), but any plugin
honouring the contract is valid. Full per-module detail lives in `MODULES.md`.

### 4.1 DevicePlugin

```
interface DevicePlugin:
    metadata() -> { type, version, capabilities, data_profile }
    on_join(ctx)                      # called when device enters network
    on_tick(ctx) -> [Event]           # advance state, emit telemetry
    on_receive(ctx, packet)           # handle inbound traffic
    on_leave(ctx)                     # graceful departure
    vulnerabilities() -> [VulnSpec]   # declared, exploitable weaknesses
    data_profile() -> DataProfile     # sensitivity tags (health, location…)
```

`ctx` carries the simulated clock, the seeded RNG, a scoped bus publisher,
and the device's own mutable state. A device may *declare* vulnerabilities
(e.g. "accepts unauthenticated firmware update") that attack plugins can
target — this is how attack/defence pairs are wired without coupling.

### 4.2 NetworkTopology

```
interface NetworkTopology:
    build(spec) -> Graph              # star | mesh | hierarchical | hybrid
    add_node(id, attrs)
    remove_node(id)
    add_link(a, b, attrs)             # latency, loss, bandwidth, trust
    route(src, dst) -> Path | None
    deliver(packet) -> Delivery       # delivered | dropped | delayed | seen
    partition(set_a, set_b)           # simulate network splits
    snapshot() -> TopologyState
```

### 4.3 AIModule

```
interface AIModule:
    metadata() -> { name, kind, capabilities }   # kind: fl|rl|anomaly|xai…
    subscribe() -> [EventType]        # which events it wants
    on_event(ctx, event)              # streaming inference / observation
    train(ctx, batch) -> TrainResult  # optional offline/online training
    infer(ctx, input) -> Decision     # detection / action / score
    explain(ctx, decision) -> Explanation?   # XAI hook (optional)
    # Federated hooks (optional, used by FL coordinators/learners)
    get_params() -> Params
    set_params(params)
    local_update(ctx) -> ModelUpdate
    aggregate(updates) -> Params
```

A single module need only implement the subset relevant to its `kind`.
An anomaly detector implements `on_event`/`infer`; an RL responder adds
`train`; an FL learner adds the federated hooks; an XAI wrapper adds
`explain`. The kernel checks capabilities and wires accordingly.

### 4.4 AttackPlugin

```
interface AttackPlugin:
    metadata() -> { name, category, targets, params_schema }
    plan(scenario_ctx, params) -> AttackPlan
    activate(ctx)                     # begin injecting
    step(ctx) -> [Event]              # per-tick malicious activity
    deactivate(ctx)
    ground_truth() -> [Label]         # authoritative malicious-event labels
```

`category` ∈ { dos, mitm, replay, data_poisoning, adversarial_ml, recon }.
The injector treats all attack plugins uniformly; new attack families are
added by dropping in a new plugin.

### 4.5 PolicyEngine

```
interface PolicyEngine:
    load(policy_spec)                 # ZTA rules, consent rules, minimisation
    evaluate(request) -> Decision     # allow | deny | quarantine | stepup
    on_signal(ctx, signal)            # consume AI detections / trust signals
    audit() -> [AuditEvent]           # immutable decision log
    minimise(data, purpose) -> data'  # data-minimisation transform
    consent_check(subject, purpose) -> bool
```

### 4.6 Observer

```
interface Observer:
    on_event(event)                   # called for every bus event it wants
    metric(name, value, labels)       # push to metrics registry
    flush() -> ArtifactRef            # write CSV/JSON results
```

### 4.7 Scenario (declarative)

A scenario is validated against a published JSON schema. Shape:

```yaml
scenario:
  name: fl-under-poisoning
  seed: 1337
  duration_ticks: 5000
  topology:
    kind: hierarchical
    nodes: 50
    layout: { gateways: 5, edges: 10 }
  devices:
    - type: health-wearable
      count: 30
      data_profile: { health: true, location: true }
    - type: temp-sensor
      count: 20
  ai_modules:
    - name: fedavg-coordinator
      kind: fl
      role: coordinator
    - name: dp-learner
      kind: fl
      role: learner
      config: { dp_epsilon: 3.0 }
    - name: shap-explainer
      kind: xai
      attaches_to: dp-learner
  policy:
    zta: strict
    consent: required
    minimisation: aggressive
  attacks:
    - name: model-poisoning
      category: data_poisoning
      start_tick: 1000
      params: { malicious_fraction: 0.2 }
  metrics: [detection_f1, mttd, mttr, model_accuracy, privacy_epsilon_spent]
  export: { formats: [json, csv], path: ./results/ }
```

---

## 5. API Endpoint Catalogue

Base path `/v1`. All payloads JSON. Every endpoint maps 1:1 to a CLI verb-noun
command and to an MCP tool. Auth is a simple bearer token (research-grade).

### Sandbox / run lifecycle

| Method | Route | CLI equivalent | Body / params | Returns |
|---|---|---|---|---|
| POST | `/sandbox/up` | `sandbox up` | `{ name?, seed? }` | `{ sandbox_id }` |
| POST | `/sandbox/down` | `sandbox down` | `{ sandbox_id }` | `{ status }` |
| GET | `/sandbox/{id}/status` | `sandbox status` | – | run state |
| POST | `/sandbox/{id}/tick` | `sandbox step` | `{ ticks }` | new clock |

### Devices

| Method | Route | CLI | Body | Returns |
|---|---|---|---|---|
| POST | `/sandbox/{id}/devices` | `sandbox device add` | `{ type, count, config }` | device ids |
| GET | `/sandbox/{id}/devices` | `sandbox device list` | – | `[Device]` |
| GET | `/sandbox/{id}/devices/{did}` | `sandbox device show` | – | `Device` |
| DELETE | `/sandbox/{id}/devices/{did}` | `sandbox device remove` | – | `{ status }` |
| POST | `/sandbox/{id}/devices/{did}/fail` | `sandbox device fail` | `{ mode }` | `{ status }` |

### Network topology

| Method | Route | CLI | Body | Returns |
|---|---|---|---|---|
| POST | `/sandbox/{id}/topology` | `sandbox net build` | `{ kind, nodes, layout }` | topology |
| GET | `/sandbox/{id}/topology` | `sandbox net show` | – | `TopologyState` |
| POST | `/sandbox/{id}/topology/partition` | `sandbox net partition` | `{ set_a, set_b }` | `{ status }` |

### AI modules

| Method | Route | CLI | Body | Returns |
|---|---|---|---|---|
| POST | `/sandbox/{id}/ai/attach` | `sandbox ai attach` | `{ name, kind, role, config }` | `{ module_id }` |
| POST | `/sandbox/{id}/ai/detach` | `sandbox ai detach` | `{ module_id }` | `{ status }` |
| POST | `/sandbox/{id}/ai/{mid}/train` | `sandbox ai train` | `{ rounds?, batch? }` | `TrainResult` |
| GET | `/sandbox/{id}/ai/{mid}/explain/{decision}` | `sandbox ai explain` | – | `Explanation` |

### Attacks

| Method | Route | CLI | Body | Returns |
|---|---|---|---|---|
| POST | `/sandbox/{id}/attacks` | `sandbox attack inject` | `{ name, category, targets, params, start_tick }` | `{ attack_id }` |
| GET | `/sandbox/{id}/attacks` | `sandbox attack list` | – | `[Attack]` |
| POST | `/sandbox/{id}/attacks/{aid}/stop` | `sandbox attack stop` | – | `{ status }` |

### Scenarios & experiments

| Method | Route | CLI | Body | Returns |
|---|---|---|---|---|
| POST | `/scenarios/validate` | `sandbox scenario validate` | scenario doc | `{ valid, errors }` |
| POST | `/scenarios/load` | `sandbox scenario load` | scenario doc | `{ scenario_id }` |
| POST | `/experiments/run` | `sandbox run` | `{ scenario_id, repeats?, seeds? }` | `{ experiment_id }` |
| GET | `/experiments/{eid}` | `sandbox experiment show` | – | run summary |
| GET | `/experiments/{eid}/results` | `sandbox results export` | `?format=csv\|json` | results |

### Policy

| Method | Route | CLI | Body | Returns |
|---|---|---|---|---|
| POST | `/sandbox/{id}/policy` | `sandbox policy load` | policy spec | `{ status }` |
| GET | `/sandbox/{id}/policy/audit` | `sandbox policy audit` | – | `[AuditEvent]` |

### Observability

| Method | Route | CLI | Body | Returns |
|---|---|---|---|---|
| GET | `/sandbox/{id}/metrics` | `sandbox metrics` | `?since=` | metric snapshot |
| GET | `/sandbox/{id}/events` | `sandbox logs` | `?type=&since=` | event stream (NDJSON) |

A streaming variant (`GET /sandbox/{id}/stream`, Server-Sent Events) pushes
ticks, detections, and attacks live for dashboards.

---

## 6. MCP Server Integration Design

The MCP server lets an AI agent (e.g. Claude) drive the sandbox the same way
a human would via CLI. It is a **thin adapter** over the engine/REST API — it
holds no simulation logic of its own.

### Mapping principle

Each REST endpoint becomes one MCP **tool**. Tool names mirror CLI verb-noun
pairs (`sandbox_device_add`), inputs mirror the REST body as a JSON schema,
and outputs are the REST JSON responses. Long-running operations
(`experiments_run`) return an id immediately; the agent polls
`experiments_show` or subscribes to a resource.

### Tool catalogue (representative)

```
Tools:
  sandbox_up            { name?, seed? }            -> { sandbox_id }
  sandbox_down          { sandbox_id }              -> { status }
  sandbox_status        { sandbox_id }              -> RunState
  device_add            { sandbox_id, type, count } -> [device_id]
  device_remove         { sandbox_id, device_id }   -> { status }
  net_build             { sandbox_id, kind, nodes } -> Topology
  ai_attach             { sandbox_id, name, kind }  -> { module_id }
  ai_train              { sandbox_id, module_id }   -> TrainResult
  attack_inject         { sandbox_id, name, ... }   -> { attack_id }
  scenario_load         { document }                -> { scenario_id }
  experiment_run        { scenario_id, repeats }    -> { experiment_id }
  experiment_show       { experiment_id }           -> Summary
  results_export        { experiment_id, format }   -> Artifact
  metrics_get           { sandbox_id }              -> Metrics

Resources:
  sandbox://{id}/state             # live run state, subscribable
  sandbox://{id}/events            # structured event log
  experiment://{eid}/results       # result artifacts

Prompts:
  design_scenario      # guided template for authoring a scenario file
  diagnose_run         # walk metrics + audit log to explain an outcome
```

### MCP server stub (Python, FastMCP-style pseudocode)

```python
from mcp.server.fastmcp import FastMCP
from secsandbox.client import EngineClient   # wraps the REST/engine API

mcp = FastMCP("iot-secsandbox")
engine = EngineClient(base_url="http://localhost:8080/v1")

@mcp.tool()
def sandbox_up(name: str | None = None, seed: int | None = None) -> dict:
    """Create and start a new sandbox run."""
    return engine.post("/sandbox/up", {"name": name, "seed": seed})

@mcp.tool()
def device_add(sandbox_id: str, type: str, count: int = 1,
               config: dict | None = None) -> dict:
    """Add `count` simulated devices of `type` to the sandbox."""
    return engine.post(f"/sandbox/{sandbox_id}/devices",
                       {"type": type, "count": count, "config": config})

@mcp.tool()
def attack_inject(sandbox_id: str, name: str, category: str,
                  targets: list[str], params: dict,
                  start_tick: int = 0) -> dict:
    """Schedule an attack against target devices in the sandbox."""
    return engine.post(f"/sandbox/{sandbox_id}/attacks", {
        "name": name, "category": category, "targets": targets,
        "params": params, "start_tick": start_tick,
    })

@mcp.tool()
def experiment_run(scenario_id: str, repeats: int = 1) -> dict:
    """Run an experiment from a loaded scenario."""
    return engine.post("/experiments/run",
                       {"scenario_id": scenario_id, "repeats": repeats})

@mcp.resource("sandbox://{sandbox_id}/state")
def sandbox_state(sandbox_id: str) -> dict:
    return engine.get(f"/sandbox/{sandbox_id}/status")

if __name__ == "__main__":
    mcp.run(transport="stdio")   # or "streamable-http"
```

### Safety note for agent control

Because an autonomous agent can inject attacks, the MCP server runs against a
**sandboxed engine only** — it cannot address real hosts; targets are internal
simulated device ids, and the network layer has no egress. Attack categories
are limited to the registered simulation plugins. This keeps agent-driven
experimentation contained to the simulator.

---

## 7. Technology Stack Recommendations

| Concern | Recommendation | Why |
|---|---|---|
| Core language | **Python 3.11+** | Richest ML/IoT-sim ecosystem; fast iteration for research |
| Async engine | **asyncio** + a discrete-event loop, optionally **SimPy** | Tick scheduling, in-flight packet modelling |
| Config / validation | **Pydantic v2** + JSON Schema | Typed scenario & plugin configs, free validation |
| CLI | **Typer** (on Click) | Verb-noun subcommands, auto help, matches API |
| REST API | **FastAPI** + Uvicorn | Pydantic-native, OpenAPI for free, SSE support |
| MCP server | **Model Context Protocol Python SDK** (FastMCP) | Standard tool/resource exposure |
| Graph / topology | **NetworkX** | Star/mesh/hierarchical graphs, routing, partitions |
| Federated learning | **Flower (flwr)** and/or custom over the bus | Mature FL orchestration; or bus-native for control |
| RL | **Gymnasium** + **Stable-Baselines3** | Standard env/agent contract for threat-response agents |
| Anomaly detection / DL | **PyTorch** (+ scikit-learn baselines) | Flexible model authoring |
| Differential privacy | **Opacus** (PyTorch) | Per-sample gradient clipping + noise, epsilon accounting |
| Explainable AI | **Captum** / **SHAP** | Attributions for the XAI hook |
| Blockchain/trust (optional) | local **simulated ledger** module (no external chain) | Test AI-blockchain trust framing without infra |
| Structured logging | **structlog** | JSON event log out of the box |
| Metrics | Prometheus-style **counters/gauges/histograms** (`prometheus_client`) | Scrapeable + exportable |
| Result store | **SQLite** / **DuckDB** | Zero-ops experiment DB; DuckDB great for analytics export |
| Serialization | JSON / **YAML** (scenarios), Parquet (large results) | Human-readable configs, efficient bulk results |
| Packaging | **uv** or Poetry; plugins via **entry points** | Plugin discovery without code changes |
| Testing | **pytest** + property tests (**Hypothesis**) | Deterministic runs are easy to assert on |
| Containerisation | **Docker** (single image, multiple entrypoints) | Reproducible research environment |

### Plugin discovery

Plugins register through Python entry-point groups so third parties can ship
plugins as separate packages:

```
[project.entry-points."secsandbox.devices"]
health-wearable = "my_pkg.devices:HealthWearable"

[project.entry-points."secsandbox.attacks"]
model-poisoning = "my_pkg.attacks:ModelPoisoning"

[project.entry-points."secsandbox.ai"]
fedavg = "my_pkg.ai:FedAvgCoordinator"
```

The kernel enumerates these groups at startup; scenarios reference plugins by
their registered name.

---

## 8. Cross-Cutting Concerns

- **Determinism & seeding.** One root seed; the kernel derives per-component
  child seeds so each subsystem is independently reproducible.
- **Event recording & replay.** The bus can persist every event; a recorded
  run can be replayed tick-for-tick for debugging or to A/B a defence change.
- **Versioning.** Plugin interfaces are versioned; scenarios pin a schema
  version. Breaking interface changes bump the major version.
- **Isolation.** No real network egress from the simulated network layer;
  attack plugins act only on simulated targets.
- **Extensibility seams.** New device/attack/AI/policy/observer types are all
  added the same way: implement the interface, register the entry point,
  reference it from a scenario. No core edits required.

---

## 9. Directory Layout (planned)

```
iot-secsandbox/
├── secsandbox/
│   ├── kernel/            # clock, registry, run lifecycle
│   ├── bus/               # event bus + event schemas
│   ├── devices/           # DevicePlugin base + reference devices
│   ├── network/           # NetworkTopology base + topologies
│   ├── ai/                # AIModule base + reference FL/RL/anomaly/XAI
│   ├── attacks/           # AttackPlugin base + reference attacks
│   ├── policy/            # PolicyEngine base + ZTA/consent/minimisation
│   ├── observe/           # Observer, metrics registry, exporters
│   ├── scenario/          # parser, schema, validation
│   ├── experiment/        # runner, repetition, scoring
│   ├── api/               # FastAPI app (REST)
│   ├── cli/               # Typer app
│   └── mcp/               # MCP server adapter
├── scenarios/             # example scenario YAML files
├── docs/                  # ARCHITECTURE, MODULES, ROADMAP, etc.
├── tests/
└── pyproject.toml
```

---

*End of ARCHITECTURE.md*

---

## 10. Implementation status & deviations (v1.0)

All components above are implemented; the reference implementation
deviates from the original technology recommendations (§7) in a few
deliberate, interface-preserving ways:

- **AI stack.** Reference AI modules use scikit-learn + NumPy rather
  than PyTorch/Opacus/Flower/SHAP: the autoencoder IDS is an MLP
  regressor, federated learning is a custom FedAvg implementation over
  the event bus (an option §7 explicitly sanctions), differential
  privacy is a NumPy Gaussian mechanism with per-round epsilon
  accounting, and the XAI hook ships as `attribution-explainer`
  (per-feature reconstruction-error/deviation attributions). Heavier
  frameworks plug in behind the same `AIModule` interface without core
  changes.
- **Engine loop.** The tick loop is synchronous and deterministic (no
  asyncio/SimPy); the REST layer is async on top of it.
- **CLI state.** The CLI persists engine state between invocations by
  pickling to `.secsandbox/`; with `SECSANDBOX_URL` set it instead acts
  as a thin HTTP client against the REST API.
- **Result store.** Experiments export JSON/CSV/NDJSON artifacts (plus
  Parquet with the `parquet` extra) keyed by experiment/seed; no
  SQLite/DuckDB database is required at this scale.
- **Metrics.** A small built-in registry provides counters, gauges, and
  histograms with JSON snapshots and Prometheus exposition-format
  output (`GET /v1/sandbox/{id}/metrics?format=prometheus`), instead of
  depending on `prometheus_client`.

Generated references live alongside this document: `CLI.md`, `API.md`
(+ `openapi.json`), and `MCP.md` (regenerate with
`python scripts/gen_docs.py`).
