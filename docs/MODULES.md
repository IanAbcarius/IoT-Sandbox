# IoT-SecSandbox — Modules

This document describes each planned module: its purpose, its interface, its
key types, how it interacts with the rest of the system, and how to extend it.
Read alongside [`ARCHITECTURE.md`](ARCHITECTURE.md), which defines the engine,
event bus, and tick model these modules live inside.

A recurring pattern: **every module is a registered plugin behind a small
interface, communicating only through the typed event bus.** No module imports
another module's implementation.

---

## 1. Device Simulator Module

**Purpose.** Instantiate and advance heterogeneous IoT devices. Each device is
a plugin that produces telemetry, reacts to traffic, can fail, and can declare
exploitable vulnerabilities and a data-sensitivity profile.

**Interface:** `DevicePlugin` (see ARCHITECTURE §4.1).

**Key types**
- `DeviceContext` — clock, seeded RNG, scoped bus publisher, mutable state.
- `DataProfile` — sensitivity tags: `health`, `location`, `behavioral`,
  `identity`, plus generation parameters (distribution, rate, drift).
- `VulnSpec` — a declared weakness an attack plugin can exploit, e.g.
  `unauthenticated_firmware_update`, `weak_session_keys`, `no_rate_limiting`.

**Reference device types to ship**
| Type | Behaviour | Typical data profile |
|---|---|---|
| `temp-sensor` | Periodic scalar telemetry, low power | none-sensitive |
| `health-wearable` | High-rate vitals, mobile | health + location |
| `smart-actuator` | Receives commands, has physical state | behavioral |
| `gateway` | Aggregates/forwards child devices | mixed, transit |
| `edge-node` | Local compute, can host AI learners | mixed |

**Interactions.** Emits `telemetry.raw` / `telemetry.summary` events each tick;
consumes `command.*` and `attack.*` events; emits `device.lifecycle` events on
join/leave/fail/update.

**Extending.** Implement `DevicePlugin`, register under
`secsandbox.devices`, declare vulnerabilities and a data profile, reference the
device `type` from a scenario. The continual-learning research gap is exercised
here by giving edge-capable devices a local model slot.

---

## 2. Network Topology Module

**Purpose.** Model the network the devices live on — who can reach whom, with
what latency/loss, and how that changes under faults, partitions, and attacks.

**Interface:** `NetworkTopology` (see ARCHITECTURE §4.2).

**Key types**
- `TopologySpec` — `kind` (star | mesh | hierarchical | hybrid), node counts,
  layout (e.g. gateways/edges/leaves), link attribute defaults.
- `Link` — latency, loss probability, bandwidth, and a `trust` attribute used
  by the policy layer.
- `Delivery` — outcome of attempting to deliver a packet: `delivered`,
  `dropped`, `delayed(n)`, or `observed` (seen by an eavesdropper — important
  for MITM scenarios).

**Interactions.** Resolves all in-flight packets each tick after devices and
attackers have emitted traffic; enforces policy decisions (e.g. a quarantined
device's links are cut); emits `net.*` events (link up/down, partition, route
change).

**Extending.** Add a new topology generator (e.g. a realistic smart-home or
industrial layout) by implementing `build(spec)`; register under
`secsandbox.topologies`. Cross-domain FL research uses heterogeneous
hierarchical layouts where different subtrees host different device types.

---

## 3. AI Plugin Interface Module

**Purpose.** The standardised seam for plugging models in. One interface covers
federated learning, RL responders, anomaly/intrusion detectors, and XAI
wrappers; each module implements only the relevant subset.

**Interface:** `AIModule` (see ARCHITECTURE §4.3), with `kind ∈
{fl, rl, anomaly, xai, hybrid}` and optional `role ∈ {coordinator, learner,
detector, responder, explainer}`.

**Lifecycle hooks**
- `subscribe()` declares which event types the module receives.
- `on_event()` streams observations/inference (online use).
- `train()` runs offline/online training; `infer()` returns a `Decision`.
- Federated hooks: `get_params`, `set_params`, `local_update`, `aggregate`.
- `explain()` returns an `Explanation` (feature attributions, counterfactuals).

**Reference implementations to ship**
| Module | Kind | Notes |
|---|---|---|
| `fedavg-coordinator` / `dp-learner` | fl | FedAvg + optional Opacus DP on learners |
| `dqn-responder` | rl | Gymnasium env over the bus; actions = isolate/re-key/throttle |
| `autoencoder-ids` | anomaly | Reconstruction-error intrusion detection |
| `iforest-baseline` | anomaly | Classical baseline for comparison |
| `shap-explainer` / `captum-explainer` | xai | Attaches to another module's decisions |

**Interactions.** Subscribes to `telemetry.*` and `net.*`; publishes
`detection`, `decision`, `model.update`, and `explanation` events. Privacy
boundary: learners may publish `model.update` but **cannot** subscribe to other
devices' `telemetry.raw` — enforced by the bus subscription ACL so privacy
claims are testable, not assumed.

**Extending.** Implement the subset of `AIModule` your method needs, declare
`capabilities`, register under `secsandbox.ai`. The privacy-preserving-RL gap
is probed by composing an `rl` responder with a DP wrapper and measuring reward
vs. epsilon spent.

---

## 4. Attack Injection Module

**Purpose.** Apply adversarial behaviour against simulated targets on a
schedule, and record authoritative ground truth so defences can be scored.

**Interface:** `AttackPlugin` (see ARCHITECTURE §4.4),
`category ∈ {dos, mitm, replay, data_poisoning, adversarial_ml, recon}`.

**Reference attacks to ship**
| Attack | Category | Effect (simulated) |
|---|---|---|
| `packet-flood` | dos | Saturates a target's inbound link/queue |
| `mitm-relay` | mitm | Observes/alters frames on an `observed` link |
| `frame-replay` | replay | Re-emits previously captured frames |
| `model-poisoning` | data_poisoning | Malicious learners submit crafted updates |
| `label-flip` | data_poisoning | Corrupts a fraction of local training labels |
| `evasion-input` | adversarial_ml | Perturbs inputs to fool a detector |
| `topology-scan` | recon | Probes reachability to map the network |

**Ground truth & scoring.** Every attack plugin emits a `ground_truth()` label
stream (which events were malicious, when, against whom). Observers compare this
against the defender's `detection` events to compute precision/recall/F1,
**mean time to detect (MTTD)**, and **mean time to respond (MTTR)**.

**Interactions.** Activated by the Scenario Engine at `start_tick`; emits
`attack.*` events; affects devices/network via the bus.

**Extending.** Implement `AttackPlugin`, register under `secsandbox.attacks`.
Attacks target **declared vulnerabilities** on devices, so a new attack is
naturally paired with the device weaknesses it exercises — no coupling code.

> **Containment.** Attack plugins act only on internal simulated targets. The
> network layer has no real egress and target ids are sandbox-internal. This is
> a defensive testbed, not a tool for acting on real systems.

---

## 5. Policy & Access Control Module

**Purpose.** Make and enforce trust/access decisions (Zero-Trust Architecture),
and enforce privacy obligations: consent and data minimisation.

**Interface:** `PolicyEngine` (see ARCHITECTURE §4.5).

**Capabilities**
- **ZTA evaluation.** `evaluate(request) -> allow | deny | quarantine |
  stepup`, driven by device identity, posture, link trust, and AI signals
  (a detection can raise a device's risk and trigger quarantine).
- **Consent.** `consent_check(subject, purpose)` gates whether sensitive data
  may be processed for a stated purpose.
- **Data minimisation.** `minimise(data, purpose)` transforms telemetry to the
  least sensitive form sufficient for the purpose (e.g. coarsen location,
  aggregate vitals) **at the device boundary**.
- **Audit.** Every decision is appended to an immutable `audit()` log for ZTA
  auditing/orchestration studies.

**Interactions.** Subscribes to `detection` and `device.lifecycle`; publishes
`policy.decision` and `audit` events; instructs the network layer to enforce
quarantine/isolation.

**Extending.** Swap in alternative policy engines (e.g. an RL-driven ZTA
orchestrator) by implementing `PolicyEngine` and registering under
`secsandbox.policy`. The consent/minimisation and ZTA-auditing research gaps are
exercised directly here.

---

## 6. Observability & Metrics Module

**Purpose.** Capture everything needed to evaluate an experiment: a structured
event log, live metrics, and exportable results — plus hook points for external
tools.

**Interface:** `Observer` (see ARCHITECTURE §4.6) + a `MetricsRegistry`.

**Outputs**
- **Structured event log** — newline-delimited JSON of every bus event the
  observer subscribes to; replayable.
- **Metrics** — counters/gauges/histograms (Prometheus-style): detection F1,
  MTTD, MTTR, model accuracy/loss, privacy epsilon spent, energy proxy,
  message volume, false-positive rate.
- **Result export** — CSV and JSON (Parquet for large runs) keyed by
  experiment/seed for cross-run comparison.

**Hook points.** A `metric` and `on_event` callback surface lets you bridge to
Prometheus/Grafana, MLflow/Weights & Biases, or a custom collector without
changing the core. The REST `GET /sandbox/{id}/stream` (SSE) feeds live
dashboards.

**Extending.** Add a new exporter or sink by implementing `Observer` and
registering under `secsandbox.observers`.

---

## 7. Scenario Engine Module

**Purpose.** Turn a declarative scenario file into a concrete, ordered,
reproducible run. This is the module that makes benchmarking possible.

**Responsibilities**
- **Parse & validate** the scenario against a published JSON schema (Pydantic).
- **Resolve plugins** referenced by name to registered entry points.
- **Plan** the run: topology build, device population, AI attachments, policy
  load, and the scheduled timeline of attacks and events.
- **Hand off** the plan to the Experiment Runner, which manages repetitions and
  seeds and collects metrics.

**Scenario schema (top level)**
```
scenario:
  name, seed, duration_ticks
  topology:   { kind, nodes, layout }
  devices:    [ { type, count, config, data_profile } ]
  ai_modules: [ { name, kind, role, config, attaches_to? } ]
  policy:     { zta, consent, minimisation }
  attacks:    [ { name, category, start_tick, params, targets? } ]
  metrics:    [ ... ]            # which metrics to record/score
  export:     { formats, path }
```

**Interactions.** Drives the kernel through the same engine API the CLI/REST/MCP
use; emits `scenario.*` and `experiment.*` events.

**Extending.** New scenario capabilities (e.g. dynamic device churn schedules,
multi-phase attacks) are added by extending the schema and the planner; example
scenarios live under `scenarios/`.

---

## 8. MCP Server Module

**Purpose.** Expose the platform to an AI agent (e.g. Claude) so it can author
scenarios, drive experiments, and read results programmatically — using the
same operations a human uses.

**Design.** A thin adapter over the engine/REST API (see ARCHITECTURE §6). Each
REST endpoint ↔ one MCP **tool**; live state and results are exposed as MCP
**resources**; guided **prompts** help author scenarios and diagnose runs.

**Tool naming.** Mirrors CLI verb-noun pairs (`device_add`, `attack_inject`,
`experiment_run`) so the three control planes stay aligned.

**Interactions.** Calls the engine API; holds no simulation logic of its own;
streams updates via subscribable resources.

**Containment.** The server targets a sandboxed engine only — it cannot address
real hosts, and attack tools are limited to registered simulation plugins.

**Extending.** When a new REST endpoint is added, add the matching MCP tool with
a JSON-schema input mirroring the request body. A small generator can keep tools
in sync with the OpenAPI spec.

---

## Module interaction summary

```
Scenario Engine ─builds─▶ Kernel ─instantiates─▶ Devices / Network / AI / Policy
        │                                              │
        │                                       (all on Event Bus)
        ▼                                              ▼
 Experiment Runner ◀──metrics──── Observability ◀──events── (every module)
        │
        ├─ CLI  ─┐
        ├─ REST ─┼─▶ same Engine API
        └─ MCP  ─┘
```

Add a capability once, behind an interface, and it is reachable from the CLI,
the API, the MCP server, and declarative scenarios — with metrics and audit for
free.

*End of MODULES.md*

---

## Implementation notes (v1.0)

All eight modules are implemented. Notable specifics:

- **Devices.** Fail modes are `crash` (no activity), `silent` (no
  emissions, still receives), and `flaky` (skips ~half its ticks).
  `edge-node` additionally declares `tamperable_training_data`, paired
  with the `label-flip` attack.
- **AI.** The XAI reference module is `attribution-explainer`
  (per-feature reconstruction-error/deviation attributions) rather than
  SHAP/Captum wrappers; it exercises the same `explain()` hook. The
  `dqn-responder` RL module is future work — the ZTA policy engine
  currently provides the response side.
- **FL privacy boundary.** Enforced by the bus subscription ACL: a
  `kind: fl` module receives `telemetry.raw` only from the device named
  in its `config.device` binding (coordinators have none, so they
  receive none) — verified by test.
- **Scoring.** Ground-truth labels emitted after a subject was
  quarantined count as `mitigated_labels` and leave the recall
  denominator: a defence that quarantines instantly is not punished for
  the attack traffic it already blocked.
- **Scenarios.** `ai_modules[].bind: <device-type>` attaches one module
  instance per matching device (used for device-bound FL learners);
  `traffic.command_rate` tunes background command traffic.
- **Benchmarks.** Canonical scenarios under `scenarios/benchmarks/`
  with committed baselines in `benchmarks/baselines.json`, compared in
  CI (`scripts/run_benchmarks.py`).
