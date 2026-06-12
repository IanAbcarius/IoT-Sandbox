# IoT-SecSandbox — Roadmap

A phased implementation plan. Each phase is independently shippable and leaves
the platform in a working, demonstrable state. Phases are ordered so that every
later phase builds on stable interfaces from earlier ones.

Effort estimates are relative (S / M / L) rather than calendar dates, since this
is research-driven work. Each phase lists its **goal**, **deliverables**,
**exit criteria** (how you know it's done), and **key risks**.

---

## Phase 1 — Core scaffolding & CLI skeleton  ·  effort: M

**Goal.** Stand up the engine spine everything else plugs into.

**Deliverables**
- Repository, packaging (`pyproject.toml`, `uv`/Poetry), CI, test harness.
- **Kernel**: run lifecycle, discrete clock, tick loop, root + child seeding.
- **Event bus**: typed pub/sub, ordered per-tick delivery, optional recording.
- **Plugin registry**: entry-point discovery for all extension groups.
- **CLI skeleton** (Typer): `sandbox up/down/status/step`, plus stubs for the
  remaining verb-noun commands that return "not yet implemented".
- Base interfaces (abstract classes / Protocols) for Device, Network, AI,
  Attack, Policy, Observer — signatures only.

**Exit criteria**
- `sandbox up` creates a run, `sandbox step --ticks N` advances the clock,
  `sandbox down` tears it down — all deterministic under a fixed seed.
- A trivial "null" device plugin can be discovered and ticked end-to-end.
- Event recording can replay a run identically.

**Risks.** Getting the tick/seed/determinism model right is foundational —
worth over-investing here because everything downstream depends on it.

---

## Phase 2 — Device simulation & network topology  ·  effort: L

**Goal.** Make the simulated world real: heterogeneous devices on configurable
networks.

**Deliverables**
- **Device Simulator** with reference devices: `temp-sensor`,
  `health-wearable`, `smart-actuator`, `gateway`, `edge-node`, each with a
  `DataProfile` and declared `VulnSpec`s.
- **Network Topology** generators: star, mesh, hierarchical, hybrid; `Link`
  attributes (latency/loss/bandwidth/trust); routing; `deliver()` semantics
  (delivered/dropped/delayed/observed).
- **Device lifecycle**: join, leave, fail (multiple fault modes), update.
- **Traffic generation**: normal background traffic shapes.
- CLI: `device add/list/show/remove/fail`, `net build/show/partition`.

**Exit criteria**
- A 50-node hierarchical network of mixed device types runs for thousands of
  ticks, emitting coherent telemetry, with lifecycle events and partitions.
- Privacy-sensitive data profiles (health/location/behavioural) are generated
  and tagged on telemetry.

**Risks.** Scope creep in device realism — keep behaviours configurable but
simple; fidelity can grow later without interface changes.

---

## Phase 3 — AI module interface & first reference implementations  ·  effort: L

**Goal.** Prove the AI seam by shipping working detectors and a federated setup.

**Deliverables**
- Finalised **`AIModule`** interface with FL/RL/anomaly/XAI hooks and the bus
  subscription ACL that enforces the privacy boundary.
- Reference modules:
  - `autoencoder-ids` and `iforest-baseline` (anomaly detection).
  - `fedavg-coordinator` + `dp-learner` (federated learning, with Opacus DP on
    learners and epsilon accounting).
  - `shap-explainer` / `captum-explainer` (XAI hook).
- CLI: `ai attach/detach/train/explain`.
- First metrics: detection F1, model accuracy/loss, privacy epsilon spent.

**Exit criteria**
- An anomaly detector consumes telemetry and raises scored detections.
- A federated round completes: learners train locally, publish updates only,
  coordinator aggregates, global model improves — with no raw data crossing the
  privacy boundary (verified by the ACL + a test).
- An XAI explainer returns attributions for a detection.

**Risks.** Over-coupling models to specific device schemas — keep the event
contract generic; models adapt via feature extractors, not core changes.

---

## Phase 4 — Attack injection & scenario engine  ·  effort: L

**Goal.** Close the loop: schedule attacks declaratively and score the defence.

**Deliverables**
- **Attack Injector** + reference attacks: `packet-flood` (dos), `mitm-relay`
  (mitm), `frame-replay` (replay), `model-poisoning` + `label-flip`
  (data poisoning), `evasion-input` (adversarial-ml), `topology-scan` (recon).
- **Ground-truth labelling** from each attack plugin.
- **Scenario Engine**: JSON-schema-validated YAML/JSON scenarios, plugin
  resolution, run planning, scheduled attack/event timeline.
- **Experiment Runner**: repetitions, multi-seed sweeps, metric collection.
- Scoring metrics: precision/recall/F1, **MTTD**, **MTTR**, false-positive rate.
- CLI: `attack inject/list/stop`, `scenario validate/load`, `run`,
  `experiment show`.
- Example scenarios under `scenarios/` (incl. `fl-under-poisoning.yaml`).

**Exit criteria**
- A single scenario file produces a complete, reproducible attack/defence run
  and emits scored results comparing ground truth to detections.
- Re-running the same scenario+seed yields identical metrics.

**Risks.** Ensuring attacks genuinely exercise declared vulnerabilities (not
hard-coded effects) — enforce the vuln/attack pairing in tests.

---

## Phase 5 — MCP server & REST API  ·  effort: M

**Goal.** Expose the whole platform over REST and MCP so humans and AI agents
drive it identically.

**Deliverables**
- **REST API** (FastAPI): every endpoint in ARCHITECTURE §5, OpenAPI spec,
  bearer-token auth, SSE stream endpoint.
- **MCP server** (FastMCP): tools mirroring CLI/REST, subscribable resources
  (`sandbox://`, `experiment://`), guided prompts (`design_scenario`,
  `diagnose_run`).
- Containment guarantees: MCP/agent targets are sandbox-internal only; no real
  egress; attacks limited to registered plugins.
- Parity tests: CLI ↔ REST ↔ MCP produce equivalent results for the same op.

**Exit criteria**
- An AI agent can, through MCP alone, author/load a scenario, run an
  experiment, and read results.
- The CLI is re-implemented as a thin client over the same engine API used by
  REST (single source of truth confirmed).

**Risks.** Drift between control planes — generate MCP tools from the OpenAPI
spec and test parity in CI.

---

## Phase 6 — Observability & documentation  ·  effort: M

**Goal.** Make experiments legible and the platform adoptable.

**Deliverables**
- **Observability** completed: structured JSON event log, full metrics
  registry, CSV/JSON/Parquet export, hook points for Prometheus/Grafana and
  MLflow/W&B, live SSE dashboard feed.
- **Documentation set**:
  - Architecture overview (refine `ARCHITECTURE.md`).
  - Module developer guide (refine `MODULES.md`) + plugin cookiecutter.
  - CLI reference (`docs/CLI.md`) auto-generated from Typer.
  - API reference (from OpenAPI) + MCP tool reference.
  - Quickstart tutorial that runs a full attack/defence experiment.
  - `CONTRIBUTING.md` with the plugin authoring workflow.
- A reproducible **benchmark suite**: a set of canonical scenarios + baseline
  results others can compare against.

**Exit criteria**
- A new user can follow the quickstart to run a scored experiment in minutes.
- A new contributor can add a device/attack/AI plugin using only the docs.
- The benchmark suite runs in CI and produces stable baseline metrics.

**Risks.** Docs lagging the code — treat doc updates as part of each feature PR
from here on.

---

## Cross-phase workstreams (continuous)

- **Determinism & replay** guarantees re-verified every phase.
- **Test coverage** incl. property-based tests on the engine and seeded
  golden-metric tests on reference scenarios.
- **Interface stability**: version interfaces; deprecate, don't break.
- **Containment review**: re-check that no path lets attacks/agents reach
  outside the simulator.

---

## Dependency graph

```
Phase 1 (kernel/bus/CLI)
   └─▶ Phase 2 (devices/network)
          └─▶ Phase 3 (AI interface + refs)
                 └─▶ Phase 4 (attacks + scenarios + scoring)
                        ├─▶ Phase 5 (REST + MCP)
                        └─▶ Phase 6 (observability + docs + benchmarks)
```

Phases 5 and 6 can proceed in parallel once Phase 4 is stable.

---

## Definition of "v1.0"

A v1.0 release is reached when: the eight modules in `MODULES.md` are
implemented behind stable interfaces; the CLI, REST API, and MCP server are at
parity; declarative scenarios run reproducibly with scored results; and the
benchmark suite plus full documentation ship. At that point the platform fulfils
its core thesis purpose: a **standardised, reproducible benchmarking
environment for AI IoT-security methods**.

*End of ROADMAP.md*
