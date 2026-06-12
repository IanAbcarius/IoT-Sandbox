# IoT-SecSandbox

**A modular, plugin-driven sandbox for developing and benchmarking
AI-driven IoT cybersecurity methods.**

IoT-SecSandbox is a simulation-first research platform. It lets you stand up
heterogeneous IoT networks in software, plug in AI security models (federated
learning, reinforcement-learning responders, anomaly detectors, XAI), inject
attacks, enforce Zero-Trust and privacy policies, and measure exactly how well
a given defence performs — reproducibly and safely, without any real hardware.

> Status: **architecture / pre-implementation.** This repository currently
> contains the design blueprint (`docs/ARCHITECTURE.md`, `docs/MODULES.md`,
> `docs/ROADMAP.md`, `docs/RESEARCH_CONTEXT.md`). Code lands per the roadmap.

---

## Why this exists

AI-for-IoT-security research suffers from a lack of **standardised, reproducible
benchmarking environments**. Results are hard to compare because every paper
uses a different ad-hoc setup. IoT-SecSandbox provides a common, declarative,
plugin-based harness so that methods — and the attacks they defend against —
can be defined once and run identically by anyone.

It is built to probe specific research gaps:

- On-device continual learning without full retraining
- Privacy-preserving RL across heterogeneous devices
- Zero-Trust auditing/orchestration in dynamic IoT networks
- Cross-domain federated learning across device types
- Automated consent & data-minimisation enforcement at the device level
- A standard benchmarking environment for AI IoT-security methods

See [`docs/RESEARCH_CONTEXT.md`](docs/RESEARCH_CONTEXT.md) for the full mapping.

---

## Features

- **Fully modular core** — device simulator, network layer, AI modules, attack
  injector, policy engine, and observability are all independently swappable
  plugins.
- **Heterogeneous device simulation** — sensors, actuators, gateways,
  wearables, edge nodes, each with configurable behaviour, declared
  vulnerabilities, and data-sensitivity profiles.
- **Declarative scenarios** — define an entire attack/defence experiment in a
  single YAML/JSON file; the same file reproduces the same run.
- **Standard AI module interface** — hooks for training, inference, policy
  updates, federated rounds, and XAI explanations.
- **Network topology simulation** — star, mesh, hierarchical, hybrid; with
  device lifecycle (join/leave/fail/update), latency, loss, and partitions.
- **Attack injection** — DoS, MITM, replay, data poisoning, adversarial-ML
  inputs, with authoritative ground-truth labels for scoring.
- **Privacy-aware** — simulate health/location/behavioural data; test
  differential privacy, consent enforcement, and data minimisation.
- **Three control planes, one core** — CLI, REST API, and an MCP server that
  lets an AI agent drive experiments programmatically.
- **Observability** — structured JSON event log, real-time metrics, and CSV/JSON
  result export with hook points for external monitoring.

---

## Quickstart (placeholder)

> These steps describe the intended workflow; commands are stubs until the
> corresponding roadmap phases land.

```bash
# 1. Install
uv pip install iot-secsandbox        # or: pipx install iot-secsandbox

# 2. Stand up a sandbox
sandbox up --name demo --seed 1337

# 3. Build a network and add devices
sandbox net build --kind hierarchical --nodes 50
sandbox device add --type health-wearable --count 30
sandbox device add --type temp-sensor --count 20

# 4. Attach an AI defence
sandbox ai attach --name fedavg-coordinator --kind fl --role coordinator
sandbox ai attach --name dp-learner --kind fl --role learner --config dp_epsilon=3.0

# 5. Inject an attack
sandbox attack inject --name model-poisoning --category data_poisoning \
    --start-tick 1000 --params malicious_fraction=0.2

# 6. Run and export
sandbox run --ticks 5000
sandbox results export --format csv --out results/

# --- or do all of the above declaratively ---
sandbox scenario load scenarios/fl-under-poisoning.yaml
sandbox run --scenario fl-under-poisoning --repeats 5
```

---

## CLI command reference (stub)

Commands follow a consistent **verb-noun** pattern. Full reference will live in
`docs/CLI.md`.

| Command | Description |
|---|---|
| `sandbox up` / `sandbox down` | Create / destroy a sandbox run |
| `sandbox status` | Show current run state |
| `sandbox step --ticks N` | Advance the simulation clock |
| `sandbox device add` | Add simulated device(s) |
| `sandbox device list` / `show` / `remove` | Inspect / remove devices |
| `sandbox device fail` | Force a device fault |
| `sandbox net build` | Build a network topology |
| `sandbox net show` / `partition` | Inspect / split the network |
| `sandbox ai attach` / `detach` | Attach / detach an AI module |
| `sandbox ai train` / `explain` | Train a module / get XAI explanation |
| `sandbox attack inject` / `list` / `stop` | Manage attacks |
| `sandbox scenario validate` / `load` | Validate / load a scenario file |
| `sandbox run` | Run an experiment |
| `sandbox experiment show` | Show experiment summary |
| `sandbox results export` | Export results (CSV/JSON) |
| `sandbox policy load` / `audit` | Load policy / read audit log |
| `sandbox metrics` / `logs` | Read metrics / structured event log |

Every command maps 1:1 to a REST endpoint and an MCP tool — see
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) §5–§6.

---

## Documentation

| Doc | Contents |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | System design, data flow, interfaces, API, MCP, stack |
| [`docs/MODULES.md`](docs/MODULES.md) | Per-module design and developer guide |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | Phased implementation plan |
| [`docs/RESEARCH_CONTEXT.md`](docs/RESEARCH_CONTEXT.md) | Mapping to thesis research gaps & methods |

---

## Contributing (stub)

Contributions are welcome — the whole point of the architecture is that new
device types, attacks, AI modules, and policies can be added without touching
the core.

1. **Pick an extension point.** Devices, network topologies, AI modules,
   attacks, policy engines, and observers each have a documented interface in
   `docs/MODULES.md`.
2. **Implement the interface** in your own package.
3. **Register a plugin entry point** (e.g. `secsandbox.devices`,
   `secsandbox.attacks`, `secsandbox.ai`) in your `pyproject.toml`.
4. **Add a scenario** under `scenarios/` that exercises your plugin.
5. **Add tests.** Determinism makes assertions straightforward; please pin a
   seed and include expected metrics.
6. **Open a PR** with a short description of the research use case.

Coding standards, the plugin cookiecutter, and the review checklist will be
documented in `CONTRIBUTING.md` once Phase 1 lands.

### Responsible-use note

IoT-SecSandbox is a **simulation environment for defensive research**. The
attack modules act only on internal simulated targets — the network layer has
no real egress, and the MCP/agent interface cannot address real hosts. Please
keep contributions within that simulation boundary.

---

## License

To be selected (likely permissive, e.g. Apache-2.0 or MIT) before first
public release.
