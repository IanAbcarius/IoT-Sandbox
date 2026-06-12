# IoT-SecSandbox

A modular, plugin-driven **simulation sandbox** for developing and
benchmarking AI-driven IoT cybersecurity methods. Devices, networks,
attacks, and defences all run inside a deterministic, replayable engine
— nothing touches real hardware or live networks, so experiments are
reproducible, safe, and cheap to scale.

```
scenario.yaml ──▶ Scenario Engine ──▶ Kernel + Event Bus
                                        ├─ simulated devices & topology
                                        ├─ attack injector (ground truth)
                                        ├─ AI modules (IDS / FL+DP / XAI)
                                        └─ ZTA policy + observability
                  ◀── scored results: F1 · MTTD · MTTR · accuracy · ε
```

## Highlights

- **Everything is a plugin** — devices, topologies, AI modules, attacks,
  policy engines, and observers register via entry points; scenarios
  reference them by name.
- **One engine, three control planes** — the CLI, REST API, and MCP
  server (for AI agents) are thin adapters over the same engine API,
  with parity verified in CI.
- **Deterministic & replayable** — one root seed governs everything; a
  recorded run replays tick-for-tick.
- **Scored attack/defence loops** — attacks record ground-truth labels
  separately from the defender's view, enabling precision/recall/F1,
  MTTD, and MTTR scoring.
- **Privacy as a testable property** — a bus subscription ACL enforces
  the federated-learning data boundary; DP learners account epsilon;
  consent and data minimisation are enforced at the device boundary.

## Get started

```bash
pip install -e ".[dev]"
sandbox run --file scenarios/dos-detection.yaml
sandbox experiment show exp-0001
```

Full walkthrough: [docs/QUICKSTART.md](docs/QUICKSTART.md).

## Documentation

| Doc | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design, interfaces, data flow |
| [docs/MODULES.md](docs/MODULES.md) | Per-module developer guide |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Phased implementation plan |
| [docs/QUICKSTART.md](docs/QUICKSTART.md) | Run a scored experiment in minutes |
| [docs/CLI.md](docs/CLI.md) · [docs/API.md](docs/API.md) · [docs/MCP.md](docs/MCP.md) | Generated control-plane references |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Plugin authoring workflow + template |

## Benchmarks

`scenarios/benchmarks/` holds canonical scenarios with committed
baseline metrics (`benchmarks/baselines.json`), verified in CI:

```bash
python scripts/run_benchmarks.py
```

## Containment

This is a defensive research testbed. Attack plugins act only on
simulated, sandbox-internal targets; the simulated network has no real
egress; agent-driven control via MCP is limited to registered
simulation plugins.
