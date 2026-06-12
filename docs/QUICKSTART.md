# Quickstart — run a scored attack/defence experiment in minutes

Everything in IoT-SecSandbox is simulated: devices, networks, attacks,
and defences run inside a deterministic, replayable engine. Nothing
touches real hardware or live networks.

## 1. Install

```bash
git clone <this-repo> && cd IoT-Sandbox
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## 2. Run the example experiment (one command)

A scenario file declares the whole experiment: topology, devices, AI
defenders, policy, and the attack timeline.

```bash
sandbox run --file scenarios/dos-detection.yaml
# {"experiment_id": "exp-0001"}

sandbox experiment show exp-0001
```

You get scored results comparing the attack's ground truth to the
defender's detections — precision, recall, F1, **MTTD** (mean time to
detect), **MTTR** (mean time to respond), and false-positive rate.
Artifacts (JSON + CSV) land in `./results/exp-0001/`.

Re-running the same scenario + seed produces *identical* metrics —
that's the platform's core benchmarking guarantee. Sweep seeds with:

```bash
sandbox run --file scenarios/dos-detection.yaml --seeds 1,2,3
```

## 3. What just happened?

`scenarios/dos-detection.yaml` builds a star network of temperature
sensors and smart actuators, lets an autoencoder IDS learn normal
traffic for 150 ticks, then floods the actuators (`packet-flood`,
40 packets/tick) for 60 ticks. The IDS raises `detection` events; the
strict Zero-Trust policy turns the first detection into a `quarantine`
decision; the network layer enforces it and the remaining flood is
dropped (reported as `mitigated_labels`).

## 4. Drive it interactively

```bash
sandbox up --seed 42
sandbox net build star
sandbox device add temp-sensor --count 3 --config '{"interval": 1}'
sandbox device add smart-actuator
sandbox ai attach autoencoder-ids --config '{"window": 5, "warmup": 100}'
sandbox policy load '{"zta": "strict"}'
sandbox step --ticks 120
sandbox attack inject packet-flood --targets '["smart-actuator"]' --params '{"rate": 40}' --duration 30
sandbox step --ticks 50
sandbox logs --type detection      # what the defender saw
sandbox policy audit               # what the policy decided
sandbox metrics                    # live metric snapshot
sandbox down
```

State persists between CLI invocations in `.secsandbox/`.

## 5. The other control planes

The CLI, REST API, and MCP server are thin adapters over one engine —
the same operations behave identically everywhere.

```bash
# REST (OpenAPI docs at /docs; bearer token, default "dev-token")
uvicorn secsandbox.api.app:app --port 8080
export SECSANDBOX_URL=http://localhost:8080   # CLI becomes a thin client

# MCP (for AI agents, stdio transport)
python -m secsandbox.mcp.server
```

See [`API.md`](API.md), [`MCP.md`](MCP.md), and [`CLI.md`](CLI.md) for
the full references.

## 6. Go further

- Federated learning under attack: `sandbox run --file scenarios/fl-under-poisoning.yaml`
  (DP learners, epsilon accounting, model poisoning at tick 300).
- The benchmark suite under `scenarios/benchmarks/` has canonical
  scenarios with baseline results to compare your methods against
  (`python scripts/run_benchmarks.py`).
- Write your own device/attack/AI plugin: see
  [`../CONTRIBUTING.md`](../CONTRIBUTING.md) and the template under
  `templates/plugin/`.
