# Contributing to IoT-SecSandbox

## Development setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q                      # full suite, includes the benchmark goldens
```

Re-generate the reference docs whenever you change the CLI, REST API,
or MCP tools (docs are part of every feature PR):

```bash
python scripts/gen_docs.py
```

Refresh benchmark baselines only when a behaviour change is intended:

```bash
python scripts/run_benchmarks.py --update
```

## The plugin authoring workflow

Everything extends the same way — implement a small interface, register
an entry point, reference the plugin by name from a scenario. No core
edits required. A ready-to-copy package skeleton lives in
[`templates/plugin/`](templates/plugin/).

| You want to add | Implement | Entry-point group |
|---|---|---|
| a device type | `secsandbox.devices.base.DevicePlugin` | `secsandbox.devices` |
| a topology generator | `secsandbox.network.base.NetworkTopology` | `secsandbox.topologies` |
| an AI method | `secsandbox.ai.base.AIModule` | `secsandbox.ai` |
| an attack | `secsandbox.attacks.base.AttackPlugin` | `secsandbox.attacks` |
| a policy engine | `secsandbox.policy.base.PolicyEngine` | `secsandbox.policy` |
| a result sink | `secsandbox.observe.base.Observer` | `secsandbox.observers` |

Steps:

1. **Implement the interface.** Only the subset your plugin needs —
   e.g. an anomaly detector implements `subscribe()`/`on_event()`; an
   FL learner adds the federated hooks. Devices declare `VulnSpec`s and
   a `DataProfile`; attacks declare `requires_vuln`, the device
   vulnerability they exercise (the injector enforces the pairing), and
   must record ground truth via `ctx.label(...)`.
2. **Register the entry point** in your package's `pyproject.toml`:

   ```toml
   [project.entry-points."secsandbox.devices"]
   my-camera = "my_pkg.devices:SmartCamera"
   ```

3. **Install and reference it.** `pip install -e .` makes the kernel
   discover it at startup; scenarios then use `type: my-camera`.

Rules that keep the platform sound:

- **Determinism.** Use only the RNG handed to you in the context
  (`ctx.rng`), never `random` or `numpy.random` globals. Same seed must
  mean same run.
- **Bus only.** Plugins communicate exclusively through published
  events; never import another module's implementation.
- **Containment.** Attack plugins act only on simulated, sandbox-
  internal targets. No real network I/O from any plugin.
- **Picklability.** Engine state is pickled by the CLI between
  invocations: no lambdas/closures/open files in long-lived state
  (bound methods and `functools.partial` are fine).

## Testing expectations

- Unit tests for the plugin's behaviour, plus a determinism test
  (run twice with one seed, compare emitted events).
- For attacks: a test that the effect is visible on the bus and that
  `ground_truth()` labels are emitted.
- Run `pytest -q` before submitting; CI runs the same suite plus the
  benchmark goldens.

## Commit conventions

Conventional commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`).
Doc updates accompany the change that makes them necessary.
