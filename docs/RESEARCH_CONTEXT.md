# IoT-SecSandbox — Research Context

This document ties the platform back to the thesis it supports: **AI-based data
protection for IoT systems.** It explains which research gaps IoT-SecSandbox is
designed to probe, which AI methods it can test, and how experiments should be
structured so results are credible and comparable.

The throughline is the thesis's most general gap: **there is no standardised,
reproducible benchmarking environment for AI IoT-security methods.** Every other
contribution below is enabled by first solving that — which is the platform's
reason to exist.

---

## 1. Research themes the platform supports

The thesis spans eight method families. The platform provides a concrete,
swappable home for each:

| Research theme | Where it lives in the platform |
|---|---|
| Federated learning for distributed IoT intrusion detection | AI modules (`kind: fl`), bus privacy boundary, FL data-flow |
| Reinforcement learning for autonomous threat response | AI modules (`kind: rl`), policy enforcement loop |
| Differential privacy + deep-learning anomaly detection | DP wrapper (Opacus) on learners/detectors, epsilon metric |
| Explainable AI for interpretable security decisions | XAI hook (`explain()`), `shap`/`captum` explainers |
| Zero-Trust Architecture enforcement in IoT | Policy & Access Control module, audit log |
| Lightweight cryptography for constrained devices | Device crypto profiles + cost/energy proxy metrics |
| Self-healing / sense-decide-remediate systems | Detection→policy→network enforcement closed loop |
| AI-Blockchain hybrid trust frameworks | Optional simulated-ledger policy/trust module |

---

## 2. Research gaps and how the platform probes each

### Gap A — On-device continual learning without full retraining
**Platform support.** Edge-capable devices (`edge-node`, `gateway`) host a
local model slot. An AI module can implement incremental/online `train()`
invoked per tick or per window, rather than a full retrain. The bus supplies a
non-stationary telemetry stream (concept drift via device data profiles and
injected attacks), which is exactly the setting continual learning must handle.
**Measured by.** Accuracy/F1 over time under drift, forgetting (performance on
earlier distributions), and compute/energy proxy per update vs. full retrain.

### Gap B — Privacy-preserving RL in heterogeneous IoT networks
**Platform support.** Compose an `rl` responder with a DP wrapper, deployed
across heterogeneous device types on a hierarchical topology. The policy layer
turns RL actions (isolate / re-key / throttle / step-up auth) into enforced
network changes.
**Measured by.** Cumulative reward (e.g. damage prevented) vs. **privacy epsilon
spent**; performance gap across device classes (heterogeneity cost).

### Gap C — ZTA auditing & orchestration in dynamic IoT environments
**Platform support.** The Policy module emits an immutable audit log of every
allow/deny/quarantine/step-up decision, under churn (join/leave/fail) and
attack. Alternative orchestrators (rule-based vs. RL-driven ZTA) are swappable
behind `PolicyEngine`.
**Measured by.** Audit completeness/coverage, decision latency, containment
effectiveness (spread of a compromise), false-quarantine rate.

### Gap D — Cross-domain federated learning across device types
**Platform support.** Heterogeneous hierarchical layouts where different
subtrees host different device types and data profiles; FL coordinators
aggregate across these domains. Robust aggregation strategies plug in behind the
`aggregate()` hook.
**Measured by.** Global vs. per-domain accuracy, divergence/heterogeneity
metrics, robustness of aggregation under poisoned domains.

### Gap E — Automated consent & data-minimisation at the device level
**Platform support.** The Policy module exposes `consent_check()` and
`minimise(data, purpose)` applied **at the device boundary** before sensitive
telemetry (health/location/behavioural) is processed or shared.
**Measured by.** Sensitive-data exposure reduction, utility retained after
minimisation (downstream detector accuracy), consent-violation count.

### Gap F — Lack of standardised benchmarking for AI IoT-security methods
**Platform support.** Declarative scenarios + the Experiment Runner + a shared
metric set + a published benchmark suite make any method runnable identically by
anyone. This is the platform's central contribution.
**Measured by.** Reproducibility (identical metrics for identical seed+scenario)
and comparability (same scenario across competing methods).

---

## 3. How experiments should be structured

A credible experiment in IoT-SecSandbox follows a consistent shape so results
can be compared and defended in a thesis.

### 3.1 Define everything declaratively
One scenario file fixes the topology, device population, AI modules, policy,
attack timeline, metrics, and seed. The file *is* the experimental protocol —
attach it as an artifact to any reported result.

### 3.2 Always run a baseline and an ablation
- **Baseline.** Run the scenario with the defence disabled (or a classical
  baseline like `iforest-baseline`) to establish what the attack does
  unopposed.
- **Treatment.** Run with the proposed AI method.
- **Ablation.** Toggle the component under study (e.g. DP on/off, XAI on/off,
  RL vs. rule-based policy) to isolate its contribution.

### 3.3 Repeat across seeds
Use the Experiment Runner's multi-seed sweep. Report mean ± standard deviation,
never a single run. Determinism makes each seed reproducible; variance across
seeds is the honest measure of robustness.

### 3.4 Use ground-truth-based metrics
Because attack plugins emit authoritative labels, score against ground truth:

| Metric | What it tells you |
|---|---|
| Precision / Recall / F1 | Detection quality vs. false alarms |
| MTTD (mean time to detect) | Responsiveness of detection |
| MTTR (mean time to respond) | Speed of autonomous remediation |
| Containment / blast radius | How far a compromise spread |
| Model accuracy / loss | Learning quality (FL/anomaly) |
| Privacy epsilon spent | Privacy cost (DP) |
| Utility-after-minimisation | Privacy/utility trade-off |
| Compute/energy proxy | Feasibility on constrained devices |

### 3.5 Report the trade-off, not just the win
IoT security is multi-objective. The interesting result is usually a **frontier**
— e.g. detection F1 vs. epsilon spent, or reward vs. heterogeneity cost — not a
single headline number. Plot the trade-off across the ablation sweep.

### 3.6 Make it reproducible
Publish: the scenario file(s), the seeds, the plugin versions, and the exported
results (CSV/JSON). Anyone with the platform should reproduce the numbers
exactly.

---

## 4. Worked example: FL intrusion detection under model poisoning

A representative end-to-end study illustrating the structure above.

**Question.** Does differential privacy on federated learners degrade
intrusion-detection quality, and does it help or hurt robustness to model
poisoning?

**Scenario.** `fl-under-poisoning.yaml` — 50-node hierarchical network, 30
health-wearables + 20 temp-sensors, `fedavg-coordinator` + `dp-learner`
(epsilon swept), `model-poisoning` attack starting at tick 1000 with
`malicious_fraction` swept.

**Conditions.**
1. No DP, no poisoning (baseline utility).
2. No DP, poisoning (attack impact).
3. DP (ε ∈ {1, 3, 8}), poisoning (privacy/robustness trade-off).
4. Add robust aggregation as an ablation.

**Seeds.** 10 per condition.

**Metrics.** Detection F1 over time, MTTD/MTTR, global model accuracy, epsilon
spent, fraction of poisoned updates accepted.

**Expected output.** A trade-off plot of detection F1 vs. epsilon under
poisoning, with and without robust aggregation — directly addressing gaps A, D,
and F and producing a defensible, reproducible thesis result.

---

## 5. Mapping summary

```
Thesis goal: AI-based data protection for IoT
        │
        ├── benchmarking gap (F) ──▶ Scenario Engine + Experiment Runner + benchmark suite
        ├── continual learning (A) ─▶ edge device model slots + online train()
        ├── privacy-preserving RL (B) ▶ rl modules + DP wrapper + policy enforcement
        ├── ZTA audit/orchestration (C) ▶ Policy module + audit log under churn
        ├── cross-domain FL (D) ────▶ heterogeneous topologies + aggregate() hook
        └── consent/minimisation (E) ▶ device-boundary consent + minimise()
                                            │
                                   all scored via ground-truth metrics
                                   all reproducible via declarative scenarios
```

The platform's job is not to *be* the contribution, but to make each
contribution **measurable, comparable, and reproducible** — turning a collection
of promising AI security ideas into a defensible experimental thesis.

*End of RESEARCH_CONTEXT.md*
