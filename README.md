# AI-Safety
AI Safety Policy document to limit the internal and external threats against the safety levers. Ensuring the fundamental building blocks of the model architectures are tamper proof to ensure epistemilogical integrity is ensured.

## Contents

| Path | What it is |
|---|---|
| [`eval-engine/`](eval-engine/) | Rust model evaluation engine: risk-tiered safety evaluations, release gates and the policy-as-code release check, with control IDs and evidence records. See its [README](eval-engine/README.md). |
| [`drift-detector/`](drift-detector/) | Rust runtime drift detector: input, output and safety-metric drift for deployed models, with the Part B alert rules, risk-tiered fail-closed monitoring, rollout hold/halt decisions and evidence records. See its [README](drift-detector/README.md). |
## AI Safety Evaluation Toolkit

The [`toolkit/`](toolkit) folder holds the governance framework and four Rust crates that put it into code. One risk tier classification (T0 to T3, mapped onto Low to Critical) drives all four.

| Path | What it is | Binary |
|---|---|---|
| [`toolkit/legislation-governance-controls.md`](toolkit/legislation-governance-controls.md) | Legislation & Governance Control Framework: risk tiers, control catalogue, enforcement strategy, evidence register | |
| [`toolkit/eval-engine`](toolkit/eval-engine) | Pre-deployment evaluation with risk-tiered release gates and the policy-as-code release check | `safety-eval` |
| [`toolkit/drift-detector`](toolkit/drift-detector) | Runtime drift detection (input, output and safety-metric drift) with fail-closed alerting | `drift-detect` |
| [`toolkit/policy-engine`](toolkit/policy-engine) | Safety reinforcement policy engine: turns eval, release and drift signals into escalating runtime controls, with a hash-chained audit log | `safety-policy` |
| [`toolkit/agent-harness`](toolkit/agent-harness) | Runtime guardrail harness for tool-using agents: tool-call interception, injection and exfiltration defences, autonomy budgets, bound human approvals, hash-chained trace, and an adversarial scenario suite | `agent-guard` |

```
safety-eval eval / release-check ─► drift-detect check ─► safety-policy decide ─► agent-guard (in the agent loop) ─► verdict for each tool call
```

Each crate has its own README, a demo under `examples/demo` and end-to-end tests:

```bash
cd toolkit/agent-harness && cargo test   # likewise in eval-engine, drift-detector and policy-engine
```

`drift-detector` depends on `eval-engine`, and `policy-engine` depends on both, and `agent-harness` depends on all three, by relative path, so keep the four crates side by side. Default thresholds that the source documents do not fix are marked in each README for calibration.
