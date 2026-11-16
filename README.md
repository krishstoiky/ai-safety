# AI-Safety
AI Safety Policy document to limit the internal and external threats against the safety levers. Ensuring the fundamental building blocks of the model architectures are tamper proof to ensure epistemilogical integrity is ensured.

## Contents

| Path | What it is |
|---|---|
| [`eval-engine/`](eval-engine/) | Rust model evaluation engine: risk-tiered safety evaluations, release gates and the policy-as-code release check, with control IDs and evidence records. See its [README](eval-engine/README.md). |
| [`drift-detector/`](drift-detector/) | Rust runtime drift detector: input, output and safety-metric drift for deployed models, with the Part B alert rules, risk-tiered fail-closed monitoring, rollout hold/halt decisions and evidence records. See its [README](drift-detector/README.md). |
