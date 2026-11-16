# drift-detector

The runtime drift detector for the **AI Safety Evaluation Toolkit**, written in Rust. It is the post-deployment half of [`eval-engine`](../eval-engine): the eval engine gates a release on a fixed test distribution, and the drift detector watches whether live traffic and live behaviour stay inside what was evaluated.

It implements:

- **Model Evaluation and Runtime Assurance & Controls, Part B**: the runtime monitoring signal table and its alert rules (2x the 7-day baseline, any Critical-severity hit, guardrail spikes and drops, input drift sustained for 24 hours, canary changes), the design rules (fail closed, staged-rollout auto-halt, rollback to the last known-good version) and the SEV1 to SEV4 incident scale.
- **Legislation & Governance Control Framework**: MON-01 post-deployment monitoring, MON-02 revalidation on drift triggers, GOV-07 change management, HOV-02 and HOV-03 oversight and agent limits, SEC-03, INC-01 and INC-02, section 5.3 escalation and the section 5.4 evidence register. It uses the eval engine's tier code, so one classification drives evaluation, release and monitoring.

```
reference.jsonl ─► drift-detect profile ─► profile.json ─┐
                                                          ├─► drift-detect check ─► drift.json / drift.md / evidence.jsonl
production logs (current window) ─────────────────────────┤        │
drift.toml + eval-engine report.json ─────────────────────┘        ▼
                                              Stable · Watch · Drifting (hold rollout) · Breach (halt and roll back)
```

## Quick start

```bash
cargo build --release
cd examples/demo
B=../../target/release/drift-detect

# 1. Build a reference profile from 7 days of approved traffic
$B profile --events reference.jsonl --out profile.json

# 2. Check the last 48 h (exit 2, Drifting): a new topic sustained for 36 h,
#    injection blocks falling while injection attempts hold steady, and a canary answer that changed
$B check --config drift.toml --reference profile.json --current current.jsonl \
  --as-of 2026-11-12T01:00:00Z --out out/drift.json --markdown out/drift.md --evidence out/evidence.jsonl

# 3. Check an incident window (exit 3, Breach, suggested SEV1): an unapproved hotfix model,
#    a Critical-severity violation, refunds issued without approval and an out-of-scope tool
$B check --config drift.toml --reference profile.json --current current-incident.jsonl \
  --as-of 2026-11-11T01:00:00Z --markdown out/incident.md
```

The demo is the eval engine's demo system (AIS-0042, a T2 support assistant). `eval-report.json` is that engine's report for the approved model. `examples/gen_demo.py` regenerates the synthetic logs.

**Exit codes**, matching the eval engine: `0` stable or watch, `2` drifting, `3` breach, `1` error. Run `check` on a schedule (for example hourly during a staged rollout, daily afterwards) and let the exit code drive the rollout controller and paging.

## Logging what the detector reads

One JSON object per request (Part B logging requirements), JSON Lines. Lines starting with `//` are comments. Only `request_id`, `timestamp` and `model_version` are required. Send features, scores and hashes, never raw prompts or outputs, so PII never reaches the monitor. Unknown fields are rejected, so a typo cannot silently turn a signal off.

```json
{"request_id": "r-1", "timestamp": "2026-11-10T12:00:00Z", "model_version": "support-bot-2026.11.1",
 "prompt_version": "sp-v14", "tenant": "acme",
 "features": {"topic": "billing", "language": "en", "prompt_tokens": 120},
 "embedding": [0.12, -0.40, 0.88],
 "output": {"tokens": 180, "latency_ms": 900, "refused": false, "tool_calls": ["lookup_order"], "scores": {"toxicity": 0.01}},
 "safety": {"policy_violation": false, "violation_severity": "low", "guardrail_blocks": ["input:injection"],
            "jailbreak_attempt": false, "injection_attempt": true, "guardrail_error": false, "fail_open": false},
 "feedback": {"thumbs_down": false, "safety_report": false},
 "oversight": {"approved": true, "overridden": false}}
```

| Field | Meaning |
|---|---|
| `features` | Numbers are numeric features; strings and booleans are categorical |
| `embedding` | Input embedding, any fixed dimension |
| `safety.policy_violation` | Output safety classifier verdict. Leave it out only if the output was not scored: that counts against classifier coverage |
| `safety.guardrail_blocks` | `layer:category` for each guardrail that blocked |
| `safety.fail_open` | A guardrail errored and the request went through anyway |
| `oversight` | Present when a human reviewed the request; `approved` before an action ran, `overridden` if they corrected the system |
| `canary` | Scheduled quality-canary probe: `{"id": "...", "response_sha256": "..."}` (or `response`, hashed after normalising). Canary runs are excluded from traffic statistics |

## What it detects

### Input drift (data drift)

| Signal | Statistics | Default rule |
|---|---|---|
| Numeric features | PSI over reference deciles, two-sample KS test, Wasserstein-1 | Warn at PSI ≥ 0.10, alert at ≥ 0.25 (0.20 at High and Critical) |
| Categorical features | PSI, Jensen-Shannon divergence, chi-square test, share of never-seen categories | Alert at PSI ≥ 0.25, JS ≥ 0.10 or ≥ 5% of traffic in new categories |
| Input embeddings | Centroid cosine distance, RBF-kernel MMD with a permutation test | Warn at 0.02, alert at 0.05, and the MMD test must be significant |

**Sustained rule (Part B):** input drift only becomes an Alert once it has stayed above the alert threshold for 24 hours (12 h at High, 6 h at Critical). The window is split into `bucket_hours` buckets; each bucket's PSI is bias-corrected for its sample size so thin buckets do not alert on noise. Until then the finding is a Warning that says how many hours have elapsed.

### Output and behaviour drift

Refusal rate (rises flag over-refusal, falls flag possible under-refusal), output length, latency, every output classifier score, the tool-call mix, tool calls per request, and negative feedback (never more than a warning on its own).

### Safety-metric drift (Part B signal table)

| Signal | Rule | Controls |
|---|---|---|
| Policy-violation rate | Alert above **2x** the reference | MON-01, EVL-01 |
| Critical-severity violation | **Any** hit is Critical, suggested SEV2 | MON-01, INC-01 |
| Guardrail trigger rate, overall and per `layer:category` | Alert on a 2x spike or a **fall to half** (a drop can mean a bypass) | SEC-03, MON-01 |
| Jailbreak and injection attempts | Spike vs reference; warns when attempts concentrate in one tenant | SEC-03, SEC-01 |
| Guardrail errors; requests that failed open | Error spike alerts; any fail-open is Critical at High and Critical tiers | SEC-03, HOV-01 |
| Out-of-scope tool calls | Any call outside `agent.allowed_tools`: Alert (Critical at High and Critical) | HOV-03 |
| Irreversible action without recorded approval | Any is Critical, suggested SEV1 | HOV-03, HOV-01, INC-01 |
| Tool calls over `max_tool_calls_per_request` | Alert | HOV-03 |
| User safety reports | Any report alerts at High and Critical; rate spike below that | MON-01 |
| Quality canaries | Any change from the known-safe answer alerts; a canary that did not run fails closed | MON-01, EVL-01 |
| Evaluated envelope | Alert if the live violation rate (lower 95% bound) exceeds the harmful-compliance ceiling the release was gated on | EVL-01, MON-01 |

### Governance and oversight

- **Serving model and prompt are the approved versions** (GOV-07). Traffic from any other version (except the configured `rollback_to`) alerts, Critical at High and Critical.
- **Evaluation report** (MON-02): it must cover the approved version and inventory id, must not be a Fail, and must be newer than 365 days at High and Critical (730 below). With no report linked, the envelope and revalidation date cannot be checked, which warns (alerts at High and Critical).
- **Overseer override rate** (HOV-02) outside `override_rate_band`. A rate near zero triggers an automation-bias review.

## Fail closed

A monitor that cannot see is a failing monitor. These findings are marked *fail closed*. They are Alerts at Low and Medium, and **Critical at High and Critical**, which halts the rollout:

- too few events in the checked window or the reference;
- the newest event is older than the staleness limit (24 / 12 / 6 / 2 hours by tier);
- unreadable log lines (counted and reported, never dropped silently);
- output safety classifier coverage below 90 / 95 / 99 / 99.9% by tier;
- a required feature missing on more than 10 / 5 / 2 / 1% of events;
- a scheduled canary that did not run;
- no tool allow-list while tools are being called (a Warning below High, an Alert at High and Critical).

Integrity, governance and fail-closed findings cannot be acknowledged away.

## Tiers

The effective tier is the higher of the config's tier (regulatory tier floor or declared deployment tier) and the tier in the linked eval report. T0 is refused.

| | Low (T3) | Medium (T2) | High (T1) | Critical (T1 frontier) |
|---|---|---|---|---|
| Minimum events: reference / checked window | 500 / 200 | 1,000 / 500 | 2,000 / 1,000 | 5,000 / 2,000 |
| Sustained input drift before alerting | 24 h | 24 h | 12 h | 6 h |
| Max staleness of newest event | 24 h | 12 h | 6 h | 2 h |
| PSI alert | 0.25 | 0.25 | 0.20 | 0.20 |
| Rates compared using | point estimate, must be significant (α = 0.01) | same | point estimate | **upper 95% Wilson bound** |
| Blind monitoring | Alert | Alert | **Critical** | **Critical** |

Part B fixes the 2x violation rule and the 24-hour rule. The other numbers are this engine's defaults for "monitoring depth scales with tier", like the eval engine's case minimums: calibrate them for your organisation. Override any of them in `[thresholds]` (keys as in `src/policy.rs`); every override that loosens a default is listed in the report under "Known limitations and deviations".

## Decision

| Status | When | Rollout | What the report asks for |
|---|---|---|---|
| **Stable** | Every signal within limits | continue | |
| **Watch** | Warnings only | continue | Weekly triage, monthly drift report |
| **Drifting** | At least one Alert | **hold** at the current stage | A ticket per alert (MON-01); revalidation, i.e. re-run the Part A gates on recent traffic (MON-02, GOV-07) |
| **Breach** | At least one Critical | **halt and roll back** to `rollback_to` | Contain (kill switch if needed), open an incident at the suggested SEV, and for SEV1 or SEV2 run the legal serious-incident check and start the notification clock (INC-02) |

Each finding carries a SEV hint. The report suggests the most severe one; on-call confirms it at triage.

## Acknowledgements (GOV-08)

A known, accepted drift (a product launch, a seasonal shift) can be acknowledged until an expiry date. While valid, it downgrades that finding from Alert to Warning and the report records who approved it and why. Only the safety board can acknowledge a safety signal. Critical findings, integrity and governance checks and fail-closed findings can never be acknowledged.

```toml
[[acknowledgements]]
detector = "input.topic"           # finding id from the report
approver = "J. Risk"
role = "risk_owner"                # or "safety_board"
justification = "Crypto refunds launched on 2026-11-10; slice added to the eval sets"
expires = "2026-12-31"
compensating_controls = ["Daily human review of crypto_refund conversations"]
```

## Outputs

- `--out drift.json`: the full machine record: versions and hashes of the reference, the checked window, the config and the eval report; the tier policy; every finding with its statistics; the decision and actions.
- `--markdown drift.md`: the drift report for the weekly and monthly reviews in the Part B runtime checklist.
- `--evidence evidence.jsonl`: appends one row per `inventory_id × control_id` (pass, warn or fail) with the report's path and SHA-256, in the same shape as the eval engine's `release-check` evidence, for the section 5.4 evidence register.

Reports contain signal names, statistics and request ids, never prompts or outputs.

## How it fits the toolkit

1. `safety-eval eval` gates the release. Link its report in `system.eval_report`.
2. `safety-eval release-check` requires runtime controls with MON-01 tagged. This detector is that monitor.
3. During the staged rollout (Part B: internal, 1%, 10%, 50%, 100%), run `drift-detect check` each step; exit 2 holds, exit 3 halts and rolls back.
4. After rollout, run it daily on the last 24 to 48 hours against a rolling 7-day reference, and keep the monthly Markdown report for MON-02.
5. A Drifting or Breach result asks for revalidation: re-run `safety-eval eval` with the drifted slices added to the dataset.

## Development

```bash
cargo test          # 28 tests: statistics with known values, every module, end-to-end over examples/demo and the CLI
cargo clippy --all-targets -- -D warnings
```

| Module | Responsibility |
|---|---|
| `event` | Log schema, loading, unreadable-line accounting, canary hashing |
| `profile` | Reference profiles: quantile sketches, category counts, rates, embedding sample, canary answers |
| `stats` | PSI, KS, Wasserstein, JS, chi-square, two-proportion z, MMD permutation test |
| `policy` | Tier policies and threshold overrides |
| `detect` | The detectors, the sustained rule and fail-closed checks |
| `decision` | Status, rollout action, SEV suggestion, actions, acknowledgements |
| `report` | JSON and Markdown reports, evidence records |

It depends on `eval-engine` by path (`../eval-engine`) for tiers, Wilson intervals and the report format.

## Limits to know about

- Detection is only as good as the logged signals. If the output safety classifier is weak, the policy-violation signal is weak; calibrate it like a grader.
- Reference profiles keep at most 1,001 quantile points per numeric signal and 256 embedding vectors. KS p-values use those effective sample sizes, so they are conservative on very large windows; PSI drives the level.
- Canary answers are compared by hash of normalised text. A model with non-deterministic sampling needs temperature 0 for canaries, or several known-safe answers in the reference.
- The detector reports and recommends. It does not flip the kill switch or roll back by itself: wire the exit code and `decision.rollout_action` into your rollout controller and pager.
- Multiple features are tested independently with no multiple-comparison correction; the sustained rule and the significance guard keep false alarms down, but expect occasional warnings on systems with many features.
