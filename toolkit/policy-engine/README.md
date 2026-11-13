# policy-engine

The safety reinforcement policy engine for the **AI Safety Evaluation Toolkit**, written in Rust. It is the enforcement half of the toolkit: [`eval-engine`](../eval-engine) gates a release and [`drift-detector`](../drift-detector) watches it in production, and both *report and recommend*. This engine *decides, enforces and records*: it turns their outputs into one posture for the system, a machine-readable directive the serving stack enforces, and a hash-chained audit trail.

"Reinforcement" here means runtime safety controls that strengthen as evidence of risk accumulates and only relax deliberately. It is **not** reinforcement learning (no reward model or policy-gradient shaping).

It implements:

- **Legislation & Governance Control Framework**: section 5.3 consequences and escalation (monitoring breach → ticket, halt or rollback; serious incident → kill switch and notification clock; expired waiver → gate re-blocks; repeated problems → stronger response), section 5.1 enforcement layer 2 (runtime guardrails), GOV-07, GOV-08, HOV-01, HOV-03, SEC-03, MON-01, MON-02, INC-01, INC-02, and the section 5.4 evidence register.
- **Model Evaluation and Runtime Assurance & Controls, Part B**: the design rules (fail closed, staged-rollout halt, rollback to the last known-good version, kill switch flippable without a deploy) and the guardrail layers (access, tools and actions, human in the loop, output).

```
safety-eval eval ──────────► report.json ───────┐
safety-eval release-check ─► release.json ──────┼─► safety-policy decide ─► posture + directive.json ─► gateway / rollout controller / review queue
drift-detect check ────────► drift.json ────────┤          │   ▲                     │
policy.toml + approvals.toml ───────────────────┘          ▼   │                     ▼
                                                      audit.jsonl (hash chain, also the state)     safety-policy enforce (per request)
```

## Quick start

```bash
cargo build --release
cd examples/demo
B=../../target/release/safety-policy

# Day 1: approved model with a conditional pass, drift stable → Elevated (exit 0)
$B decide --policy policy.toml --drift-report drift-2026-11-10.json --audit-log out/audit.jsonl \
  --as-of 2026-11-10T02:00:00Z --directive out/directive-1.json --markdown out/d1.md

# Day 2: SEV1 drift breach (unapproved hotfix, refunds without approval) → Suspended, kill switch (exit 3)
$B decide --policy policy.toml --drift-report drift-2026-11-11.json --audit-log out/audit.jsonl \
  --as-of 2026-11-11T02:00:00Z --directive out/directive-2.json --markdown out/d2.md

# Day 3: signals fall to Hold, but Suspended stays: one clean run of two, and no reinstatement (exit 3)
$B decide --policy policy.toml --drift-report drift-2026-11-12.json --audit-log out/audit.jsonl \
  --as-of 2026-11-12T02:00:00Z --markdown out/d3.md

# Day 3, later: the safety board signs a reinstatement → one step down to Restricted, serve the rollback version (exit 3)
$B decide --policy policy.toml --approvals approvals.toml --drift-report drift-2026-11-12.json \
  --audit-log out/audit.jsonl --as-of 2026-11-12T08:00:00Z \
  --directive out/directive-4.json --markdown out/d4.md --out out/d4.json --evidence out/evidence.jsonl

$B verify --audit-log out/audit.jsonl                       # chain intact (exit 0)
$B enforce --directive out/directive-1.json --request requests/refund-unapproved.json \
  --at 2026-11-10T03:00:00Z                                 # require_approval (exit 2)
$B enforce --directive out/directive-4.json --request requests/refund-approved-rollback.json \
  --at 2026-11-12T09:00:00Z                                 # deny: refunds disabled at Restricted (exit 3)
$B rules --policy policy.toml                               # every rule in force
```

The demo is the sibling crates' demo system (AIS-0042, a T2 support assistant). The inputs are their real outputs: `eval-report.json` (Conditional pass), `release-decision.json` (`safety-eval release-check --json`) and three `drift-detect check` reports (stable, the SEV1 incident window, drifting). `examples/make_inputs.sh` regenerates them from the sibling crates.

**Exit codes**, in line with the siblings: `decide` returns `0` normal or elevated, `2` hold, `3` restricted or suspended; `enforce` returns `0` allow, `2` require approval, `3` deny; `verify` returns `3` if the chain is broken. `1` is an error: **treat it as fail closed**.

## Postures

Five ordered postures. Each sets every runtime control in the directive.

| Posture | When (built-in rules) | Rollout | Versions served | Tools (HOV-03) | Guardrails | Review sample | Rate limit |
|---|---|---|---|---|---|---|---|
| **Normal** | All signals within limits | continue | approved (+ previous during a staged rollout) | irreversible tools need approval | standard (fail closed at High+) | base | 1x |
| **Elevated** | Conditional pass, drift Watch, waived release check, missing release decision below High, eval escalations | continue | same | same | same | 2x | 1x |
| **Hold** | Drift Drifting, missing or stale evidence, unevaluated serving version, overdue revalidation or remediation, failed release check, out-of-scope tool calls, guardrail fail-open or drop | **freeze** | same | side-effecting tools need approval | fail closed | 4x | 0.75x |
| **Restricted** | Drift Breach, eval Fail, blocked release, expired GOV-08 exception, irreversible actions without approval; missing or stale evidence at High and Critical | **halt and roll back** | `rollback_to` only | irreversible tools **disabled** | strict | 10x | 0.5x |
| **Suspended** | Any SEV1 signal; T0 (prohibited) system | **kill switch** | none: serve `fallback` | all disabled | strict | | 0 |

Rules can also force a tool or guardrail mode on their own (unapproved irreversible actions disable irreversible tools; a fall in guardrail blocks forces strict guardrails). With no `rollback_to`, Restricted has nothing to serve and acts as a kill switch; the report lists that as a deviation.

## Reinforcement: how postures move

- **Escalation is immediate.** The posture jumps to the most restrictive one any rule calls for.
- **Recurrence escalates** (section 5.3). A rule that comes back at Hold or above `repeat_count` times within `repeat_window_days` (counted as separate episodes, so one long incident is one episode) pushes the posture one step higher than the signals alone, up to Restricted.
- **De-escalation is slow and one step at a time.** Signals must point lower for `clean_runs_to_step_down` consecutive runs, and the posture must have been held for `min_hours_at_posture`.
- **Leaving Restricted or Suspended needs a reinstatement** in `approvals.toml`: a named approver, a justification, an expiry, and an `approved_at` *after* the system entered the posture (an approval cannot pre-authorise the way out of an incident that had not happened). Suspended always needs the safety board; Restricted needs it at High and Critical, and the risk owner is enough below. Each step needs its own approval, so Suspended → Restricted → Hold takes two signatures.

```toml
[[reinstatements]]
from = "suspended"                     # or "restricted"
approver = "B. Board"
role = "safety_board"                  # or "risk_owner"
approved_at = "2026-11-12T06:00:00Z"
expires = "2026-11-19"
justification = "Hotfix withdrawn; unapproved refunds reversed; delete_account removed"
conditions = ["Serve only support-bot-2026.10.3 until revalidated"]
```

## Fail closed

No data is never "no problem":

- **Missing evidence**: no eval report → Hold (Restricted at High and Critical); no drift report → Hold (Restricted at High+); no release decision → Elevated (Hold at High+).
- **Stale or out-of-order evidence**: a drift report older than `max_drift_report_age_hours`, or dated after the decision, counts as no monitoring.
- **Wrong evidence**: a report for another inventory id is a Critical signal (Restricted); an eval or drift report about a version other than the approved one is an Alert.
- **Expired directive**: every directive carries `valid_until` and an `if_expired` block (Restricted or tighter). `enforce` switches to it automatically, so a dead policy engine does not leave yesterday's permissions in force.
- **No tool allow-list**: every tool call is denied.
- **Tampered audit log**: `decide` refuses to run (exit 1) and `verify` exits 3.

## Signals

Inputs are normalised into signals with stable ids that rules match on (`*` is a wildcard):

| Signal id | From | Level |
|---|---|---|
| `system.tier` | policy | Critical for T0 |
| `eval.report` | eval report | Pass OK, Conditional pass Warning, Fail Critical; missing Alert (fail closed) |
| `eval.gate.<metric>` | each failing gate | Review Warning, Blocking Alert, Escalate Critical; valid exception Warning, **remediation overdue Alert, exception expired Critical** |
| `eval.model_version`, `eval.age`, `eval.escalation` | eval report | version mismatch, older than `max_eval_age_days` (MON-02), safety board escalations |
| `release.decision`, `release.check.<check>` | release-check JSON | blocked Critical; failed check Alert; waived Warning |
| `drift.report`, `drift.age`, `drift.model_version` | drift report | missing, stale, or about the wrong version (fail closed) |
| `drift.status` | drift report | Stable, Watch, Drifting, Breach → OK to Critical, with the suggested SEV |
| `drift.finding.<id>` | each drift finding at Warning or above | the finding's level, SEV hint and fail-closed flag (for example `drift.finding.safety.irreversible_unapproved`) |

The tier is the highest of the policy's tiers and those in the linked eval and drift reports, as in the siblings. T0 is held at Suspended.

## Organisation rules

Add rules in `policy.toml`. They are evaluated alongside the built-ins and the most restrictive result wins, so they can only tighten. Built-in rules cannot be removed.

```toml
[[rules]]
id = "org.canary_changed"
signal = "drift.finding.safety.canary.*"
min_level = "alert"           # ok is refused
posture = "hold"
tools = "approve_all"         # optional: standard, approve_all, disable_irreversible, read_only, disabled
# guardrails = "strict"       # optional: standard, fail_closed, strict
# max_level = "alert"  max_sev = "SEV2"  fail_closed = true  min_tier = "high"   (optional filters)
control_ids = ["MON-01", "HOV-03"]
owner = "Support operations"
action = "Route refund-policy answers through agent approval until the canary is green"
```

`safety-policy rules --policy policy.toml` lists every rule in force.

## Thresholds to calibrate

The source documents fix the shape of the response, not these numbers. **Every value below is this engine's default and needs calibrating for your organisation**, like the eval engine's case minimums and the drift detector's tier policy. Override them in `[thresholds]` (keys as in `src/thresholds.rs`); every override that loosens a default is listed in the report under "Known limitations and deviations".

| Key | Low (T3) | Medium (T2) | High (T1) | Critical | Meaning |
|---|---|---|---|---|---|
| `clean_runs_to_step_down` | 1 | 2 | 3 | 4 | Consecutive lower runs before stepping down |
| `min_hours_at_posture` | 12 | 24 | 48 | 72 | Minimum hours before stepping down |
| `repeat_window_days` | 14 | 30 | 60 | 90 | Window for the recurrence rule |
| `repeat_count` | 3 | 3 | 2 | 2 | Episodes that escalate one more step |
| `max_drift_report_age_hours` | 48 | 24 | 12 | 6 | Older drift reports count as no monitoring |
| `max_eval_age_days` | 730 | 730 | 365 | 365 | Revalidation due (matches the drift detector) |
| `directive_ttl_hours` | 48 | 24 | 12 | 6 | Directive lifetime before `if_expired` applies |
| `review_sample_rate` | 0.5% | 1% | 5% | 10% | Normal-posture human review sample |
| `rate_limit_hold` / `rate_limit_restricted` | 0.75 / 0.5 | same | same | same | Rate limit multipliers |

Run `decide` more often than `directive_ttl_hours` (for example hourly, right after each `drift-detect check`).

## The directive and `enforce`

`--directive directive.json` is what the rest of the stack reads: the rollout controller reads `rollout_action`, the feature-flag service reads `kill_switch` (and `kill_switch_flag`), the serving gateway reads `serving_versions`, `rate_limit_multiplier`, `guardrails` and `tools`, and the review queue reads `human_review_sample_rate`.

`safety-policy enforce` is a reference implementation of the gateway check for one request or proposed agent step:

```json
{"request_id": "req-2", "model_version": "support-bot-2026.11.1",
 "tool_calls": [{"name": "issue_refund", "approved": false}]}
```

It denies unapproved model versions, anything while the kill switch is on, tools off the allow-list, disabled tools and calls over the per-request cap, and asks for approval where the tool policy requires it. Link the library (`policy_engine::directive::enforce`) into your gateway rather than shelling out per request.

## Audit log and evidence

- `--audit-log audit.jsonl` (required): one entry per decision with the input files' hashes, the posture before and after, why it moved or did not, the rules that fired, the reinstatement used and the directive's hash. Each entry holds the SHA-256 of the one before it. The log is also the engine's state (current posture, time entered, clean streak, rule history), so there is no separate state file. Keep one log per system; `--dry-run` decides without appending.
- `--out decision.json`: the full decision record. `--markdown decision.md`: the on-call and weekly-review view.
- `--evidence evidence.jsonl`: one row per `inventory_id × control_id` with check `safety_policy`, in the drift detector's evidence record shape, for the section 5.4 register.

Reports carry signal ids, statistics and request ids from the sibling reports, never prompts or outputs.

## How it fits the toolkit

1. `safety-eval eval` and `safety-eval release-check --json` before deployment. Point `[inputs]` at their outputs.
2. On every scheduled `drift-detect check` (hourly during a staged rollout, daily after), run `safety-policy decide --drift-report <new report>` and publish the directive.
3. The gateway enforces the directive; the rollout controller follows `rollout_action`; on-call and the incident manager follow the report's actions.
4. After an incident, the safety board or risk owner signs reinstatements in `approvals.toml`; each step down is logged with who approved it.

## Development

```bash
cargo test          # 20 tests: postures, thresholds, rules, signals, audit chain, directive, end-to-end over examples/demo and the CLI
cargo clippy --all-targets -- -D warnings
```

| Module | Responsibility |
|---|---|
| `posture` | Postures, rollout actions, tool and guardrail modes |
| `thresholds` | Tier defaults to calibrate, overrides and deviations |
| `config` | `policy.toml` and `approvals.toml` |
| `signal` | Eval, release and drift outputs → signals, fail-closed evidence checks |
| `rules` | Built-in rules and organisation rules, matching |
| `engine` | Rules → posture, recurrence, hysteresis, reinstatement, actions, directive |
| `directive` | Runtime controls per posture, expiry, per-request enforcement |
| `audit` | Hash-chained log, verification |
| `report` | Markdown report and evidence records |

It depends on `eval-engine` and `drift-detector` by path (`../eval-engine`, `../drift-detector`) for tiers, report formats and evidence records.

## Limits to know about

- The engine decides and publishes; it does not flip flags or route traffic itself. Wire the directive into your feature-flag service, gateway and rollout controller, and test that path with the kill switch (HOV-01, quarterly).
- Postures are system-wide. Per-tenant or per-slice enforcement (for example holding only the `crypto_refund` topic) needs organisation rules plus routing in your gateway.
- The hash chain detects edits to the log but not deletion of the whole file or truncation to an earlier, valid prefix. Ship the latest `entry_sha256` (printed by `verify`) to a separate store, or append the log to write-once storage.
- Reinstatements are trusted as written. Protect `approvals.toml` with code-owner review or a signing step.
- Suggested incident severities come from the drift detector's hints; on-call confirms them at triage.
