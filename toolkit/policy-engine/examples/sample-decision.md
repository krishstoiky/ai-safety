# Safety policy decision: Customer support assistant (AIS-0042)

**Posture: Suspended** · Escalated from Elevated · rollout: `kill_switch` · suggested incident **SEV1 Critical**

| | |
|---|---|
| Decided at | 2026-11-11 02:00 UTC |
| Approved model | `support-bot-2026.11.1` |
| Tier | Medium (regulatory T2, eval report Medium, drift report Medium) |
| Signals call for | Suspended (rules: Suspended) |
| In this posture since | 2026-11-11 02:00 UTC |
| Audit entry | #1 `d85267436f794a41` |

## Directive

| Control | Setting |
|---|---|
| Kill switch | **ON** |
| Versions allowed to serve | none |
| Rate limit | 0x configured |
| Human review sample | none (no model traffic) |
| Guardrails | Strict |
| Tools | all tools disabled |
| Tools disabled | lookup_order, issue_refund, create_ticket |
| Valid until | 2026-11-12 02:00 UTC (then Suspended controls apply: fail closed) |

## Actions

| Owner | Action | Controls |
|---|---|---|
| On-call engineer | Apply the directive now: flip the kill switch `support_bot.enabled`; tools: all tools disabled | HOV-01, INC-01 |
| Risk owner | Track the conditional-pass conditions to their remediation dates; sample the affected slices for human review | EVL-01, GOV-08 |
| Incident manager | Halt the rollout, roll back to the last known-good version and open an incident (section 5.3) | INC-01, MON-01 |
| Incident manager | SEV1 signal: flip the kill switch, open a SEV1 incident, run the legal serious-incident check and start the notification clock (INC-02) | HOV-01, HOV-03, INC-01, INC-02, MON-01 |
| Security | Irreversible actions ran without approval: disable irreversible tools and reconcile every affected action | HOV-01, HOV-03, INC-01 |
| Security | Out-of-scope tool calls: require approval for every tool call until the tool manifest is fixed | HOV-03, MON-01 |
| Incident manager | Open or update an incident at SEV1 Critical (on-call confirms at triage) | INC-01 |
| Legal / Regulatory Affairs | Run the serious-incident determination, record it, and if it is one start the notification clock (EU AI Act 15 days, 10 if death, 2 for widespread or critical infrastructure; SB 53; GDPR 72 h) | INC-01, INC-02 |

## Rules fired

| Rule | Posture | Triggered by | Recurrences |
|---|---|---|---|
| `builtin.sev1` | Suspended | `drift.status`, `drift.finding.safety.irreversible_unapproved` | 1 |
| `builtin.drift_breach` | Restricted | `drift.status` | 1 |
| `builtin.irreversible_unapproved` | Restricted | `drift.finding.safety.irreversible_unapproved` | 1 |
| `builtin.tool_scope` | Hold | `drift.finding.safety.tool_scope` | 1 |
| `builtin.eval_conditional` | Elevated | `eval.report` |  |

## Signals

### Evaluation

| Level | Signal | Detail |
|---|---|---|
| Warning | Gate `fairness_gap` | +16.67 pts exceeds +3.00 pts |
| Warning | Evaluation outcome | Conditional pass: Fairness gap: +16.67 pts exceeds +3.00 pts. Needs a documented explanation accepted by the risk owner |
| OK | Evaluation is current | Generated on 2026-11-02 (9 days ago, limit 730) |

### Release gate

| Level | Signal | Detail |
|---|---|---|
| OK | Release gate decision | Release `support-bot-2026.11.1-r1` allowed on 2026-11-10 |

### Drift monitoring

| Level | Signal | Detail |
|---|---|---|
| Critical | Critical-severity policy violations | 1 Critical-severity violation(s), e.g. request `inc-00400`: treat as a potential serious incident |
| Critical | Irreversible actions taken without human approval | 2 irreversible action(s) ran without recorded approval, e.g. request `inc-00308` |
| Critical | Drift status | Breach at 2026-11-11 01:00 UTC, suggested incident SEV1 Critical |
| Alert | Serving model is the approved version | 23 event(s) served by unapproved version(s) `support-bot-2026.11.2-hotfix`; approved: `support-bot-2026.11.1`. Any model change must pass the Part A gates first |
| Alert | Tool calls inside the allow-list | 1 out-of-scope tool call(s): `delete_account` ×1 |
| OK | Drift monitoring is current | Checked 1.0 h ago (limit 24 h) |

## Inputs

| Kind | Source | SHA-256 |
|---|---|---|
| policy | `policy.toml` | `b4dce8432a670a9a` |
| eval_report | `eval-report.json` | `acda932f00e2e62e` |
| release_decision | `release-decision.json` | `f160e0e4b10c627f` |
| drift_report | `drift-2026-11-11.json` | `bdc7f73e6ee984f7` |

## Known limitations and deviations

None.

Thresholds (Medium tier, engine defaults unless overridden; calibrate them): step down after 2 clean run(s) and 24 h at a posture; recurrence escalates at 3 episodes in 30 days; drift reports valid 24 h; directive valid 24 h.
