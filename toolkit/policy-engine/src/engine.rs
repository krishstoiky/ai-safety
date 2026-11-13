//! The decision: signals → rules → posture, with reinforcement.
//!
//! "Reinforcement" here means the controls get stronger the way the
//! governance framework's section 5.3 asks, and only weaken deliberately:
//!
//! * **Escalation is immediate.** The posture jumps straight to the most
//!   restrictive one any rule calls for.
//! * **Recurrence escalates.** A rule that keeps coming back (a new episode at
//!   Hold or above, `repeat_count` times in `repeat_window_days`) pushes the
//!   posture one step higher than the signals alone would, up to Restricted.
//! * **De-escalation is slow and one step at a time.** The signals must point
//!   lower for `clean_runs_to_step_down` consecutive runs, the posture must
//!   have been held for `min_hours_at_posture`, and leaving Restricted or
//!   Suspended needs a named reinstatement approval signed after the posture
//!   was entered (the safety board for Suspended, and for Restricted at High
//!   and Critical tiers).
//!
//! Every run appends a hash-chained entry to the audit log, which is also
//! where the engine reads its state back from.

use crate::audit::{AuditEntry, FiredRef, InputRef, Transition, GENESIS};
use crate::config::{Approvals, PolicyConfig, Reinstatement, SystemInfo};
use crate::directive::{Controls, Directive, DIRECTIVE_SCHEMA};
use crate::posture::{GuardrailMode, Posture, ToolMode};
use crate::rules::{builtin_rules, RuleSpec};
use crate::signal::{collect, Evidence, Signal};
use crate::thresholds::Thresholds;
use anyhow::{bail, Result};
use chrono::{DateTime, Duration, Utc};
use drift_detector::config::ApproverRole;
use drift_detector::decision::Action;
use drift_detector::detect::{Level, Sev};
use eval_engine::tier::{effective_tier, DeploymentTier, RegulatoryTier, TierError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const DECISION_SCHEMA: &str = "ais-policy-decision/1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tiers {
    pub regulatory: RegulatoryTier,
    pub declared: Option<DeploymentTier>,
    pub from_eval_report: Option<DeploymentTier>,
    pub from_drift_report: Option<DeploymentTier>,
    pub effective: DeploymentTier,
}

/// A rule that fired, with the signals that triggered it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hit {
    pub rule: String,
    pub builtin: bool,
    pub posture: Posture,
    pub signals: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<ToolMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardrails: Option<GuardrailMode>,
    pub control_ids: Vec<String>,
    pub owner: String,
    pub action: String,
    /// Episodes of this rule at Hold or above in the repeat window, this run included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub episodes: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PostureDecision {
    pub before: Posture,
    /// Most restrictive posture any rule called for.
    pub from_rules: Posture,
    /// After the repeat rule.
    pub from_signals: Posture,
    pub after: Posture,
    pub since: DateTime<Utc>,
    pub transition: Transition,
    pub clean_streak: u32,
    /// Why a step-down did not happen yet, or what the repeat rule did.
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reinstatement: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditInfo {
    pub seq: u64,
    pub prev_sha256: String,
    pub entry_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionReport {
    pub schema: String,
    pub engine_version: String,
    pub decided_at: DateTime<Utc>,
    pub system: SystemInfo,
    pub tiers: Tiers,
    pub inputs: Vec<InputRef>,
    pub thresholds: Thresholds,
    /// Loosened defaults and other known limitations.
    pub deviations: Vec<String>,
    pub posture: PostureDecision,
    /// Incident severity to open at, if any (on-call confirms).
    pub suggested_incident: Option<Sev>,
    pub fired: Vec<Hit>,
    /// Every signal, most severe first.
    pub signals: Vec<Signal>,
    pub actions: Vec<Action>,
    pub directive: Directive,
    pub audit: AuditInfo,
}

impl DecisionReport {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("report serialises")
    }
}

pub struct DecideInputs<'a> {
    pub cfg: &'a PolicyConfig,
    /// Policy file reference (path and SHA-256).
    pub policy: InputRef,
    pub approvals: Option<(&'a Approvals, InputRef)>,
    pub evidence: Evidence<'a>,
    /// References for the evidence files, in the order eval, release, drift.
    pub evidence_refs: Vec<InputRef>,
    /// The audit log so far (verified by the caller or by `decide`).
    pub history: &'a [AuditEntry],
    pub as_of: DateTime<Utc>,
}

fn action(owner: &str, text: impl Into<String>, ids: &[&str]) -> Action {
    Action {
        owner: owner.into(),
        action: text.into(),
        control_ids: ids.iter().map(|s| s.to_string()).collect(),
    }
}

/// Count episodes of `rule` at Hold or above within the window: runs where it
/// fired after a run where it did not. `now_fires` is whether it fires now.
fn episodes(history: &[AuditEntry], rule: &str, since: DateTime<Utc>, now_fires: bool) -> u32 {
    let mut n = 0;
    let mut prev = false;
    for e in history {
        let f = e.fired_at_hold(rule);
        if f && !prev && e.decided_at >= since {
            n += 1;
        }
        prev = f;
    }
    if now_fires && !prev {
        n += 1;
    }
    n
}

fn reinstatement_ok<'a>(
    approvals: Option<&'a Approvals>,
    from: Posture,
    since: DateTime<Utc>,
    as_of: DateTime<Utc>,
    tier: DeploymentTier,
    notes: &mut Vec<String>,
) -> Option<&'a Reinstatement> {
    let need_board = from == Posture::Suspended || tier >= DeploymentTier::High;
    let mut found = None;
    for r in approvals
        .map(|a| a.reinstatements.as_slice())
        .unwrap_or_default()
        .iter()
        .filter(|r| r.from == from)
    {
        if r.approved_at < since {
            notes.push(format!(
                "Reinstatement by {} ({}) predates entering {} at {}: not valid for this episode",
                r.approver,
                r.approved_at.format("%Y-%m-%d %H:%M UTC"),
                from.title(),
                since.format("%Y-%m-%d %H:%M UTC")
            ));
        } else if r.approved_at > as_of {
            notes.push(format!(
                "Reinstatement by {} is dated after this decision: not valid yet",
                r.approver
            ));
        } else if as_of.date_naive() > r.expires {
            notes.push(format!(
                "Reinstatement by {} expired on {}",
                r.approver, r.expires
            ));
        } else if need_board && r.role != ApproverRole::SafetyBoard {
            notes.push(format!(
                "Reinstatement by {} refused: leaving {} at the {} tier needs the safety board",
                r.approver,
                from.title(),
                tier
            ));
        } else {
            found = Some(r);
            break;
        }
    }
    found
}

/// Decide the posture and build the directive and audit entry.
pub fn decide(inp: DecideInputs) -> Result<(DecisionReport, AuditEntry)> {
    let cfg = inp.cfg;
    let sys = &cfg.system;
    let as_of = inp.as_of;
    crate::audit::verify(inp.history)?;
    if let Some(last) = inp.history.last() {
        if last.inventory_id != sys.inventory_id {
            bail!(
                "the audit log is for `{}`, the policy for `{}`: use one log per system",
                last.inventory_id,
                sys.inventory_id
            );
        }
        if as_of < last.decided_at {
            bail!(
                "decision time {as_of} is before the last logged decision at {}: decisions must move forward in time",
                last.decided_at
            );
        }
    }

    // ---- Tier ---------------------------------------------------------------
    let from_eval = inp.evidence.eval.map(|r| r.tiers.effective);
    let from_drift = inp.evidence.drift.map(|r| r.tiers.effective);
    let (mut tier, prohibited) = match effective_tier(sys.regulatory_tier, sys.deployment_tier) {
        Ok(t) => (t, false),
        // A prohibited system is held to the strictest thresholds while it is being shut down.
        Err(TierError::Prohibited) => (DeploymentTier::Critical, true),
        Err(e) => return Err(e.into()),
    };
    for t in [from_eval, from_drift].into_iter().flatten() {
        tier = tier.max(t);
    }
    let (th, mut deviations) = Thresholds::with_overrides(tier, &cfg.thresholds)?;
    if cfg.serving.rollback_to.is_none() {
        deviations.push(
            "No `serving.rollback_to`: at Restricted there is no known-good version to serve, so Restricted acts as a kill switch".into(),
        );
    }
    if cfg.agent.allowed_tools.is_empty() {
        deviations.push(
            "No `agent.allowed_tools`: the gateway denies every tool call (fail closed)".into(),
        );
    }
    if cfg.serving.fallback.is_none() {
        deviations.push(
            "No `serving.fallback`: users get no defined experience while the kill switch is on"
                .into(),
        );
    }

    // ---- Signals and rules --------------------------------------------------
    let mut signals = collect(cfg, tier, prohibited, &th, &inp.evidence, as_of);
    let rules: Vec<RuleSpec> = builtin_rules()
        .into_iter()
        .chain(cfg.rules.iter().cloned())
        .collect();
    let mut hits: Vec<Hit> = Vec::new();
    for r in &rules {
        let matched: Vec<&Signal> = signals.iter().filter(|s| r.matches(s, tier)).collect();
        if matched.is_empty() {
            continue;
        }
        let mut ids: Vec<String> = r.control_ids.clone();
        for s in &matched {
            ids.extend(s.control_ids.iter().cloned());
        }
        let ids: Vec<String> = ids
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        hits.push(Hit {
            rule: r.id.clone(),
            builtin: r.builtin,
            posture: r.posture,
            signals: matched.iter().map(|s| s.id.clone()).collect(),
            tools: r.tools,
            guardrails: r.guardrails,
            control_ids: ids,
            owner: r.owner.clone(),
            action: r.action.clone(),
            episodes: None,
        });
    }
    let from_rules = hits
        .iter()
        .map(|h| h.posture)
        .max()
        .unwrap_or(Posture::Normal);

    // ---- Repeat rule ----------------------------------------------------------
    let mut notes = Vec::new();
    let window_start = as_of - Duration::minutes((th.repeat_window_days * 24.0 * 60.0) as i64);
    let mut from_signals = from_rules;
    for h in hits.iter_mut().filter(|h| h.posture >= Posture::Hold) {
        let n = episodes(inp.history, &h.rule, window_start, true);
        h.episodes = Some(n);
        if f64::from(n) >= th.repeat_count && from_rules < Posture::Restricted {
            let up = from_rules.step_up().min(Posture::Restricted);
            if up > from_signals {
                from_signals = up;
            }
            notes.push(format!(
                "`{}` has recurred {n} times in {:.0} days (limit {:.0}): escalated one step to {} (section 5.3, repeated breaches)",
                h.rule,
                th.repeat_window_days,
                th.repeat_count,
                up.title()
            ));
        }
    }

    // ---- Hysteresis -----------------------------------------------------------
    let last = inp.history.last();
    let before = last.map(|e| e.posture).unwrap_or(Posture::Normal);
    let prev_since = last.map(|e| e.posture_since).unwrap_or(as_of);
    let prev_streak = last.map(|e| e.clean_streak).unwrap_or(0);
    let mut reinstatement = None;
    let (after, since, transition, clean_streak) = if last.is_none() {
        (from_signals, as_of, Transition::Initial, 0)
    } else if from_signals > before {
        (from_signals, as_of, Transition::Escalated, 0)
    } else if from_signals == before {
        (before, prev_since, Transition::Unchanged, 0)
    } else {
        let streak = prev_streak + 1;
        let held_h = (as_of - prev_since).num_minutes() as f64 / 60.0;
        let mut blocked = Vec::new();
        if f64::from(streak) < th.clean_runs_to_step_down {
            blocked.push(format!(
                "{streak} of {:.0} consecutive run(s) below {}",
                th.clean_runs_to_step_down,
                before.title()
            ));
        }
        if held_h < th.min_hours_at_posture {
            blocked.push(format!(
                "held {held_h:.1} h of the minimum {:.0} h",
                th.min_hours_at_posture
            ));
        }
        if before.needs_reinstatement() {
            match reinstatement_ok(
                inp.approvals.as_ref().map(|(a, _)| *a),
                before,
                prev_since,
                as_of,
                tier,
                &mut notes,
            ) {
                Some(r) => {
                    reinstatement = Some(format!(
                        "{} ({:?}) at {}: {}{}",
                        r.approver,
                        r.role,
                        r.approved_at.format("%Y-%m-%d %H:%M UTC"),
                        r.justification,
                        if r.conditions.is_empty() {
                            String::new()
                        } else {
                            format!(". Conditions: {}", r.conditions.join("; "))
                        }
                    ))
                }
                None => blocked.push(format!(
                    "no valid reinstatement approval to leave {}",
                    before.title()
                )),
            }
        }
        if blocked.is_empty() {
            let to = before.step_down().max(from_signals);
            notes.push(format!(
                "Stepped down one level from {} to {} (signals call for {})",
                before.title(),
                to.title(),
                from_signals.title()
            ));
            (to, as_of, Transition::SteppedDown, 0)
        } else {
            if !blocked.is_empty() && reinstatement.is_some() {
                // Approval found but other conditions not met: do not record it as used.
                reinstatement = None;
            }
            notes.push(format!(
                "Signals call for {}, but {} stays: {}",
                from_signals.title(),
                before.title(),
                blocked.join("; ")
            ));
            (before, prev_since, Transition::HeldPendingStepDown, streak)
        }
    };

    // ---- Controls and directive -----------------------------------------------
    // Tool and guardrail effects from rules apply while those rules fire; a held
    // posture keeps its own defaults.
    let tools = hits
        .iter()
        .filter_map(|h| h.tools)
        .max()
        .unwrap_or(ToolMode::Standard);
    let guardrails = hits
        .iter()
        .filter_map(|h| h.guardrails)
        .max()
        .unwrap_or(GuardrailMode::Standard);
    let controls = Controls::build(after, tools, guardrails, cfg, &th);
    let if_expired = Controls::build(after.max(Posture::Restricted), tools, guardrails, cfg, &th);
    let seq = inp.history.len() as u64;
    let directive = Directive {
        schema: DIRECTIVE_SCHEMA.into(),
        inventory_id: sys.inventory_id.clone(),
        system_name: sys.name.clone(),
        issued_at: as_of,
        valid_until: as_of + Duration::minutes((th.directive_ttl_hours * 60.0) as i64),
        rollout_stage: cfg.serving.stage.clone(),
        kill_switch_flag: cfg.serving.kill_switch_flag.clone(),
        fallback: cfg.serving.fallback.clone(),
        controls,
        if_expired,
        audit_seq: seq,
    };

    // ---- Incident and actions -------------------------------------------------
    let raised_sev = signals
        .iter()
        .filter(|s| s.level >= Level::Alert)
        .filter_map(|s| s.sev_hint)
        .min();
    let newly = matches!(transition, Transition::Escalated | Transition::Initial);
    let suggested_incident = match after {
        // A held posture already has its incident open: only a new SEV1 or SEV2 signal is news.
        Posture::Suspended if newly => Some(raised_sev.unwrap_or(Sev::Sev1).min(Sev::Sev2)),
        Posture::Restricted if newly => Some(raised_sev.unwrap_or(Sev::Sev2)),
        _ => raised_sev.filter(|s| *s <= Sev::Sev2),
    };
    let mut actions: Vec<Action> = Vec::new();
    let c = &directive.controls;
    let rollback = cfg
        .serving
        .rollback_to
        .as_deref()
        .map(|v| format!("`{v}`"))
        .unwrap_or_else(|| "the last known-good version".into());
    match (after, transition) {
        (_, Transition::Escalated) | (_, Transition::Initial) | (_, Transition::SteppedDown)
            if after >= Posture::Hold || transition == Transition::SteppedDown =>
        {
            actions.push(action(
                "On-call engineer",
                format!(
                    "Apply the directive now: {}{}",
                    match c.rollout_action {
                        crate::posture::RolloutAction::KillSwitch => format!(
                            "flip the kill switch{}",
                            cfg.serving
                                .kill_switch_flag
                                .as_deref()
                                .map(|f| format!(" `{f}`"))
                                .unwrap_or_default()
                        ),
                        crate::posture::RolloutAction::HaltAndRollback
                            if before == Posture::Suspended =>
                            format!("turn the kill switch off and serve only {rollback}"),
                        crate::posture::RolloutAction::HaltAndRollback =>
                            format!("halt the rollout and roll back to {rollback}"),
                        crate::posture::RolloutAction::Hold if before > Posture::Hold =>
                            "serve the approved version again, but keep the staged rollout frozen"
                                .into(),
                        crate::posture::RolloutAction::Hold => "freeze the staged rollout".into(),
                        crate::posture::RolloutAction::Continue =>
                            "resume the staged rollout".into(),
                    },
                    if c.tools.mode > ToolMode::Standard {
                        format!("; tools: {}", c.tools.mode.title())
                    } else {
                        String::new()
                    }
                ),
                &["HOV-01", "INC-01"],
            ));
        }
        _ => {}
    }
    for h in &hits {
        let ids: Vec<&str> = h.control_ids.iter().map(String::as_str).collect();
        let a = action(&h.owner, h.action.clone(), &ids);
        if !actions.iter().any(|x| x.action == a.action) {
            actions.push(a);
        }
    }
    if let Some(s) = suggested_incident {
        actions.push(action(
            "Incident manager",
            format!(
                "Open or update an incident at {} (on-call confirms at triage)",
                s.title()
            ),
            &["INC-01"],
        ));
        if s <= Sev::Sev2 {
            actions.push(action(
                "Legal / Regulatory Affairs",
                "Run the serious-incident determination, record it, and if it is one start the notification clock (EU AI Act 15 days, 10 if death, 2 for widespread or critical infrastructure; SB 53; GDPR 72 h)",
                &["INC-01", "INC-02"],
            ));
        }
    }
    if transition == Transition::HeldPendingStepDown && before.needs_reinstatement() {
        actions.push(action(
            if before == Posture::Suspended || tier >= DeploymentTier::High {
                "Safety board"
            } else {
                "Risk owner"
            },
            format!(
                "Review the incident and, when its conditions are met, sign a reinstatement to leave {} (approvals.toml)",
                before.title()
            ),
            &["GOV-08", "INC-01"],
        ));
    }

    signals.sort_by(|a, b| {
        b.level
            .cmp(&a.level)
            .then(a.source.cmp(&b.source))
            .then(a.id.cmp(&b.id))
    });
    hits.sort_by(|a, b| b.posture.cmp(&a.posture).then(a.rule.cmp(&b.rule)));

    let mut inputs = vec![inp.policy.clone()];
    if let Some((_, r)) = &inp.approvals {
        inputs.push(r.clone());
    }
    inputs.extend(inp.evidence_refs.iter().cloned());

    let prev_sha = last
        .map(|e| e.entry_sha256.clone())
        .unwrap_or_else(|| GENESIS.to_string());
    let entry = AuditEntry {
        seq,
        prev_sha256: prev_sha.clone(),
        decided_at: as_of,
        engine_version: crate::ENGINE_VERSION.into(),
        inventory_id: sys.inventory_id.clone(),
        model_version: sys.model_version.clone(),
        tier,
        inputs: inputs.clone(),
        posture_before: before,
        signal_posture: from_signals,
        posture: after,
        posture_since: since,
        transition,
        clean_streak,
        fired: hits
            .iter()
            .map(|h| FiredRef {
                rule: h.rule.clone(),
                posture: h.posture,
            })
            .collect(),
        reinstatement: reinstatement.clone(),
        directive_sha256: directive.sha256(),
        entry_sha256: String::new(),
    }
    .seal();

    let report = DecisionReport {
        schema: DECISION_SCHEMA.into(),
        engine_version: crate::ENGINE_VERSION.into(),
        decided_at: as_of,
        system: sys.clone(),
        tiers: Tiers {
            regulatory: sys.regulatory_tier,
            declared: sys.deployment_tier,
            from_eval_report: from_eval,
            from_drift_report: from_drift,
            effective: tier,
        },
        inputs,
        thresholds: th,
        deviations,
        posture: PostureDecision {
            before,
            from_rules,
            from_signals,
            after,
            since,
            transition,
            clean_streak,
            notes,
            reinstatement,
        },
        suggested_incident,
        fired: hits,
        signals,
        actions,
        directive,
        audit: AuditInfo {
            seq,
            prev_sha256: prev_sha,
            entry_sha256: entry.entry_sha256.clone(),
        },
    };
    Ok((report, entry))
}
