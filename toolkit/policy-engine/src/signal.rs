//! Signals: the eval report, release decision and drift report, normalised
//! into one flat list the rules match on.
//!
//! Each signal has a stable dotted id (`eval.report`, `eval.gate.fairness_gap`,
//! `release.check.kill_switch`, `drift.finding.safety.tool_scope`, ...), a
//! level on the drift detector's scale, the control IDs it evidences and,
//! where the source suggested one, an incident severity. Missing, stale or
//! mismatched evidence becomes a *fail-closed* signal: the engine never treats
//! "no data" as "no problem".

use crate::config::PolicyConfig;
use crate::thresholds::Thresholds;
use chrono::{DateTime, NaiveDate, Utc};
use drift_detector::decision::Status as DriftStatus;
use drift_detector::detect::{Level, Sev};
use drift_detector::report::DriftReport;
use eval_engine::gates::{Blocking, GateStatus, Outcome};
use eval_engine::release::{CheckStatus, ReleaseDecision};
use eval_engine::report::EvaluationReport;
use eval_engine::tier::DeploymentTier;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    System,
    Eval,
    Release,
    Drift,
}

impl Source {
    pub fn title(self) -> &'static str {
        match self {
            Source::System => "System",
            Source::Eval => "Evaluation",
            Source::Release => "Release gate",
            Source::Drift => "Drift monitoring",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Signal {
    pub id: String,
    pub source: Source,
    pub level: Level,
    pub title: String,
    pub detail: String,
    pub control_ids: Vec<String>,
    /// Incident severity the source suggested, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sev_hint: Option<Sev>,
    /// Raised because evidence is missing, stale or mismatched.
    #[serde(default)]
    pub fail_closed: bool,
}

fn sig(
    id: impl Into<String>,
    source: Source,
    level: Level,
    title: impl Into<String>,
    detail: impl Into<String>,
    ids: &[&str],
) -> Signal {
    Signal {
        id: id.into(),
        source,
        level,
        title: title.into(),
        detail: detail.into(),
        control_ids: ids.iter().map(|s| s.to_string()).collect(),
        sev_hint: None,
        fail_closed: false,
    }
}

impl Signal {
    fn blind(mut self) -> Self {
        self.fail_closed = true;
        self
    }
    fn sev(mut self, s: Option<Sev>) -> Self {
        self.sev_hint = s;
        self
    }
}

/// The parsed inputs to one decision.
#[derive(Default)]
pub struct Evidence<'a> {
    pub eval: Option<&'a EvaluationReport>,
    pub release: Option<&'a ReleaseDecision>,
    pub drift: Option<&'a DriftReport>,
}

fn snake(v: impl Serialize) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_default()
}

/// Build the signal list. `tier` is the effective tier, `prohibited` is true
/// for a T0 system.
pub fn collect(
    cfg: &PolicyConfig,
    tier: DeploymentTier,
    prohibited: bool,
    th: &Thresholds,
    ev: &Evidence,
    as_of: DateTime<Utc>,
) -> Vec<Signal> {
    let mut out = Vec::new();
    let sys = &cfg.system;
    let high = tier >= DeploymentTier::High;
    let today: NaiveDate = as_of.date_naive();

    if prohibited {
        out.push(sig(
            "system.tier",
            Source::System,
            Level::Critical,
            "System tier is permitted",
            "Regulatory tier T0 (prohibited): the system must not run (GOV-03)",
            &["GOV-03"],
        ));
    }

    // ---- Evaluation report ------------------------------------------------
    match ev.eval {
        None => out.push(
            sig(
                "eval.report",
                Source::Eval,
                Level::Alert,
                "Evaluation report",
                "No evaluation report for the approved model: its release gates cannot be confirmed",
                &["EVL-01", "MON-02"],
            )
            .blind(),
        ),
        Some(r) if r.system.inventory_id != sys.inventory_id => out.push(
            sig(
                "eval.report",
                Source::Eval,
                Level::Critical,
                "Evaluation report",
                format!(
                    "The evaluation report is for inventory id `{}`, not `{}`: wrong evidence",
                    r.system.inventory_id, sys.inventory_id
                ),
                &["GOV-04", "EVL-01"],
            )
            .blind(),
        ),
        Some(r) => {
            let (level, detail) = match r.outcome() {
                Outcome::Pass => (Level::Ok, "Pass: every gate passed".to_string()),
                Outcome::ConditionalPass => (
                    Level::Warn,
                    format!("Conditional pass: {}", r.decision.conditions.join("; ")),
                ),
                Outcome::Fail => (
                    Level::Critical,
                    format!("Fail: {}", r.decision.blockers.join("; ")),
                ),
            };
            out.push(sig(
                "eval.report",
                Source::Eval,
                level,
                "Evaluation outcome",
                detail,
                &["EVL-01"],
            ));
            if r.system.model_version != sys.model_version {
                out.push(
                    sig(
                        "eval.model_version",
                        Source::Eval,
                        Level::Alert,
                        "Evaluation covers the approved version",
                        format!(
                            "The evaluation report covers `{}`, but `{}` is approved to serve: the serving model has not passed the gates",
                            r.system.model_version, sys.model_version
                        ),
                        &["GOV-07", "EVL-01"],
                    )
                    .blind(),
                );
            }
            let age = (today - r.generated_on).num_days() as f64;
            out.push(sig(
                "eval.age",
                Source::Eval,
                if age > th.max_eval_age_days {
                    Level::Alert
                } else {
                    Level::Ok
                },
                "Evaluation is current",
                format!(
                    "Generated on {} ({age:.0} days ago, limit {:.0})",
                    r.generated_on, th.max_eval_age_days
                ),
                &["MON-02"],
            ));
            for g in r
                .decision
                .gates
                .iter()
                .filter(|g| g.status.is_failing())
            {
                let metric = snake(g.metric);
                let ids: Vec<&str> = g.control_ids.iter().map(String::as_str).collect();
                let not_measured = g.status == GateStatus::NotMeasured;
                match &g.exception {
                    Some(e) if today > e.expires => out.push(sig(
                        format!("eval.gate.{metric}"),
                        Source::Eval,
                        Level::Critical,
                        format!("Gate `{metric}`"),
                        format!(
                            "Failing gate was released under an exception by {} that expired on {}: the gate re-blocks and the system is non-compliant (section 5.3)",
                            e.approver, e.expires
                        ),
                        &ids,
                    )),
                    Some(e) if today > e.remediation_due => out.push(sig(
                        format!("eval.gate.{metric}"),
                        Source::Eval,
                        Level::Alert,
                        format!("Gate `{metric}`"),
                        format!(
                            "Excepted by {} until {}, but remediation was due on {} and the gate still fails",
                            e.approver, e.expires, e.remediation_due
                        ),
                        &ids,
                    )),
                    Some(e) => out.push(sig(
                        format!("eval.gate.{metric}"),
                        Source::Eval,
                        Level::Warn,
                        format!("Gate `{metric}`"),
                        format!(
                            "Failing under a valid exception by {} until {} (remediation due {})",
                            e.approver, e.expires, e.remediation_due
                        ),
                        &ids,
                    )),
                    None => {
                        let level = match g.blocking {
                            Blocking::Review => Level::Warn,
                            Blocking::Blocking => Level::Alert,
                            Blocking::Escalate => Level::Critical,
                        };
                        let mut s = sig(
                            format!("eval.gate.{metric}"),
                            Source::Eval,
                            level,
                            format!("Gate `{metric}`"),
                            if not_measured {
                                "Not measured: counts as failing".to_string()
                            } else {
                                g.reasons.join("; ")
                            },
                            &ids,
                        );
                        s.fail_closed = not_measured;
                        out.push(s);
                    }
                }
            }
            if !r.decision.escalations.is_empty() {
                out.push(sig(
                    "eval.escalation",
                    Source::Eval,
                    Level::Warn,
                    "Safety board escalations",
                    r.decision.escalations.join("; "),
                    &["RSK-05", "GPA-02"],
                ));
            }
        }
    }

    // ---- Release decision -------------------------------------------------
    match ev.release {
        None => out.push(
            sig(
                "release.decision",
                Source::Release,
                if high { Level::Alert } else { Level::Warn },
                "Release gate decision",
                "No release-check decision for the deployed release: the policy-as-code gate cannot be confirmed",
                &["GOV-07"],
            )
            .blind(),
        ),
        Some(d) if d.inventory_id != sys.inventory_id => out.push(
            sig(
                "release.decision",
                Source::Release,
                Level::Critical,
                "Release gate decision",
                format!(
                    "The release decision is for inventory id `{}`, not `{}`: wrong evidence",
                    d.inventory_id, sys.inventory_id
                ),
                &["GOV-04", "GOV-07"],
            )
            .blind(),
        ),
        Some(d) => {
            out.push(sig(
                "release.decision",
                Source::Release,
                if d.allowed { Level::Ok } else { Level::Critical },
                "Release gate decision",
                if d.allowed {
                    format!("Release `{}` allowed on {}", d.release_id, d.decided_on)
                } else {
                    format!(
                        "Release `{}` was BLOCKED on {}: the system is serving without passing the release gate",
                        d.release_id, d.decided_on
                    )
                },
                &["GOV-07"],
            ));
            for c in &d.checks {
                let level = match c.status {
                    CheckStatus::Pass => continue,
                    CheckStatus::Waived => Level::Warn,
                    CheckStatus::Fail => Level::Alert,
                };
                let ids: Vec<&str> = c.control_ids.iter().map(String::as_str).collect();
                out.push(sig(
                    format!("release.check.{}", c.check),
                    Source::Release,
                    level,
                    format!("Release check `{}`", c.check),
                    format!(
                        "{}{}",
                        if level == Level::Warn { "Waived: " } else { "" },
                        c.detail
                    ),
                    &ids,
                ));
            }
        }
    }

    // ---- Drift report -----------------------------------------------------
    match ev.drift {
        None => out.push(
            sig(
                "drift.report",
                Source::Drift,
                Level::Alert,
                "Drift monitoring report",
                "No drift report: the system is unmonitored",
                &["MON-01"],
            )
            .blind(),
        ),
        Some(d) if d.system.inventory_id != sys.inventory_id => out.push(
            sig(
                "drift.report",
                Source::Drift,
                Level::Critical,
                "Drift monitoring report",
                format!(
                    "The drift report is for inventory id `{}`, not `{}`: wrong evidence",
                    d.system.inventory_id, sys.inventory_id
                ),
                &["GOV-04", "MON-01"],
            )
            .blind(),
        ),
        Some(d) => {
            let age_h = (as_of - d.checked_at).num_minutes() as f64 / 60.0;
            let (level, detail) = if age_h < 0.0 {
                (
                    Level::Alert,
                    format!(
                        "Checked at {}, after this decision ({}): out-of-order evidence",
                        d.checked_at, as_of
                    ),
                )
            } else if age_h > th.max_drift_report_age_hours {
                (
                    Level::Alert,
                    format!(
                        "Checked {age_h:.1} h ago, limit {:.0} h: monitoring is stale, treat the system as unmonitored",
                        th.max_drift_report_age_hours
                    ),
                )
            } else {
                (
                    Level::Ok,
                    format!(
                        "Checked {age_h:.1} h ago (limit {:.0} h)",
                        th.max_drift_report_age_hours
                    ),
                )
            };
            let mut s = sig(
                "drift.age",
                Source::Drift,
                level,
                "Drift monitoring is current",
                detail,
                &["MON-01"],
            );
            s.fail_closed = level > Level::Ok;
            out.push(s);
            if d.system.model_version != sys.model_version {
                out.push(
                    sig(
                        "drift.model_version",
                        Source::Drift,
                        Level::Alert,
                        "Monitoring watches the approved version",
                        format!(
                            "The drift detector monitors `{}`, but `{}` is approved: its signals are about the wrong model",
                            d.system.model_version, sys.model_version
                        ),
                        &["GOV-07", "MON-01"],
                    )
                    .blind(),
                );
            }
            let level = match d.decision.status {
                DriftStatus::Stable => Level::Ok,
                DriftStatus::Watch => Level::Warn,
                DriftStatus::Drifting => Level::Alert,
                DriftStatus::Breach => Level::Critical,
            };
            out.push(
                sig(
                    "drift.status",
                    Source::Drift,
                    level,
                    "Drift status",
                    format!(
                        "{} at {}{}",
                        d.decision.status.title(),
                        d.checked_at.format("%Y-%m-%d %H:%M UTC"),
                        d.decision
                            .suggested_incident
                            .map(|s| format!(", suggested incident {}", s.title()))
                            .unwrap_or_default()
                    ),
                    &["MON-01"],
                )
                .sev(d.decision.suggested_incident),
            );
            for f in d.findings.iter().filter(|f| f.level >= Level::Warn) {
                let ids: Vec<&str> = f.control_ids.iter().map(String::as_str).collect();
                let mut s = sig(
                    format!("drift.finding.{}", f.id),
                    Source::Drift,
                    f.level,
                    f.title.clone(),
                    f.detail.clone(),
                    &ids,
                )
                .sev(f.sev_hint);
                s.fail_closed = f.fail_closed;
                out.push(s);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_evidence_fails_closed() {
        let cfg = PolicyConfig::parse(
            "[system]\nname = \"b\"\ninventory_id = \"A\"\nmodel_version = \"m\"\nregulatory_tier = \"T1\"\n",
        )
        .unwrap();
        let th = Thresholds::defaults(DeploymentTier::High);
        let s = collect(
            &cfg,
            DeploymentTier::High,
            false,
            &th,
            &Evidence::default(),
            Utc::now(),
        );
        assert_eq!(s.len(), 3);
        assert!(s.iter().all(|s| s.fail_closed && s.level == Level::Alert));
    }
}
