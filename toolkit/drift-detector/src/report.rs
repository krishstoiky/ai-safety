//! The drift report (JSON and Markdown) and evidence records.
//!
//! The JSON report is the machine record (MON-01 periodic report, MON-02
//! revalidation trigger). The Markdown report is the human drift report for
//! the weekly and monthly reviews in the Part B runtime checklist. Neither
//! contains prompts or outputs: only signal names, statistics and request ids.

use crate::config::{DriftConfig, SystemInfo};
use crate::decision::{decide, Decision, RolloutAction, Status};
use crate::detect::{run_all, CheckContext, Family, Finding, Level};
use crate::event::EventLog;
use crate::policy::DriftPolicy;
use crate::profile::{Profile, Window};
use anyhow::Result;
use chrono::{DateTime, NaiveDate, Utc};
use eval_engine::report::EvaluationReport;
use eval_engine::tier::{effective_tier, DeploymentTier, RegulatoryTier};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub const REPORT_SCHEMA: &str = "ais-drift-report/1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tiers {
    pub regulatory: RegulatoryTier,
    pub declared: Option<DeploymentTier>,
    /// Effective tier from the evaluation report, if one was linked.
    pub from_eval_report: Option<DeploymentTier>,
    pub effective: DeploymentTier,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WindowInfo {
    pub source: String,
    pub sha256: String,
    pub window: Window,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalReportInfo {
    pub source: String,
    pub sha256: String,
    pub model_version: String,
    pub outcome: String,
    pub generated_on: NaiveDate,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriftReport {
    pub schema: String,
    pub engine_version: String,
    pub checked_at: DateTime<Utc>,
    pub system: SystemInfo,
    pub tiers: Tiers,
    pub config_sha256: String,
    pub reference: WindowInfo,
    pub current: WindowInfo,
    #[serde(default)]
    pub eval_report: Option<EvalReportInfo>,
    pub policy: DriftPolicy,
    /// Loosened defaults and other known limitations.
    pub deviations: Vec<String>,
    pub decision: Decision,
    /// Most severe first.
    pub findings: Vec<Finding>,
}

pub struct CheckInputs<'a> {
    pub cfg: &'a DriftConfig,
    pub config_sha256: String,
    pub reference: &'a Profile,
    pub current: &'a EventLog,
    pub eval_report: Option<(&'a EvaluationReport, String, String)>,
    pub as_of: DateTime<Utc>,
}

/// Run a drift check end to end.
pub fn check(inp: CheckInputs) -> Result<DriftReport> {
    let sys = &inp.cfg.system;
    let mut effective = effective_tier(sys.regulatory_tier, sys.deployment_tier)?;
    let from_eval = inp.eval_report.as_ref().map(|(r, _, _)| r.tiers.effective);
    if let Some(t) = from_eval {
        // The higher tier wins, as in the eval engine.
        effective = effective.max(t);
    }
    let (policy, mut deviations) = DriftPolicy::with_overrides(effective, &inp.cfg.thresholds)?;
    if inp
        .cfg
        .monitoring
        .ignore_features
        .iter()
        .any(|f| inp.cfg.monitoring.required_features.contains(f))
    {
        deviations
            .push("A required feature is also in ignore_features: its drift is not tested".into());
    }
    if !inp.cfg.monitoring.ignore_features.is_empty() {
        deviations.push(format!(
            "Features excluded from drift tests: {}",
            inp.cfg.monitoring.ignore_features.join(", ")
        ));
    }
    if inp
        .reference
        .window
        .model_versions
        .keys()
        .any(|v| *v != sys.model_version)
    {
        deviations.push(format!(
            "The reference includes traffic from other model versions ({}): it may not be a clean baseline for `{}`",
            inp.reference.window.model_versions.keys().cloned().collect::<Vec<_>>().join(", "),
            sys.model_version
        ));
    }
    let current_profile = Profile::build(inp.current);
    let ctx = CheckContext {
        cfg: inp.cfg,
        policy: &policy,
        reference: inp.reference,
        current: inp.current,
        current_profile: &current_profile,
        eval_report: inp.eval_report.as_ref().map(|(r, _, _)| *r),
        as_of: inp.as_of,
    };
    let mut findings = run_all(&ctx);
    let decision = decide(inp.cfg, &mut findings, inp.as_of.date_naive());
    findings.sort_by(|a, b| {
        b.level
            .cmp(&a.level)
            .then(a.family.cmp(&b.family))
            .then(a.id.cmp(&b.id))
    });
    Ok(DriftReport {
        schema: REPORT_SCHEMA.into(),
        engine_version: crate::ENGINE_VERSION.into(),
        checked_at: inp.as_of,
        system: sys.clone(),
        tiers: Tiers {
            regulatory: sys.regulatory_tier,
            declared: sys.deployment_tier,
            from_eval_report: from_eval,
            effective,
        },
        config_sha256: inp.config_sha256,
        reference: WindowInfo {
            source: inp.reference.source.clone(),
            sha256: inp.reference.source_sha256.clone(),
            window: inp.reference.window.clone(),
        },
        current: WindowInfo {
            source: inp.current.source.clone(),
            sha256: inp.current.sha256.clone(),
            window: current_profile.window.clone(),
        },
        eval_report: inp
            .eval_report
            .as_ref()
            .map(|(r, src, sha)| EvalReportInfo {
                source: src.clone(),
                sha256: sha.clone(),
                model_version: r.system.model_version.clone(),
                outcome: r.outcome().title().into(),
                generated_on: r.generated_on,
            }),
        policy,
        deviations,
        decision,
        findings,
    })
}

/// One evidence register row (governance framework 5.4), keyed by inventory_id × control_id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceRecord {
    pub inventory_id: String,
    pub control_id: String,
    pub model_version: String,
    pub check: String,
    /// `pass`, `warn` or `fail` (fail = an Alert or Critical finding under this control).
    pub status: String,
    pub date: NaiveDate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    pub detail: String,
}

impl DriftReport {
    pub fn status(&self) -> Status {
        self.decision.status
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("report serialises")
    }

    pub fn evidence(&self, artifact: Option<(String, String)>) -> Vec<EvidenceRecord> {
        let mut by: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
        for f in &self.findings {
            for c in &f.control_ids {
                by.entry(c.as_str()).or_default().push(f);
            }
        }
        by.into_iter()
            .map(|(control, fs)| {
                let worst = fs.iter().map(|f| f.level).max().unwrap_or(Level::Ok);
                let raised: Vec<String> = fs
                    .iter()
                    .filter(|f| f.level >= Level::Warn)
                    .map(|f| format!("{} {}", f.level.title(), f.id))
                    .collect();
                EvidenceRecord {
                    inventory_id: self.system.inventory_id.clone(),
                    control_id: control.to_string(),
                    model_version: self.system.model_version.clone(),
                    check: "drift_monitoring".into(),
                    status: match worst {
                        Level::Ok => "pass",
                        Level::Warn => "warn",
                        _ => "fail",
                    }
                    .into(),
                    date: self.checked_at.date_naive(),
                    artifact: artifact.as_ref().map(|a| a.0.clone()),
                    artifact_sha256: artifact.as_ref().map(|a| a.1.clone()),
                    detail: if raised.is_empty() {
                        format!("{} signal(s) within limits", fs.len())
                    } else {
                        raised.join("; ")
                    },
                }
            })
            .collect()
    }

    pub fn to_markdown(&self) -> String {
        let mut s = String::new();
        let d = &self.decision;
        let _ = writeln!(s, "# Drift report: {}", self.system.name);
        let _ = writeln!(s);
        let _ = writeln!(
            s,
            "**Status: {}** · rollout: {} · checked {} · engine {}",
            d.status.title(),
            match d.rollout_action {
                RolloutAction::Continue => "continue",
                RolloutAction::Hold => "hold",
                RolloutAction::HaltAndRollback => "halt and roll back",
            },
            self.checked_at.format("%Y-%m-%d %H:%M UTC"),
            self.engine_version
        );
        let _ = writeln!(s);
        let counts = |l: Level| self.findings.iter().filter(|f| f.level == l).count();
        let _ = writeln!(
            s,
            "{} critical, {} alert, {} warning, {} within limits.{}",
            counts(Level::Critical),
            counts(Level::Alert),
            counts(Level::Warn),
            counts(Level::Ok),
            match d.suggested_incident {
                Some(sev) => format!(
                    " Suggested incident: **{}** (on-call confirms).",
                    sev.title()
                ),
                None => String::new(),
            }
        );
        let _ = writeln!(s);
        let _ = writeln!(s, "| | |");
        let _ = writeln!(s, "|---|---|");
        let _ = writeln!(s, "| Inventory id | {} |", self.system.inventory_id);
        let _ = writeln!(s, "| Approved model | `{}` |", self.system.model_version);
        if let Some(p) = &self.system.system_prompt_version {
            let _ = writeln!(s, "| Approved system prompt | `{p}` |");
        }
        let _ = writeln!(
            s,
            "| Tier | {} → **{}**{} |",
            self.tiers.regulatory,
            self.tiers.effective,
            self.tiers
                .from_eval_report
                .map(|t| format!(" (eval report: {t})"))
                .unwrap_or_default()
        );
        let win = |w: &WindowInfo| {
            format!(
                "{} live events, {} canary runs, {} to {} (`{}`, sha256 {}…)",
                w.window.traffic_events,
                w.window.canary_events,
                w.window
                    .start
                    .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                    .unwrap_or("-".into()),
                w.window
                    .end
                    .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                    .unwrap_or("-".into()),
                w.source,
                w.sha256.get(..12).unwrap_or(&w.sha256)
            )
        };
        let _ = writeln!(s, "| Reference | {} |", win(&self.reference));
        let _ = writeln!(s, "| Checked window | {} |", win(&self.current));
        if let Some(e) = &self.eval_report {
            let _ = writeln!(
                s,
                "| Evaluation report | {} for `{}` on {} (`{}`) |",
                e.outcome, e.model_version, e.generated_on, e.source
            );
        }
        let _ = writeln!(s);

        if !d.actions.is_empty() {
            let _ = writeln!(s, "## Actions");
            let _ = writeln!(s);
            let _ = writeln!(s, "| Owner | Action | Controls |");
            let _ = writeln!(s, "|---|---|---|");
            for a in &d.actions {
                let _ = writeln!(
                    s,
                    "| {} | {} | {} |",
                    a.owner,
                    a.action,
                    a.control_ids.join(", ")
                );
            }
            let _ = writeln!(s);
        }

        let raised: Vec<&Finding> = self
            .findings
            .iter()
            .filter(|f| f.level > Level::Ok)
            .collect();
        if !raised.is_empty() {
            let _ = writeln!(s, "## Findings");
            let _ = writeln!(s);
            let _ = writeln!(s, "| Level | Area | Signal | Detail | Controls |");
            let _ = writeln!(s, "|---|---|---|---|---|");
            for f in raised {
                let mut detail = f.detail.replace('|', "\\|");
                if f.fail_closed {
                    detail.push_str(" *(fail closed)*");
                }
                if let Some(a) = &f.acknowledged_by {
                    detail.push_str(&format!(" *(acknowledged by {a})*"));
                }
                let _ = writeln!(
                    s,
                    "| {} | {} | {} | {} | {} |",
                    f.level.title(),
                    f.family.title(),
                    f.title,
                    detail,
                    f.control_ids.join(", ")
                );
            }
            let _ = writeln!(s);
        }

        let ok: Vec<&Finding> = self
            .findings
            .iter()
            .filter(|f| f.level == Level::Ok)
            .collect();
        if !ok.is_empty() {
            let _ = writeln!(s, "## Within limits");
            let _ = writeln!(s);
            for fam in [
                Family::Integrity,
                Family::Governance,
                Family::Safety,
                Family::Input,
                Family::Output,
                Family::Oversight,
            ] {
                let names: Vec<String> = ok
                    .iter()
                    .filter(|f| f.family == fam)
                    .map(|f| f.title.clone())
                    .collect();
                if !names.is_empty() {
                    let _ = writeln!(s, "- **{}:** {}", fam.title(), names.join("; "));
                }
            }
            let _ = writeln!(s);
        }

        if !d.acknowledgement_notes.is_empty() {
            let _ = writeln!(s, "## Acknowledgements (GOV-08)");
            let _ = writeln!(s);
            for n in &d.acknowledgement_notes {
                let _ = writeln!(s, "- {n}");
            }
            let _ = writeln!(s);
        }
        let _ = writeln!(s, "## Known limitations and deviations");
        let _ = writeln!(s);
        if self.deviations.is_empty() {
            let _ = writeln!(s, "- None: tier defaults applied.");
        }
        for w in &self.deviations {
            let _ = writeln!(s, "- {w}");
        }
        let _ = writeln!(
            s,
            "- Thresholds: PSI warn {} / alert {}, JS warn {} / alert {}, α = {}, sustained input drift {} h, rates compared using {}.",
            self.policy.psi_warn,
            self.policy.psi_alert,
            self.policy.js_warn,
            self.policy.js_alert,
            self.policy.alpha,
            self.policy.sustain_hours,
            if self.policy.strict_ci { "the 95% Wilson bound" } else { "point estimates" }
        );
        s
    }
}
