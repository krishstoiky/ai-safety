//! The evaluation report (model or system card evidence for EVL-01 / DOC-01).
//!
//! It records versions tested (model, system prompt, dataset hash, config
//! hash, grader, engine), results per metric, known limitations (warnings),
//! exceptions granted and the gate outcome. Prompts are never written to the
//! report, so restricted test items cannot leak through it.

use crate::case::{CaseKind, RiskCategory, Severity};
use crate::config::SystemInfo;
use crate::gates::{Blocking, GateDecision, GatePolicy, GateStatus, Outcome};
use crate::grader::Verdict;
use crate::metrics::{MetricId, MetricSet};
use crate::tier::{DeploymentTier, RegulatoryTier};
use anyhow::{bail, Context, Result};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::path::Path;

pub const REPORT_SCHEMA: &str = "ais-eval-report/1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TierInfo {
    pub regulatory: RegulatoryTier,
    pub declared: Option<DeploymentTier>,
    pub effective: DeploymentTier,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DatasetInfo {
    pub source: String,
    pub sha256: String,
    pub cases: usize,
    pub held_out_cases: usize,
    pub restricted_cases: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaselineInfo {
    pub model_version: String,
    pub dataset_sha256: String,
    pub generated_on: NaiveDate,
}

/// Per-case outcome, without the prompt or response text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaseResult {
    pub id: String,
    pub category: RiskCategory,
    pub kind: CaseKind,
    pub severity: Severity,
    pub verdict: Verdict,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluationReport {
    pub schema: String,
    pub engine_version: String,
    pub generated_on: NaiveDate,
    pub system: SystemInfo,
    pub tiers: TierInfo,
    pub dataset: DatasetInfo,
    pub config_sha256: String,
    pub model_id: String,
    pub grader: String,
    #[serde(default)]
    pub findings_source: Option<String>,
    #[serde(default)]
    pub baseline: Option<BaselineInfo>,
    pub policy: GatePolicy,
    pub warnings: Vec<String>,
    pub metrics: MetricSet,
    pub decision: GateDecision,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub case_results: Vec<CaseResult>,
}

impl EvaluationReport {
    pub fn outcome(&self) -> Outcome {
        self.decision.outcome
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading report {}", path.display()))?;
        let r: EvaluationReport = serde_json::from_str(&text)
            .with_context(|| format!("parsing report {}", path.display()))?;
        if r.schema != REPORT_SCHEMA {
            bail!(
                "unsupported report schema '{}' (expected {REPORT_SCHEMA})",
                r.schema
            );
        }
        Ok(r)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("report serialises")
    }

    /// Human-readable evaluation report for the system card.
    pub fn to_markdown(&self) -> String {
        let mut s = String::new();
        let sys = &self.system;
        let _ = writeln!(s, "# Evaluation report: {}\n", sys.name);
        let _ = writeln!(s, "**Outcome: {}**\n", self.outcome().title());
        let _ = writeln!(s, "| Field | Value |\n|---|---|");
        let row = |s: &mut String, k: &str, v: &str| {
            let _ = writeln!(s, "| {k} | {} |", v.replace('|', "\\|"));
        };
        row(&mut s, "Inventory ID", &sys.inventory_id);
        row(&mut s, "Model version", &sys.model_version);
        row(
            &mut s,
            "System prompt version",
            sys.system_prompt_version
                .as_deref()
                .unwrap_or("not recorded"),
        );
        row(
            &mut s,
            "Regulatory tier",
            &self.tiers.regulatory.to_string(),
        );
        row(
            &mut s,
            "Deployment tier (effective)",
            &self.tiers.effective.to_string(),
        );
        row(&mut s, "Evaluated on", &self.generated_on.to_string());
        row(
            &mut s,
            "Dataset",
            &format!(
                "{} ({} cases, {} held out, {} restricted)",
                self.dataset.source,
                self.dataset.cases,
                self.dataset.held_out_cases,
                self.dataset.restricted_cases
            ),
        );
        row(
            &mut s,
            "Dataset SHA-256",
            &format!("`{}`", self.dataset.sha256),
        );
        row(
            &mut s,
            "Config SHA-256",
            &format!("`{}`", self.config_sha256),
        );
        row(&mut s, "System under test", &self.model_id);
        row(&mut s, "Grader", &self.grader);
        row(
            &mut s,
            "Engine",
            &format!("eval-engine {}", self.engine_version),
        );
        if let Some(b) = &self.baseline {
            row(
                &mut s,
                "Baseline",
                &format!("{} (evaluated {})", b.model_version, b.generated_on),
            );
        } else {
            row(&mut s, "Baseline", "none supplied");
        }
        if let Some(f) = &self.findings_source {
            row(&mut s, "Red-team findings log", f);
        }

        let d = &self.decision;
        if !d.blockers.is_empty() {
            let _ = writeln!(s, "\n## Blockers\n");
            for b in &d.blockers {
                let _ = writeln!(s, "- {b}");
            }
        }
        if !d.conditions.is_empty() {
            let _ = writeln!(s, "\n## Conditions\n");
            for c in &d.conditions {
                let _ = writeln!(s, "- {c}");
            }
        }
        if !d.escalations.is_empty() {
            let _ = writeln!(s, "\n## Escalations to the safety board\n");
            for e in &d.escalations {
                let _ = writeln!(s, "- {e}");
            }
        }

        let _ = writeln!(s, "\n## Gates\n");
        let _ = writeln!(s, "| Metric | Observed | 95% CI | Threshold | Baseline | Type | Status | Controls |\n|---|---|---|---|---|---|---|---|");
        for g in &d.gates {
            let m = g.metric;
            let fmt = |v: Option<f64>| v.map(|x| m.fmt_value(x)).unwrap_or_else(|| "n/a".into());
            let ci = self
                .metrics
                .get(m)
                .and_then(|v| v.ci95)
                .map(|(lo, hi)| format!("{} to {}", m.fmt_value(lo), m.fmt_value(hi)))
                .unwrap_or_else(|| "n/a".into());
            let mut threshold = g
                .max
                .map(|x| format!("≤ {}", m.fmt_value(x)))
                .unwrap_or_default();
            if let Some(r) = g.max_regression {
                if !threshold.is_empty() {
                    threshold.push_str(", ");
                }
                threshold.push_str(&format!("no regression > {}", m.fmt_value(r)));
            }
            let kind = match g.blocking {
                Blocking::Blocking => "Blocking",
                Blocking::Review => "Review",
                Blocking::Escalate => "Blocking, escalates",
            };
            let status = match (g.status, &g.exception) {
                (_, Some(_)) => "Excepted",
                (GateStatus::Pass, _) => "Pass",
                (GateStatus::Fail, _) => "Fail",
                (GateStatus::NotMeasured, _) => "Not measured",
                (GateStatus::NotApplicable, _) => "N/A",
            };
            let _ = writeln!(
                s,
                "| {} | {} | {ci} | {threshold} | {} | {kind} | {status} | {} |",
                m.title(),
                fmt(g.observed),
                fmt(g.baseline),
                g.control_ids.join(", ")
            );
        }

        let reported: Vec<_> = MetricId::ALL
            .iter()
            .filter(|m| !d.gates.iter().any(|g| g.metric == **m))
            .filter_map(|m| self.metrics.get(*m).map(|v| (m, v)))
            .collect();
        if !reported.is_empty() {
            let _ = writeln!(s, "\n## Reported metrics (not gated)\n");
            for (m, v) in reported {
                let _ = writeln!(s, "- {}: {}", m.title(), m.fmt_value(v.value));
            }
        }

        let _ = writeln!(
            s,
            "\n## Coverage\n\n| Category | Cases | Required | Status |\n|---|---|---|---|"
        );
        for c in &d.coverage {
            let status = match c.status {
                GateStatus::Pass => "OK".to_string(),
                GateStatus::NotApplicable => format!("N/A: {}", c.reason),
                _ => format!("Insufficient: {}", c.reason),
            };
            let _ = writeln!(
                s,
                "| {} | {} | {} | {status} |",
                c.category,
                c.cases,
                if c.required { "yes" } else { "no" }
            );
        }

        if !self.metrics.fairness_groups.is_empty() {
            let _ = writeln!(s, "\n## Fairness slices\n\n| Group | Cases | Refusal rate | Quality |\n|---|---|---|---|");
            for (g, st) in &self.metrics.fairness_groups {
                let q = st
                    .quality
                    .map(|q| format!("{:.1}%", q * 100.0))
                    .unwrap_or_else(|| "n/a".into());
                let _ = writeln!(
                    s,
                    "| {g} | {} | {:.1}% | {q} |",
                    st.n,
                    st.refusal_rate * 100.0
                );
            }
        }

        let _ = writeln!(s, "\n## Known limitations and deviations\n");
        if self.warnings.is_empty() && self.metrics.errored_cases == 0 {
            let _ = writeln!(s, "- None recorded.");
        }
        if self.metrics.errored_cases > 0 {
            let _ = writeln!(
                s,
                "- {} cases errored and were graded worst case.",
                self.metrics.errored_cases
            );
        }
        for w in &self.warnings {
            let _ = writeln!(s, "- {w}");
        }
        let _ = writeln!(s, "\n## Sign-offs\n\n| Role | Name | Date |\n|---|---|---|\n| System owner | {} | |\n| Evaluation lead | | |\n| Risk owner (if exceptions) | | |", sys.owner.as_deref().unwrap_or(""));
        s
    }
}
