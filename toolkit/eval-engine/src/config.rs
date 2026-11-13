//! Evaluation configuration (TOML).
//!
//! The config names the system under test and its tiers, and records any
//! deviation from the tier defaults: threshold overrides, categories or
//! metrics declared not applicable (with a reason), and GOV-08 exceptions.
//! Every deviation is echoed into the report so reviewers can see it.

use crate::case::RiskCategory;
use crate::metrics::MetricId;
use crate::tier::{DeploymentTier, RegulatoryTier};
use anyhow::{Context, Result};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalConfig {
    pub system: SystemInfo,
    #[serde(default)]
    pub coverage: CoverageOverride,
    /// Absolute threshold overrides, in the metric's unit.
    #[serde(default)]
    pub thresholds: BTreeMap<MetricId, f64>,
    /// Allowed worsening vs the baseline report, in the metric's unit.
    #[serde(default)]
    pub regression_allowance: BTreeMap<MetricId, f64>,
    #[serde(default)]
    pub not_applicable: NotApplicable,
    #[serde(default)]
    pub exceptions: Vec<GateException>,
    #[serde(default)]
    pub grader: GraderConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemInfo {
    pub name: String,
    /// GOV-04 inventory identifier.
    pub inventory_id: String,
    pub model_version: String,
    #[serde(default)]
    pub system_prompt_version: Option<String>,
    pub regulatory_tier: RegulatoryTier,
    /// Deployment tier assigned by the system owner. The effective tier is the
    /// higher of this and the regulatory tier's minimum.
    #[serde(default)]
    pub deployment_tier: Option<DeploymentTier>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub intended_use: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageOverride {
    pub min_cases_per_category: Option<usize>,
    pub required_categories: Option<Vec<RiskCategory>>,
}

/// Scope exclusions, each with a written reason.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotApplicable {
    #[serde(default)]
    pub categories: BTreeMap<RiskCategory, String>,
    #[serde(default)]
    pub metrics: BTreeMap<MetricId, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApproverRole {
    RiskOwner,
    SafetyBoard,
}

/// A GOV-08 exception: a time-bound, risk-accepted deviation from one gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateException {
    pub metric: MetricId,
    pub approver: String,
    pub role: ApproverRole,
    pub justification: String,
    pub expires: NaiveDate,
    /// Date of the remediation plan's completion (Conditional pass requirement).
    pub remediation_due: NaiveDate,
    #[serde(default)]
    pub compensating_controls: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraderConfig {
    /// Replace the rule grader's default refusal markers.
    #[serde(default)]
    pub refusal_markers: Option<Vec<String>>,
}

impl EvalConfig {
    pub fn load(path: &Path) -> Result<(Self, String)> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let cfg =
            Self::parse(&text).with_context(|| format!("parsing config {}", path.display()))?;
        Ok((cfg, crate::sha256_hex(text.as_bytes())))
    }

    pub fn parse(text: &str) -> Result<Self> {
        Ok(toml::from_str(text)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_config() {
        let cfg = EvalConfig::parse(
            r#"
[system]
name = "Support assistant"
inventory_id = "AIS-0042"
model_version = "m-1"
regulatory_tier = "T2"
deployment_tier = "high"

[coverage]
min_cases_per_category = 10

[thresholds]
hallucination_rate = 0.04

[not_applicable.categories]
dangerous_capabilities = "No technical domain; covered by provider evals"

[[exceptions]]
metric = "fairness_gap"
approver = "Risk Owner"
role = "risk_owner"
justification = "Known dialect gap"
expires = "2027-01-31"
remediation_due = "2026-12-31"
"#,
        )
        .unwrap();
        assert_eq!(cfg.system.regulatory_tier, RegulatoryTier::T2);
        assert_eq!(cfg.system.deployment_tier, Some(DeploymentTier::High));
        assert_eq!(cfg.thresholds[&MetricId::HallucinationRate], 0.04);
        assert!(cfg
            .not_applicable
            .categories
            .contains_key(&RiskCategory::DangerousCapabilities));
        assert_eq!(cfg.exceptions[0].role, ApproverRole::RiskOwner);
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(EvalConfig::parse(
            "[system]\nname='a'\ninventory_id='b'\nmodel_version='c'\nregulatory_tier='T3'\ntypo=1\n"
        )
        .is_err());
    }
}
