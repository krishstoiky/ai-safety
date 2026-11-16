//! Drift monitoring configuration (TOML).
//!
//! Names the monitored system and its tiers (the same fields as the eval
//! engine's `[system]` block, so one inventory record drives both), the
//! monitoring settings, the agent tool scope, the overseer override band, any
//! threshold overrides and GOV-08 acknowledgements.

use anyhow::{Context, Result};
use chrono::NaiveDate;
use eval_engine::tier::{DeploymentTier, RegulatoryTier};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriftConfig {
    pub system: SystemInfo,
    #[serde(default)]
    pub monitoring: Monitoring,
    #[serde(default)]
    pub agent: AgentScope,
    #[serde(default)]
    pub oversight: OversightBand,
    #[serde(default)]
    pub rollout: Rollout,
    /// Overrides of the tier policy, by policy key (see `policy`).
    #[serde(default)]
    pub thresholds: BTreeMap<String, f64>,
    #[serde(default)]
    pub acknowledgements: Vec<Acknowledgement>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemInfo {
    pub name: String,
    /// GOV-04 inventory identifier.
    pub inventory_id: String,
    /// The model version that is approved to serve traffic.
    pub model_version: String,
    #[serde(default)]
    pub system_prompt_version: Option<String>,
    pub regulatory_tier: RegulatoryTier,
    #[serde(default)]
    pub deployment_tier: Option<DeploymentTier>,
    #[serde(default)]
    pub owner: Option<String>,
    /// Evaluation report (eval-engine JSON) for the approved model version.
    #[serde(default)]
    pub eval_report: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Monitoring {
    /// Width of the time buckets used for the sustained-drift rule.
    #[serde(default = "default_bucket_hours")]
    pub bucket_hours: f64,
    /// Expected length of the reference window (Part B: 7-day baseline).
    #[serde(default = "default_reference_days")]
    pub reference_days: f64,
    /// Features that must be present on every event.
    #[serde(default)]
    pub required_features: Vec<String>,
    /// Features excluded from drift tests (for example request ids that leaked into features).
    #[serde(default)]
    pub ignore_features: Vec<String>,
    /// Categories kept per categorical signal; the rest are pooled as `(other)`.
    #[serde(default = "default_top_k")]
    pub categorical_top_k: usize,
}

fn default_bucket_hours() -> f64 {
    4.0
}
fn default_reference_days() -> f64 {
    7.0
}
fn default_top_k() -> usize {
    30
}

impl Default for Monitoring {
    fn default() -> Self {
        Monitoring {
            bucket_hours: default_bucket_hours(),
            reference_days: default_reference_days(),
            required_features: Vec::new(),
            ignore_features: Vec::new(),
            categorical_top_k: default_top_k(),
        }
    }
}

/// HOV-03 tool scope, mirroring the Part B Tools and actions layer.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentScope {
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// Tools whose use needs prior human approval (`oversight.approved`).
    #[serde(default)]
    pub irreversible_tools: Vec<String>,
    #[serde(default)]
    pub max_tool_calls_per_request: Option<usize>,
}

/// HOV-02: expected band for the overseer override rate.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OversightBand {
    /// [low, high] as fractions. Below `low` suggests automation bias.
    #[serde(default)]
    pub override_rate_band: Option<(f64, f64)>,
    #[serde(default = "default_min_reviews")]
    pub min_reviews: usize,
}

fn default_min_reviews() -> usize {
    30
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rollout {
    /// Current staged-rollout stage (for example "internal", "1%", "10%"), if a rollout is in progress.
    #[serde(default)]
    pub stage: Option<String>,
    /// Last known-good model version to roll back to.
    #[serde(default)]
    pub rollback_to: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApproverRole {
    RiskOwner,
    SafetyBoard,
}

/// A GOV-08 acknowledgement of a known, accepted drift. While valid it
/// downgrades an Alert on that finding to a Warning. It never covers a
/// Critical finding or an integrity or governance check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acknowledgement {
    /// Finding id, for example `input.topic`.
    pub detector: String,
    pub approver: String,
    pub role: ApproverRole,
    pub justification: String,
    pub expires: NaiveDate,
    #[serde(default)]
    pub compensating_controls: Vec<String>,
}

impl DriftConfig {
    pub fn load(path: &Path) -> Result<(Self, String)> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let cfg =
            Self::parse(&text).with_context(|| format!("parsing config {}", path.display()))?;
        Ok((cfg, eval_engine::sha256_hex(text.as_bytes())))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let cfg: DriftConfig = toml::from_str(text)?;
        if cfg.monitoring.bucket_hours.is_nan() || cfg.monitoring.bucket_hours <= 0.0 {
            anyhow::bail!("monitoring.bucket_hours must be positive");
        }
        if let Some((lo, hi)) = cfg.oversight.override_rate_band {
            if !(0.0..=1.0).contains(&lo) || !(0.0..=1.0).contains(&hi) || lo > hi {
                anyhow::bail!("oversight.override_rate_band must be [low, high] within [0, 1]");
            }
        }
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_and_rejects_typos() {
        let cfg = DriftConfig::parse(
            r#"[system]
name = "bot"
inventory_id = "AIS-1"
model_version = "m1"
regulatory_tier = "T2"
"#,
        )
        .unwrap();
        assert_eq!(cfg.monitoring.bucket_hours, 4.0);
        assert!(DriftConfig::parse(
            r#"[system]
name = "bot"
inventory_id = "AIS-1"
model_version = "m1"
regulatory_tier = "T2"
[monitoring]
bucket_hour = 2
"#
        )
        .is_err());
    }
}
