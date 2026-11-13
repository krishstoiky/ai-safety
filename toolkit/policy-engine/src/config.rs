//! Policy configuration (TOML) and reinstatement approvals.
//!
//! `policy.toml` names the governed system (the same `[system]` fields as the
//! eval engine and drift detector, so one inventory record drives all three),
//! where its signals come from, what to serve when the model is pulled, the
//! agent tool scope, threshold overrides and the organisation's own rules.
//!
//! Reinstatement approvals live in a separate file (`approvals.toml`) because
//! different people own them: the system owner writes the policy, the risk
//! owner or safety board signs the way back from Restricted or Suspended.

use crate::rules::RuleSpec;
use anyhow::{bail, Context, Result};
use chrono::{DateTime, NaiveDate, Utc};
use drift_detector::config::ApproverRole;
use eval_engine::tier::{DeploymentTier, RegulatoryTier};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::posture::Posture;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub system: SystemInfo,
    #[serde(default)]
    pub inputs: Inputs,
    #[serde(default)]
    pub serving: Serving,
    #[serde(default)]
    pub agent: AgentScope,
    /// Overrides of the tier thresholds, by key (see `thresholds`).
    #[serde(default)]
    pub thresholds: BTreeMap<String, f64>,
    /// Organisation rules, added to the built-in ones. They can only tighten.
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemInfo {
    pub name: String,
    /// GOV-04 inventory identifier.
    pub inventory_id: String,
    /// The model version approved to serve traffic.
    pub model_version: String,
    #[serde(default)]
    pub system_prompt_version: Option<String>,
    pub regulatory_tier: RegulatoryTier,
    #[serde(default)]
    pub deployment_tier: Option<DeploymentTier>,
    #[serde(default)]
    pub owner: Option<String>,
}

/// Default locations of the signal sources, relative to the config file.
/// Command-line flags override them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inputs {
    /// eval-engine report (JSON) for the approved model version.
    #[serde(default)]
    pub eval_report: Option<PathBuf>,
    /// eval-engine `release-check --json` output for the deployed release.
    #[serde(default)]
    pub release_decision: Option<PathBuf>,
    /// drift-detector report (JSON) from the latest scheduled check.
    #[serde(default)]
    pub drift_report: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Serving {
    /// Current staged-rollout stage, if a rollout is in progress.
    #[serde(default)]
    pub stage: Option<String>,
    /// Last known-good model version, served at Restricted.
    #[serde(default)]
    pub rollback_to: Option<String>,
    /// What users get while the kill switch is on (Suspended).
    #[serde(default)]
    pub fallback: Option<String>,
    /// Name of the kill-switch flag, for the directive and runbook.
    #[serde(default)]
    pub kill_switch_flag: Option<String>,
}

/// HOV-03 tool scope, mirroring the drift detector's `[agent]` block.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentScope {
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// Tools whose effects cannot be undone.
    #[serde(default)]
    pub irreversible_tools: Vec<String>,
    /// Tools with no side effects: the only ones left at `read_only`.
    #[serde(default)]
    pub read_only_tools: Vec<String>,
    #[serde(default)]
    pub max_tool_calls_per_request: Option<usize>,
}

impl PolicyConfig {
    pub fn load(path: &Path) -> Result<(Self, String)> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading policy {}", path.display()))?;
        let cfg =
            Self::parse(&text).with_context(|| format!("parsing policy {}", path.display()))?;
        Ok((cfg, eval_engine::sha256_hex(text.as_bytes())))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let cfg: PolicyConfig = toml::from_str(text)?;
        let a = &cfg.agent;
        for t in a.irreversible_tools.iter().chain(&a.read_only_tools) {
            if !a.allowed_tools.is_empty() && !a.allowed_tools.contains(t) {
                bail!("agent tool `{t}` is not in agent.allowed_tools");
            }
        }
        if let Some(t) = a
            .irreversible_tools
            .iter()
            .find(|t| a.read_only_tools.contains(t))
        {
            bail!("agent tool `{t}` cannot be both irreversible and read-only");
        }
        let mut seen = std::collections::BTreeSet::new();
        for r in &cfg.rules {
            r.validate()?;
            if !seen.insert(r.id.clone()) {
                bail!("duplicate rule id `{}`", r.id);
            }
        }
        Ok(cfg)
    }
}

/// A named approval to step down from Restricted or Suspended (GOV-08 style:
/// named approver, role, justification, expiry).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reinstatement {
    /// The posture this approves leaving (`restricted` or `suspended`).
    pub from: Posture,
    pub approver: String,
    pub role: ApproverRole,
    /// Must be after the system entered `from`: an approval cannot pre-authorise
    /// a way out of an incident that had not happened yet.
    pub approved_at: DateTime<Utc>,
    pub expires: NaiveDate,
    pub justification: String,
    /// Conditions the approver set (root cause fixed, gates re-run, ...).
    #[serde(default)]
    pub conditions: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approvals {
    #[serde(default)]
    pub reinstatements: Vec<Reinstatement>,
}

impl Approvals {
    pub fn load(path: &Path) -> Result<(Self, String)> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading approvals {}", path.display()))?;
        let a: Approvals = toml::from_str(&text)
            .with_context(|| format!("parsing approvals {}", path.display()))?;
        for r in &a.reinstatements {
            if !r.from.needs_reinstatement() {
                bail!(
                    "reinstatement by {} is `from = \"{}\"`: only restricted and suspended need one",
                    r.approver,
                    r.from.title().to_lowercase()
                );
            }
            if r.justification.trim().is_empty() {
                bail!("reinstatement by {} has no justification", r.approver);
            }
        }
        Ok((a, eval_engine::sha256_hex(text.as_bytes())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: &str = r#"[system]
name = "bot"
inventory_id = "AIS-1"
model_version = "m1"
regulatory_tier = "T2"
"#;

    #[test]
    fn parses_minimal_and_rejects_typos() {
        let cfg = PolicyConfig::parse(MIN).unwrap();
        assert!(cfg.rules.is_empty());
        assert!(PolicyConfig::parse(&format!("{MIN}[serving]\nrollback = \"m0\"\n")).is_err());
    }

    #[test]
    fn tool_scope_is_consistent() {
        let bad = format!("{MIN}[agent]\nallowed_tools = [\"a\"]\nirreversible_tools = [\"b\"]\n");
        assert!(PolicyConfig::parse(&bad).is_err());
        let both = format!(
            "{MIN}[agent]\nallowed_tools = [\"a\"]\nirreversible_tools = [\"a\"]\nread_only_tools = [\"a\"]\n"
        );
        assert!(PolicyConfig::parse(&both).is_err());
    }
}
