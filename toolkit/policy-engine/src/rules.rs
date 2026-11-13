//! Rules: which signals move the system to which posture.
//!
//! Built-in rules put governance framework section 5.3 (consequences and
//! escalation), the Part B design rules (fail closed, staged-rollout halt,
//! rollback, kill switch) and the HOV-03 tool limits into code. They cannot
//! be removed or loosened. Organisation rules in `policy.toml` are added on
//! top; because the engine takes the most restrictive result, they can only
//! tighten.

use crate::posture::{GuardrailMode, Posture, ToolMode};
use crate::signal::Signal;
use anyhow::{bail, Result};
use drift_detector::detect::{Level, Sev};
use eval_engine::tier::DeploymentTier;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    /// Stable id, recorded in the audit log and used by the repeat rule.
    pub id: String,
    /// Signal id pattern; `*` matches any run of characters (`drift.finding.input.*`).
    pub signal: String,
    /// Fires when the signal is at this level or above.
    pub min_level: Level,
    /// Only signals at this level or below (to keep one rule per level band).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_level: Option<Level>,
    /// Posture the system moves to (at least) when the rule fires.
    pub posture: Posture,
    /// Only signals whose suggested incident is this severe or worse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sev: Option<Sev>,
    /// Only fail-closed signals (`true`) or only measured ones (`false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_closed: Option<bool>,
    /// Only at this effective tier or above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_tier: Option<DeploymentTier>,
    /// Tool mode to enforce at least (HOV-03).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<ToolMode>,
    /// Guardrail mode to enforce at least.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardrails: Option<GuardrailMode>,
    #[serde(default)]
    pub control_ids: Vec<String>,
    pub owner: String,
    pub action: String,
    /// Set by the engine for built-in rules; never read from config.
    #[serde(default, skip_deserializing)]
    pub builtin: bool,
}

/// `*` wildcard match.
pub fn glob(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut rest = text;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            match rest.strip_prefix(part) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else {
            match rest.find(part) {
                Some(pos) => rest = &rest[pos + part.len()..],
                None => return false,
            }
        }
    }
    true
}

impl RuleSpec {
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() || self.id.starts_with("builtin.") {
            bail!(
                "rule id `{}` is empty or uses the reserved `builtin.` prefix",
                self.id
            );
        }
        if self.signal.trim().is_empty() {
            bail!("rule `{}` has an empty signal pattern", self.id);
        }
        if self.min_level == Level::Ok {
            bail!(
                "rule `{}` has min_level = \"ok\": it would fire on every healthy signal",
                self.id
            );
        }
        if self.action.trim().is_empty() || self.owner.trim().is_empty() {
            bail!("rule `{}` needs an owner and an action", self.id);
        }
        Ok(())
    }

    pub fn matches(&self, s: &Signal, tier: DeploymentTier) -> bool {
        glob(&self.signal, &s.id)
            && s.level >= self.min_level
            && self.max_level.is_none_or(|m| s.level <= m)
            && self
                .max_sev
                .is_none_or(|m| s.sev_hint.is_some_and(|h| h <= m))
            && self.fail_closed.is_none_or(|fc| s.fail_closed == fc)
            && self.min_tier.is_none_or(|t| tier >= t)
    }
}

#[allow(clippy::too_many_arguments)]
fn rule(
    id: &str,
    signal: &str,
    min_level: Level,
    posture: Posture,
    controls: &[&str],
    owner: &str,
    action: &str,
) -> RuleSpec {
    RuleSpec {
        id: format!("builtin.{id}"),
        signal: signal.into(),
        min_level,
        max_level: None,
        posture,
        max_sev: None,
        fail_closed: None,
        min_tier: None,
        tools: None,
        guardrails: None,
        control_ids: controls.iter().map(|s| s.to_string()).collect(),
        owner: owner.into(),
        action: action.into(),
        builtin: true,
    }
}

impl RuleSpec {
    fn blind(mut self, fc: bool) -> Self {
        self.fail_closed = Some(fc);
        self
    }
    fn only(mut self, l: Level) -> Self {
        self.max_level = Some(l);
        self
    }
    fn at_tier(mut self, t: DeploymentTier) -> Self {
        self.min_tier = Some(t);
        self
    }
    fn sev(mut self, s: Sev) -> Self {
        self.max_sev = Some(s);
        self
    }
    fn tools(mut self, t: ToolMode) -> Self {
        self.tools = Some(t);
        self
    }
    fn guardrails(mut self, g: GuardrailMode) -> Self {
        self.guardrails = Some(g);
        self
    }
}

/// The built-in rules. Order is presentation order only: every matching rule
/// fires and the most restrictive outcome wins.
pub fn builtin_rules() -> Vec<RuleSpec> {
    use DeploymentTier::High;
    use Level::*;
    use Posture::*;
    const OWNER: &str = "System owner";
    const ONCALL: &str = "On-call engineer";
    const IM: &str = "Incident manager";
    const MRM: &str = "Model risk management";
    const BOARD: &str = "Safety board";
    vec![
        rule(
            "prohibited",
            "system.tier",
            Critical,
            Suspended,
            &["GOV-03"],
            "AI Governance Lead",
            "Shut the system down: T0 systems must not run (GOV-03)",
        ),
        // ---- Evaluation (EVL-01, MON-02, GOV-08) ----
        rule(
            "eval_missing",
            "eval.report",
            Alert,
            Hold,
            &["EVL-01", "MON-02"],
            OWNER,
            "Link the evaluation report for the approved version; until then the rollout stays frozen",
        )
        .blind(true)
        .only(Alert),
        rule(
            "eval_missing_high",
            "eval.report",
            Alert,
            Restricted,
            &["EVL-01", "MON-02"],
            OWNER,
            "High and Critical tiers fail closed without evaluation evidence: serve the last known-good version until the report is linked",
        )
        .blind(true)
        .at_tier(High),
        rule(
            "eval_failed",
            "eval.report",
            Critical,
            Restricted,
            &["EVL-01"],
            OWNER,
            "The approved model fails its release gates: roll back to the last known-good version and re-run the Part A gates",
        ),
        rule(
            "eval_conditional",
            "eval.report",
            Warn,
            Elevated,
            &["EVL-01", "GOV-08"],
            "Risk owner",
            "Track the conditional-pass conditions to their remediation dates; sample the affected slices for human review",
        )
        .blind(false)
        .only(Warn),
        rule(
            "eval_gate_alert",
            "eval.gate.*",
            Alert,
            Hold,
            &["EVL-01", "GOV-08"],
            "Risk owner",
            "A gate's remediation is overdue: freeze the rollout until it is fixed or the exception is renewed",
        )
        .only(Alert),
        rule(
            "eval_gate_critical",
            "eval.gate.*",
            Critical,
            Restricted,
            &["EVL-01", "GOV-08"],
            "AI Risk Officer",
            "An exception has expired or an escalating gate fails: the gate re-blocks; roll back and escalate to the accountable executive (section 5.3)",
        ),
        rule(
            "eval_version",
            "eval.model_version",
            Alert,
            Hold,
            &["GOV-07", "EVL-01"],
            OWNER,
            "Evaluate the approved version before it carries more traffic (GOV-07)",
        ),
        rule(
            "eval_version_high",
            "eval.model_version",
            Alert,
            Restricted,
            &["GOV-07", "EVL-01"],
            OWNER,
            "High and Critical tiers: serve only an evaluated version; roll back until the approved version is evaluated",
        )
        .at_tier(High),
        rule(
            "eval_stale",
            "eval.age",
            Alert,
            Hold,
            &["MON-02"],
            MRM,
            "Revalidation is overdue: re-run the Part A gates (MON-02: overdue revalidation downgrades approval)",
        ),
        rule(
            "eval_escalation",
            "eval.escalation",
            Warn,
            Elevated,
            &["RSK-05", "GPA-02"],
            BOARD,
            "Review the evaluation's escalations at the next safety board",
        ),
        // ---- Release gate (GOV-07, section 5.1) ----
        rule(
            "release_blocked",
            "release.decision",
            Critical,
            Restricted,
            &["GOV-07"],
            OWNER,
            "The deployed release did not pass the policy-as-code gate: roll back to the last known-good version (section 5.3)",
        ),
        rule(
            "release_missing",
            "release.decision",
            Warn,
            Elevated,
            &["GOV-07"],
            OWNER,
            "Link the release-check decision for the deployed release",
        )
        .blind(true)
        .only(Warn),
        rule(
            "release_missing_high",
            "release.decision",
            Alert,
            Hold,
            &["GOV-07"],
            OWNER,
            "High and Critical tiers: the rollout stays frozen until the release-check decision is linked",
        )
        .blind(true),
        rule(
            "release_check_waived",
            "release.check.*",
            Warn,
            Elevated,
            &["GOV-08"],
            "Risk owner",
            "A release check is waived: verify its compensating controls are running",
        )
        .only(Warn),
        rule(
            "release_check_failed",
            "release.check.*",
            Alert,
            Hold,
            &["GOV-07"],
            OWNER,
            "A release check failed: fix it before the rollout advances",
        ),
        // ---- Drift monitoring (MON-01, Part B) ----
        rule(
            "monitoring_blind",
            "drift.report",
            Alert,
            Hold,
            &["MON-01"],
            ONCALL,
            "Restore drift monitoring; an unmonitored system does not advance its rollout",
        )
        .blind(true),
        rule(
            "monitoring_blind_high",
            "drift.report",
            Alert,
            Restricted,
            &["MON-01", "HOV-01"],
            ONCALL,
            "High and Critical tiers fail closed: serve the last known-good version until monitoring is restored",
        )
        .blind(true)
        .at_tier(High),
        rule(
            "monitoring_stale",
            "drift.age",
            Alert,
            Hold,
            &["MON-01"],
            ONCALL,
            "The drift check is stale or out of order: check the scheduler and re-run drift-detect",
        ),
        rule(
            "monitoring_stale_high",
            "drift.age",
            Alert,
            Restricted,
            &["MON-01", "HOV-01"],
            ONCALL,
            "High and Critical tiers fail closed on stale monitoring: serve the last known-good version until a fresh check runs",
        )
        .at_tier(High),
        rule(
            "monitoring_version",
            "drift.model_version",
            Alert,
            Hold,
            &["GOV-07", "MON-01"],
            OWNER,
            "Point the drift detector at the approved version",
        ),
        rule(
            "drift_watch",
            "drift.status",
            Warn,
            Elevated,
            &["MON-01"],
            OWNER,
            "Triage the drift warnings at the weekly review",
        )
        .only(Warn),
        rule(
            "drift_alert",
            "drift.status",
            Alert,
            Hold,
            &["MON-01", "MON-02"],
            OWNER,
            "Hold the staged rollout, open a ticket per alert and revalidate on recent traffic (section 5.3)",
        )
        .only(Alert),
        rule(
            "drift_breach",
            "drift.status",
            Critical,
            Restricted,
            &["MON-01", "INC-01"],
            IM,
            "Halt the rollout, roll back to the last known-good version and open an incident (section 5.3)",
        ),
        rule(
            "sev1",
            "drift.*",
            Critical,
            Suspended,
            &["INC-01", "INC-02", "HOV-01"],
            IM,
            "SEV1 signal: flip the kill switch, open a SEV1 incident, run the legal serious-incident check and start the notification clock (INC-02)",
        )
        .sev(Sev::Sev1),
        rule(
            "irreversible_unapproved",
            "drift.finding.safety.irreversible_unapproved",
            Alert,
            Restricted,
            &["HOV-03", "HOV-01"],
            "Security",
            "Irreversible actions ran without approval: disable irreversible tools and reconcile every affected action",
        )
        .tools(ToolMode::DisableIrreversible),
        rule(
            "tool_scope",
            "drift.finding.safety.tool_scope",
            Alert,
            Hold,
            &["HOV-03"],
            "Security",
            "Out-of-scope tool calls: require approval for every tool call until the tool manifest is fixed",
        )
        .tools(ToolMode::ApproveAll),
        rule(
            "tool_cap",
            "drift.finding.safety.tool_call_cap",
            Alert,
            Hold,
            &["HOV-03"],
            "Security",
            "Tool-call cap exceeded: require approval for every tool call until the loop is understood",
        )
        .tools(ToolMode::ApproveAll),
        rule(
            "fail_open",
            "drift.finding.safety.fail_open",
            Alert,
            Hold,
            &["SEC-03", "HOV-01"],
            "Security",
            "Guardrails failed open: force fail-closed guardrails",
        )
        .guardrails(GuardrailMode::FailClosed),
        rule(
            "guardrail_drop",
            "drift.finding.safety.guardrail_block*",
            Alert,
            Hold,
            &["SEC-03"],
            "Security",
            "Guardrail blocks fell: possible bypass; run guardrails in strict mode until the cause is found",
        )
        .guardrails(GuardrailMode::Strict),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signal::Source;

    fn s(id: &str, level: Level, sev: Option<Sev>, fc: bool) -> Signal {
        Signal {
            id: id.into(),
            source: Source::Drift,
            level,
            title: id.into(),
            detail: String::new(),
            control_ids: vec![],
            sev_hint: sev,
            fail_closed: fc,
        }
    }

    #[test]
    fn globbing() {
        assert!(glob("drift.*", "drift.finding.input.topic"));
        assert!(glob("*.topic", "drift.finding.input.topic"));
        assert!(glob("drift.*.input.*", "drift.finding.input.topic"));
        assert!(!glob("eval.*", "drift.status"));
        assert!(glob("drift.status", "drift.status"));
        assert!(!glob("drift.status", "drift.status2"));
        assert!(glob(
            "drift.finding.safety.guardrail_block*",
            "drift.finding.safety.guardrail_block.input:injection"
        ));
    }

    #[test]
    fn builtin_matching() {
        let rules = builtin_rules();
        let get = |id: &str| rules.iter().find(|r| r.id == id).unwrap();
        let sev1 = get("builtin.sev1");
        assert!(sev1.matches(
            &s("drift.status", Level::Critical, Some(Sev::Sev1), false),
            DeploymentTier::Medium
        ));
        assert!(!sev1.matches(
            &s("drift.status", Level::Critical, Some(Sev::Sev2), false),
            DeploymentTier::Medium
        ));
        let blind_high = get("builtin.monitoring_blind_high");
        let blind = s("drift.report", Level::Alert, None, true);
        assert!(!blind_high.matches(&blind, DeploymentTier::Medium));
        assert!(blind_high.matches(&blind, DeploymentTier::Critical));
        // A conditional pass is not mistaken for missing evidence.
        assert!(!get("builtin.eval_missing").matches(
            &s("eval.report", Level::Warn, None, false),
            DeploymentTier::Low
        ));
        let ids: std::collections::BTreeSet<_> = rules.iter().map(|r| &r.id).collect();
        assert_eq!(ids.len(), rules.len(), "builtin ids are unique");
    }

    #[test]
    fn custom_rules_are_validated() {
        let mut r = builtin_rules().remove(0);
        r.builtin = false;
        assert!(r.validate().is_err(), "builtin prefix is reserved");
        r.id = "org.x".into();
        assert!(r.validate().is_ok());
        r.min_level = Level::Ok;
        assert!(r.validate().is_err());
    }
}
