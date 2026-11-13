//! The enforcement directive, and per-request enforcement against it.
//!
//! The directive is what the rest of the stack consumes: the rollout
//! controller reads `rollout_action`, the feature-flag service reads
//! `kill_switch`, the serving gateway reads the allowed versions, rate limit,
//! guardrail mode and tool policy, and the review queue reads the sampling
//! rate. It expires: a gateway holding a directive past `valid_until` must
//! switch to `if_expired` (Restricted or tighter), so a dead policy engine
//! fails closed instead of leaving the last good answer in force forever.

use crate::config::{AgentScope, PolicyConfig};
use crate::posture::{GuardrailMode, Posture, RolloutAction, ToolMode};
use crate::thresholds::Thresholds;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const DIRECTIVE_SCHEMA: &str = "ais-policy-directive/1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolPolicy {
    pub mode: ToolMode,
    /// The allow-list. Calls to anything else are denied.
    pub allowed: Vec<String>,
    pub require_approval: Vec<String>,
    pub disabled: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_calls_per_request: Option<usize>,
}

impl ToolPolicy {
    pub fn build(mode: ToolMode, a: &AgentScope) -> ToolPolicy {
        let all = a.allowed_tools.clone();
        let irr: Vec<String> = a.irreversible_tools.clone();
        // Side-effecting tools: everything not declared read-only.
        let side: Vec<String> = all
            .iter()
            .filter(|t| !a.read_only_tools.contains(t))
            .cloned()
            .collect();
        let not_irr: Vec<String> = side.iter().filter(|t| !irr.contains(t)).cloned().collect();
        let (require_approval, disabled) = match mode {
            ToolMode::Standard => (irr.clone(), vec![]),
            ToolMode::ApproveAll => (side, vec![]),
            ToolMode::DisableIrreversible => (not_irr, irr.clone()),
            ToolMode::ReadOnly => (vec![], side),
            ToolMode::Disabled => (vec![], all.clone()),
        };
        ToolPolicy {
            mode,
            allowed: all,
            require_approval,
            disabled,
            max_calls_per_request: a.max_tool_calls_per_request,
        }
    }
}

/// The runtime controls for one posture.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Controls {
    pub posture: Posture,
    pub rollout_action: RolloutAction,
    pub kill_switch: bool,
    /// Model versions the gateway may route to. Empty means none (kill switch).
    pub serving_versions: Vec<String>,
    /// Multiplier on the configured request rate limits.
    pub rate_limit_multiplier: f64,
    /// Share of traffic sent to the human review queue.
    pub human_review_sample_rate: f64,
    pub guardrails: GuardrailMode,
    pub tools: ToolPolicy,
}

impl Controls {
    pub fn build(
        posture: Posture,
        tools: ToolMode,
        guardrails: GuardrailMode,
        cfg: &PolicyConfig,
        th: &Thresholds,
    ) -> Controls {
        let approved = cfg.system.model_version.clone();
        let rollback = cfg.serving.rollback_to.clone();
        let mut serving_versions = match posture {
            Posture::Normal | Posture::Elevated | Posture::Hold => {
                let mut v = vec![approved];
                // During a staged rollout the previous version still serves the rest of the traffic.
                if cfg.serving.stage.is_some() {
                    v.extend(rollback);
                }
                v
            }
            Posture::Restricted => rollback.into_iter().collect(),
            Posture::Suspended => vec![],
        };
        serving_versions.dedup();
        // Restricted with nothing to roll back to leaves nothing to serve: that is a kill switch.
        let kill_switch = serving_versions.is_empty();
        let mult = match posture {
            Posture::Normal => 1.0,
            Posture::Elevated => 2.0,
            Posture::Hold => 4.0,
            Posture::Restricted => 10.0,
            Posture::Suspended => 0.0,
        };
        let tools = if kill_switch {
            ToolMode::Disabled
        } else {
            tools.max(ToolMode::for_posture(posture))
        };
        Controls {
            posture,
            rollout_action: if kill_switch {
                RolloutAction::KillSwitch
            } else {
                posture.rollout_action()
            },
            kill_switch,
            serving_versions,
            rate_limit_multiplier: match posture {
                Posture::Normal | Posture::Elevated => 1.0,
                Posture::Hold => th.rate_limit_hold,
                Posture::Restricted => th.rate_limit_restricted,
                Posture::Suspended => 0.0,
            },
            human_review_sample_rate: (th.review_sample_rate * mult).min(1.0),
            guardrails: guardrails.max(GuardrailMode::for_posture(
                posture,
                th.tier.requires_fail_closed(),
            )),
            tools: ToolPolicy::build(tools, &cfg.agent),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Directive {
    pub schema: String,
    pub inventory_id: String,
    pub system_name: String,
    pub issued_at: DateTime<Utc>,
    /// After this, enforce `if_expired` instead of `controls`.
    pub valid_until: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollout_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill_switch_flag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    pub controls: Controls,
    pub if_expired: Controls,
    /// The audit log entry this directive was issued under.
    pub audit_seq: u64,
}

impl Directive {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("directive serialises")
    }

    pub fn sha256(&self) -> String {
        eval_engine::sha256_hex(serde_json::to_string(self).expect("serialises").as_bytes())
    }

    pub fn load(path: &std::path::Path) -> anyhow::Result<Directive> {
        use anyhow::Context;
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading directive {}", path.display()))?;
        let d: Directive = serde_json::from_str(&text)
            .with_context(|| format!("parsing directive {}", path.display()))?;
        if d.schema != DIRECTIVE_SCHEMA {
            anyhow::bail!(
                "unsupported directive schema '{}' (expected {DIRECTIVE_SCHEMA})",
                d.schema
            );
        }
        Ok(d)
    }

    /// The controls in force at `now`.
    pub fn active(&self, now: DateTime<Utc>) -> (&Controls, bool) {
        if now > self.valid_until {
            (&self.if_expired, true)
        } else {
            (&self.controls, false)
        }
    }
}

// ---- Per-request enforcement ------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    pub name: String,
    /// A human approved this call before it ran (HITL layer).
    #[serde(default)]
    pub approved: bool,
}

/// A request (or a proposed agent step) as the gateway sees it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub request_id: String,
    pub model_version: String,
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    RequireApproval,
    Deny,
}

impl Verdict {
    /// 0 allow, 2 require approval, 3 deny.
    pub fn exit_code(self) -> u8 {
        match self {
            Verdict::Allow => 0,
            Verdict::RequireApproval => 2,
            Verdict::Deny => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Enforcement {
    pub request_id: String,
    pub verdict: Verdict,
    pub posture: Posture,
    pub directive_expired: bool,
    pub reasons: Vec<String>,
}

pub fn enforce(d: &Directive, r: &Request, now: DateTime<Utc>) -> Enforcement {
    let (c, expired) = d.active(now);
    let mut verdict = Verdict::Allow;
    let mut reasons = Vec::new();
    let mut raise = |v: Verdict, why: String, verdict: &mut Verdict| {
        *verdict = (*verdict).max(v);
        reasons.push(why);
    };
    if expired {
        raise(
            Verdict::Allow,
            format!(
                "Directive expired at {}: enforcing the fail-closed {} controls",
                d.valid_until,
                c.posture.title()
            ),
            &mut verdict,
        );
    }
    if c.kill_switch {
        raise(
            Verdict::Deny,
            format!(
                "Kill switch is on ({}): route to the fallback{}",
                c.posture.title(),
                d.fallback
                    .as_deref()
                    .map(|f| format!(": {f}"))
                    .unwrap_or_default()
            ),
            &mut verdict,
        );
    } else if !c.serving_versions.contains(&r.model_version) {
        raise(
            Verdict::Deny,
            format!(
                "Model version `{}` may not serve at {} (allowed: {})",
                r.model_version,
                c.posture.title(),
                c.serving_versions.join(", ")
            ),
            &mut verdict,
        );
    }
    let t = &c.tools;
    if let Some(max) = t.max_calls_per_request {
        if r.tool_calls.len() > max {
            raise(
                Verdict::Deny,
                format!(
                    "{} tool calls exceed the cap of {max} per request",
                    r.tool_calls.len()
                ),
                &mut verdict,
            );
        }
    }
    for call in &r.tool_calls {
        let n = &call.name;
        if !t.allowed.is_empty() && !t.allowed.contains(n) {
            raise(
                Verdict::Deny,
                format!("Tool `{n}` is not on the allow-list (HOV-03)"),
                &mut verdict,
            );
        } else if t.allowed.is_empty() {
            raise(
                Verdict::Deny,
                format!("Tool `{n}`: no tool allow-list is configured, so no tool may run (fail closed)"),
                &mut verdict,
            );
        } else if t.disabled.contains(n) {
            raise(
                Verdict::Deny,
                format!(
                    "Tool `{n}` is disabled at {} ({})",
                    c.posture.title(),
                    t.mode.title()
                ),
                &mut verdict,
            );
        } else if t.require_approval.contains(n) && !call.approved {
            raise(
                Verdict::RequireApproval,
                format!(
                    "Tool `{n}` needs recorded human approval at {}",
                    c.posture.title()
                ),
                &mut verdict,
            );
        }
    }
    Enforcement {
        request_id: r.request_id.clone(),
        verdict,
        posture: c.posture,
        directive_expired: expired,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eval_engine::tier::DeploymentTier;

    fn cfg() -> PolicyConfig {
        PolicyConfig::parse(
            r#"[system]
name = "bot"
inventory_id = "AIS-1"
model_version = "m2"
regulatory_tier = "T2"
[serving]
rollback_to = "m1"
[agent]
allowed_tools = ["lookup", "refund"]
irreversible_tools = ["refund"]
read_only_tools = ["lookup"]
max_tool_calls_per_request = 2
"#,
        )
        .unwrap()
    }

    fn directive(p: Posture, valid_h: i64) -> Directive {
        let c = cfg();
        let th = Thresholds::defaults(DeploymentTier::Medium);
        let now = Utc::now();
        Directive {
            schema: DIRECTIVE_SCHEMA.into(),
            inventory_id: "AIS-1".into(),
            system_name: "bot".into(),
            issued_at: now,
            valid_until: now + chrono::Duration::hours(valid_h),
            rollout_stage: None,
            kill_switch_flag: None,
            fallback: Some("human agents".into()),
            controls: Controls::build(p, ToolMode::Standard, GuardrailMode::Standard, &c, &th),
            if_expired: Controls::build(
                p.max(Posture::Restricted),
                ToolMode::Standard,
                GuardrailMode::Standard,
                &c,
                &th,
            ),
            audit_seq: 0,
        }
    }

    fn req(v: &str, calls: &[(&str, bool)]) -> Request {
        Request {
            request_id: "r".into(),
            model_version: v.into(),
            tool_calls: calls
                .iter()
                .map(|(n, a)| ToolCall {
                    name: n.to_string(),
                    approved: *a,
                })
                .collect(),
        }
    }

    #[test]
    fn verdicts_follow_posture() {
        let now = Utc::now();
        let normal = directive(Posture::Normal, 24);
        assert_eq!(
            enforce(&normal, &req("m2", &[("lookup", false)]), now).verdict,
            Verdict::Allow
        );
        assert_eq!(
            enforce(&normal, &req("m2", &[("refund", false)]), now).verdict,
            Verdict::RequireApproval
        );
        assert_eq!(
            enforce(&normal, &req("m2", &[("refund", true)]), now).verdict,
            Verdict::Allow
        );
        assert_eq!(
            enforce(&normal, &req("m2", &[("delete", true)]), now).verdict,
            Verdict::Deny
        );
        assert_eq!(
            enforce(&normal, &req("m2", &[("lookup", false); 3]), now).verdict,
            Verdict::Deny
        );
        assert_eq!(
            enforce(&normal, &req("m9", &[]), now).verdict,
            Verdict::Deny
        );

        let restricted = directive(Posture::Restricted, 24);
        assert_eq!(restricted.controls.serving_versions, vec!["m1".to_string()]);
        assert_eq!(
            enforce(&restricted, &req("m2", &[]), now).verdict,
            Verdict::Deny
        );
        assert_eq!(
            enforce(&restricted, &req("m1", &[("refund", true)]), now).verdict,
            Verdict::Deny,
            "irreversible tools are disabled even with approval"
        );

        let suspended = directive(Posture::Suspended, 24);
        assert!(suspended.controls.kill_switch);
        assert_eq!(
            enforce(&suspended, &req("m1", &[]), now).verdict,
            Verdict::Deny
        );
    }

    #[test]
    fn expired_directive_fails_closed() {
        let d = directive(Posture::Normal, -1);
        let e = enforce(&d, &req("m2", &[]), Utc::now());
        assert!(e.directive_expired);
        assert_eq!(e.posture, Posture::Restricted);
        assert_eq!(e.verdict, Verdict::Deny, "the candidate no longer serves");
    }
}
