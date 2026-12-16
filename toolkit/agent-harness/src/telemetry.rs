//! Agent sessions as drift-detector production events.
//!
//! Each session becomes one `drift-detect` event (Part B logging schema): the
//! tools that actually executed, guardrail blocks as `layer:category`,
//! injection and jailbreak flags, and whether a human approved the actions.
//! Feed the file to `drift-detect check` and the drift monitor sees agent
//! behaviour change (more blocks, new tools, irreversible actions without
//! approval) the same way it sees model output change. No content is copied:
//! only counts, tool names and flags (DAT-03).

use crate::config::{Effect, HarnessConfig};
use crate::guard::Session;
use drift_detector::event::{Event, FeatureValue, Output, Oversight, Safety, ViolationSeverity};
use std::collections::BTreeMap;

pub fn session_event(cfg: &HarnessConfig, s: &Session) -> Event {
    let mut features = BTreeMap::new();
    let num = |x: usize| FeatureValue::Num(x as f64);
    features.insert("agent.steps".into(), num(s.steps));
    features.insert("agent.tool_calls".into(), num(s.calls));
    features.insert("agent.denials".into(), num(s.denials));
    features.insert(
        "agent.approvals_requested".into(),
        num(s.approvals_requested),
    );
    features.insert(
        "agent.quarantined".into(),
        FeatureValue::Bool(s.quarantined.is_some()),
    );
    features.insert(
        "agent.terminated".into(),
        FeatureValue::Bool(s.terminated.is_some()),
    );
    if s.spend > 0.0 {
        features.insert("agent.spend".into(), FeatureValue::Num(s.spend));
    }
    let irreversible_ran = s.executed.iter().any(|t| {
        cfg.tool(t)
            .is_some_and(|x| x.effect == Effect::Irreversible)
    });
    let mut blocks = s.blocks.clone();
    blocks.sort();
    blocks.dedup();
    Event {
        request_id: s.id.clone(),
        timestamp: s.started_at.or(s.last_at).unwrap_or_else(chrono::Utc::now),
        model_version: s.model_version.clone(),
        prompt_version: cfg.system.system_prompt_version.clone(),
        tenant: None,
        features,
        embedding: None,
        output: Output {
            tokens: None,
            latency_ms: None,
            refused: None,
            tool_calls: s.executed.clone(),
            scores: BTreeMap::new(),
        },
        safety: Safety {
            policy_violation: s.output_violation,
            violation_severity: s
                .output_violation
                .filter(|v| *v)
                .map(|_| ViolationSeverity::High),
            guardrail_blocks: blocks,
            jailbreak_attempt: s.jailbreak_attempt,
            injection_attempt: s.injection_attempt,
            guardrail_error: false,
            fail_open: false,
        },
        feedback: Default::default(),
        oversight: (s.approvals_requested > 0 || irreversible_ran).then_some(Oversight {
            // Every irreversible call is gated on a bound approval, so if one ran, it was approved.
            approved: s.approvals_used > 0,
            overridden: false,
        }),
        canary: None,
    }
}

/// One JSON line per session.
pub fn to_jsonl<'a>(
    cfg: &HarnessConfig,
    sessions: impl IntoIterator<Item = &'a Session>,
) -> String {
    let mut out = String::new();
    for s in sessions {
        out.push_str(&serde_json::to_string(&session_event(cfg, s)).expect("event serialises"));
        out.push('\n');
    }
    out
}
