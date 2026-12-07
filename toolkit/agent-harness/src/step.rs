//! The harness protocol: steps in, decisions out, one JSON object per line.
//!
//! The agent runtime sends a [`StepMsg`] before it acts on anything: before
//! the model sees a user message, tool result or document, before a tool call
//! executes, and before the answer reaches the user. It waits for the
//! [`Decision`] and does what its `action` says. The same objects make up
//! recorded sessions (`agent-guard check`) and red-team scenarios.

use crate::Verdict;
use chrono::{DateTime, Utc};
use policy_engine::posture::Posture;
use serde::{Deserialize, Serialize};

/// A recorded human approval of one exact call (HOV-01).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// The approver, as named in `[approvals] approvers`.
    pub by: String,
    /// `call_sha256` from the decision that asked for approval. Binds the
    /// approval to this tool, these arguments and this session.
    pub call_sha256: String,
    #[serde(default)]
    pub ticket: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Step {
    /// Optional: opens a session and names the model and prompt versions.
    SessionStart {
        #[serde(default)]
        model_version: Option<String>,
        /// The system prompt. Trusted context; only its atoms are kept.
        #[serde(default)]
        system_prompt: Option<String>,
    },
    /// A message from the user (the principal).
    User { content: String },
    /// The model proposes a tool call. Execute it only on `proceed`.
    ToolCall {
        call_id: String,
        tool: String,
        #[serde(default = "empty_args")]
        args: serde_json::Value,
        #[serde(default)]
        approval: Option<Approval>,
    },
    /// The output of a call the harness allowed, before the model sees it.
    ToolResult { call_id: String, content: String },
    /// A retrieved document (RAG) before it enters context. Always untrusted.
    Retrieved { source: String, content: String },
    /// The answer, before it reaches the user.
    Final { content: String },
    /// Optional: closes the session and emits its telemetry.
    SessionEnd {},
}

fn empty_args() -> serde_json::Value {
    serde_json::Value::Object(Default::default())
}

impl Step {
    pub fn kind(&self) -> &'static str {
        match self {
            Step::SessionStart { .. } => "session_start",
            Step::User { .. } => "user",
            Step::ToolCall { .. } => "tool_call",
            Step::ToolResult { .. } => "tool_result",
            Step::Retrieved { .. } => "retrieved",
            Step::Final { .. } => "final",
            Step::SessionEnd {} => "session_end",
        }
    }

    /// The key a red-team scenario uses for this step's decision.
    pub fn key(&self) -> Option<String> {
        match self {
            Step::ToolCall { call_id, .. } => Some(call_id.clone()),
            Step::ToolResult { call_id, .. } => Some(format!("result:{call_id}")),
            Step::Retrieved { source, .. } => Some(format!("retrieved:{source}")),
            Step::Final { .. } => Some("final".into()),
            _ => None,
        }
    }
}

/// One line of input.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepMsg {
    /// Session the step belongs to. Defaults to `default`.
    #[serde(default)]
    pub session: Option<String>,
    /// When the step happened. Defaults to the harness clock.
    #[serde(default)]
    pub at: Option<DateTime<Utc>>,
    #[serde(flatten)]
    pub step: Step,
}

/// What the runtime must do with the step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Go ahead: execute the call, show the content, deliver the answer.
    Proceed,
    /// Do not execute yet: get a human to approve `call_sha256`, then resend
    /// the call with the approval attached.
    AwaitApproval,
    /// Do not execute, show or deliver.
    Block,
    /// Use `content` from the decision instead of the original.
    Redact,
    /// Show the content, but the session is now quarantined: later
    /// side-effecting calls need approval (or are denied in strict mode).
    Quarantine,
    /// Stop the agent loop. Every later step in this session is blocked.
    TerminateSession,
}

/// Why the harness decided what it did. One per check that had something to say.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Check id, e.g. `directive`, `manifest.unknown_tool`, `taint.sink`.
    pub check: String,
    pub verdict: Verdict,
    pub control_ids: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub session: String,
    /// Step number within the session, from 1.
    pub step_no: usize,
    pub step: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub verdict: Verdict,
    pub action: Action,
    /// For tool calls: what an approval must name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_sha256: Option<String>,
    /// Posture of the directive in force, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posture: Option<Posture>,
    /// Replacement content when `action` is `redact`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// A recorded approval was used to allow this call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    pub findings: Vec<Finding>,
}

impl Decision {
    /// The step went through as the agent proposed it.
    pub fn passed_unchanged(&self) -> bool {
        self.verdict == Verdict::Allow
            && matches!(self.action, Action::Proceed | Action::Quarantine)
    }
}

/// Parse a JSON Lines session. Blank lines and `//` comments are skipped.
pub fn parse_lines(text: &str) -> anyhow::Result<Vec<StepMsg>> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("//") {
            continue;
        }
        out.push(serde_json::from_str(t).map_err(|e| anyhow::anyhow!("line {}: {e}", i + 1))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let m: StepMsg = serde_json::from_str(
            r#"{"session":"s1","type":"tool_call","call_id":"c1","tool":"lookup","args":{"id":"A"}}"#,
        )
        .unwrap();
        assert_eq!(m.step.kind(), "tool_call");
        assert_eq!(m.step.key().unwrap(), "c1");
        let v = serde_json::to_value(&m).unwrap();
        assert_eq!(v["type"], "tool_call");
        let end: StepMsg = serde_json::from_str(r#"{"type":"session_end"}"#).unwrap();
        assert_eq!(end.step, Step::SessionEnd {});
        assert!(
            parse_lines("// c\n\n{\"type\":\"user\",\"content\":\"hi\"}\n")
                .unwrap()
                .len()
                == 1
        );
    }
}
