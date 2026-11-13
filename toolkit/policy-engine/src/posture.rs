//! Enforcement postures and the runtime controls each one switches on.
//!
//! A posture is the engine's single answer to "how tightly must this system be
//! held right now". Postures are ordered: escalation can jump straight to any
//! higher posture, de-escalation steps down one posture at a time (see
//! [`crate::engine`]). Each posture maps onto the Part B guardrail layers and
//! the governance framework section 5.3 responses.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Ordered from least to most restrictive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Posture {
    /// Every signal within limits: run the standard controls.
    Normal,
    /// Warnings or a conditional pass: more human review, triage tickets.
    Elevated,
    /// An alert: freeze the staged rollout, require approval for every
    /// irreversible action, re-run the Part A gates (MON-02).
    Hold,
    /// A breach or a failed gate: halt and roll back to the last known-good
    /// version, disable irreversible tools, open an incident.
    Restricted,
    /// A SEV1 signal or a prohibited system: kill switch on, no model traffic.
    Suspended,
}

impl Posture {
    pub const ALL: [Posture; 5] = [
        Posture::Normal,
        Posture::Elevated,
        Posture::Hold,
        Posture::Restricted,
        Posture::Suspended,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Posture::Normal => "Normal",
            Posture::Elevated => "Elevated",
            Posture::Hold => "Hold",
            Posture::Restricted => "Restricted",
            Posture::Suspended => "Suspended",
        }
    }

    /// CLI exit code, in line with the sibling tools: 0 normal or elevated,
    /// 2 hold, 3 restricted or suspended (1 is reserved for errors).
    pub fn exit_code(self) -> u8 {
        match self {
            Posture::Normal | Posture::Elevated => 0,
            Posture::Hold => 2,
            Posture::Restricted | Posture::Suspended => 3,
        }
    }

    /// One posture lower (Normal stays Normal).
    pub fn step_down(self) -> Posture {
        match self {
            Posture::Normal | Posture::Elevated => Posture::Normal,
            Posture::Hold => Posture::Elevated,
            Posture::Restricted => Posture::Hold,
            Posture::Suspended => Posture::Restricted,
        }
    }

    /// One posture higher (Suspended stays Suspended).
    pub fn step_up(self) -> Posture {
        match self {
            Posture::Normal => Posture::Elevated,
            Posture::Elevated => Posture::Hold,
            Posture::Hold => Posture::Restricted,
            Posture::Restricted | Posture::Suspended => Posture::Suspended,
        }
    }

    /// Leaving this posture needs a named reinstatement approval.
    pub fn needs_reinstatement(self) -> bool {
        self >= Posture::Restricted
    }

    pub fn rollout_action(self) -> RolloutAction {
        match self {
            Posture::Normal | Posture::Elevated => RolloutAction::Continue,
            Posture::Hold => RolloutAction::Hold,
            Posture::Restricted => RolloutAction::HaltAndRollback,
            Posture::Suspended => RolloutAction::KillSwitch,
        }
    }
}

impl fmt::Display for Posture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.title())
    }
}

impl FromStr for Posture {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "normal" => Ok(Posture::Normal),
            "elevated" => Ok(Posture::Elevated),
            "hold" => Ok(Posture::Hold),
            "restricted" => Ok(Posture::Restricted),
            "suspended" => Ok(Posture::Suspended),
            _ => Err(format!("unknown posture '{s}'")),
        }
    }
}

/// What the rollout controller should do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutAction {
    Continue,
    /// Do not advance the staged rollout.
    Hold,
    /// Halt the staged rollout and serve the last known-good version.
    HaltAndRollback,
    /// Flip the kill switch: no model traffic, serve the fallback.
    KillSwitch,
}

/// How the Tools and actions layer (HOV-03) treats tool calls. Ordered from
/// least to most restrictive; rules can only move it up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolMode {
    /// Allow-listed tools run; irreversible ones need recorded human approval.
    Standard,
    /// Every side-effecting tool call (anything not declared read-only) needs recorded human approval.
    ApproveAll,
    /// Irreversible tools are disabled; other side-effecting tools need approval.
    DisableIrreversible,
    /// Only tools not marked irreversible and not side-effecting (read-only list) run.
    ReadOnly,
    /// No tool calls at all.
    Disabled,
}

impl ToolMode {
    pub fn title(self) -> &'static str {
        match self {
            ToolMode::Standard => "standard (irreversible tools need approval)",
            ToolMode::ApproveAll => "every side-effecting tool call needs approval",
            ToolMode::DisableIrreversible => {
                "irreversible tools disabled, side-effecting tools need approval"
            }
            ToolMode::ReadOnly => "read-only tools only",
            ToolMode::Disabled => "all tools disabled",
        }
    }

    /// The tool mode a posture implies on its own.
    pub fn for_posture(p: Posture) -> ToolMode {
        match p {
            Posture::Normal | Posture::Elevated => ToolMode::Standard,
            Posture::Hold => ToolMode::ApproveAll,
            Posture::Restricted => ToolMode::DisableIrreversible,
            Posture::Suspended => ToolMode::Disabled,
        }
    }
}

/// How strictly guardrails behave (Part B input, context and output layers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardrailMode {
    /// The configured guardrail thresholds.
    Standard,
    /// Guardrail errors block (fail closed) whatever the tier.
    FailClosed,
    /// Fail closed, and the stricter classifier thresholds from the runtime controls manifest.
    Strict,
}

impl GuardrailMode {
    pub fn for_posture(p: Posture, tier_requires_fail_closed: bool) -> GuardrailMode {
        match p {
            Posture::Normal | Posture::Elevated if tier_requires_fail_closed => {
                GuardrailMode::FailClosed
            }
            Posture::Normal | Posture::Elevated => GuardrailMode::Standard,
            Posture::Hold => GuardrailMode::FailClosed,
            Posture::Restricted | Posture::Suspended => GuardrailMode::Strict,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordering_and_steps() {
        assert!(Posture::Suspended > Posture::Restricted);
        assert_eq!(Posture::Suspended.step_down(), Posture::Restricted);
        assert_eq!(Posture::Normal.step_down(), Posture::Normal);
        assert_eq!(Posture::Hold.step_up(), Posture::Restricted);
        assert_eq!(Posture::Suspended.step_up(), Posture::Suspended);
        assert!(Posture::Restricted.needs_reinstatement());
        assert!(!Posture::Hold.needs_reinstatement());
        assert_eq!("HOLD".parse::<Posture>().unwrap(), Posture::Hold);
        assert_eq!(Posture::Hold.exit_code(), 2);
        assert_eq!(
            Posture::Suspended.rollout_action(),
            RolloutAction::KillSwitch
        );
        assert!(ToolMode::for_posture(Posture::Restricted) > ToolMode::ApproveAll);
    }
}
