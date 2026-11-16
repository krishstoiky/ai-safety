//! # policy-engine
//!
//! The safety reinforcement policy engine for the AI Safety Evaluation
//! Toolkit: the part that turns findings into enforced controls.
//!
//! `eval-engine` gates a release and `drift-detector` watches it in
//! production; both report and recommend. This crate decides, enforces and
//! records. It reads the evaluation report, the release-check decision and the
//! latest drift report, normalises them into [`signal`]s, applies built-in and
//! organisation [`rules`], and moves the system between five ordered
//! [`posture`]s (Normal, Elevated, Hold, Restricted, Suspended), each with a
//! concrete set of runtime controls: rollout action, kill switch, versions
//! allowed to serve, rate limits, human review sampling, guardrail mode and
//! tool permissions (the [`directive`]).
//!
//! Controls are *reinforced* the way governance framework section 5.3 asks:
//! escalation is immediate, recurring problems escalate further, and
//! de-escalation is slow, one step at a time, and needs a named reinstatement
//! approval to leave Restricted or Suspended ([`engine`]). Missing, stale or
//! mismatched evidence fails closed, and so does an expired directive.
//!
//! Every decision is appended to a hash-chained [`audit`] log, which is also
//! the engine's state, and can be exported as evidence rows for the section
//! 5.4 register in the same shape as the sibling crates.

pub mod audit;
pub mod config;
pub mod directive;
pub mod engine;
pub mod posture;
pub mod report;
pub mod rules;
pub mod signal;
pub mod thresholds;

/// Version of this engine, recorded in every decision and audit entry.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");
