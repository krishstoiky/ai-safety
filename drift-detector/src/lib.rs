//! # drift-detector
//!
//! Runtime drift detection for deployed AI systems, the post-deployment half
//! of the AI Safety Evaluation Toolkit.
//!
//! Pre-deployment evaluations (the `eval-engine` crate) sample a fixed
//! distribution; production traffic does not stay fixed. This crate checks a
//! window of production log events against a reference profile and detects:
//!
//! * **input drift**: numeric and categorical features (PSI, KS, Wasserstein,
//!   Jensen-Shannon, chi-square) and input embeddings (centroid distance and
//!   an MMD permutation test), with the Part B "sustained for 24 hours" rule;
//! * **output and behaviour drift**: refusal rate, length, latency, output
//!   classifier scores, tool mix and tool-call volume;
//! * **safety-metric drift**: the Part B runtime signal table (policy
//!   violations at 2x baseline, any Critical-severity hit, guardrail spikes and
//!   drops, attack attempts, agent action anomalies, safety reports, quality
//!   canaries) plus the evaluated envelope from the eval report.
//!
//! It fails closed: a monitor that cannot see (too little data, stale logs,
//! unreadable lines, low classifier coverage, missing canaries, an unapproved
//! model version) is reported as failing, and at High and Critical tiers that
//! halts the rollout. Tiers come from `eval_engine::tier`, so one
//! classification drives evaluation, release and monitoring.
//!
//! Pipeline: [`event`] logs → [`profile`] reference → [`detect`] detectors
//! under a tier [`policy`] → [`decision`] → [`report`] and evidence records.

pub mod config;
pub mod decision;
pub mod detect;
pub mod event;
pub mod policy;
pub mod profile;
pub mod report;
pub mod stats;

/// Version of this engine, recorded in every profile and report.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");
