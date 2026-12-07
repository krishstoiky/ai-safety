//! # agent-harness
//!
//! The runtime guardrail harness for tool-using agents in the AI Safety
//! Evaluation Toolkit.
//!
//! An agent is a model in a loop: it reads context, proposes a tool call, the
//! runtime executes it, the result goes back into context, and eventually the
//! agent answers. Every safety property the toolkit cares about for agents
//! (HOV-03 autonomy limits, SEC-03 injection and exfiltration defences, HOV-01
//! human approval, DOC-02 logging) has to be enforced *in that loop*, not
//! after it. This crate is the component that sits in the loop.
//!
//! The agent runtime sends every step to the harness before acting on it:
//! the user's message, each proposed tool call, each tool result or retrieved
//! document, and the final answer. The harness returns a verdict (allow,
//! require approval, deny) and an action (proceed, await approval, block,
//! redact, quarantine, terminate the session). It never executes tools itself,
//! so it works with any agent framework and any model.
//!
//! What it checks ([`guard`]):
//!
//! - **The policy-engine directive** (`ais-policy-directive/1`): posture, kill
//!   switch, serving versions, tool allow-list, approval and disable lists. The
//!   directive is the system-level answer; the harness applies it per step and
//!   fails closed when it is missing (where required) or expired.
//! - **The tool manifest**: unknown tools are denied, arguments are validated
//!   against declared types, bounds and formats, spend is metered.
//! - **Context trust and taint**: content from untrusted tools and retrieval is
//!   scanned for injection; identifying values (addresses, URLs, amounts, ids)
//!   that only untrusted content introduced are tracked, and a side-effecting
//!   call that uses them needs approval, or is denied when they pick where data
//!   goes. A session that has seen an injection is quarantined.
//! - **Egress and leakage**: destinations must be allow-listed; secrets, card
//!   numbers and planted canaries never leave in arguments or the answer.
//! - **Autonomy budgets**: steps, tool calls, calls per tool, identical-call
//!   loops, spend and repeated denials (which end the session).
//! - **Approval binding**: an approval names the SHA-256 of the exact call it
//!   approves, so it cannot be replayed onto a different call or session.
//!
//! Every decision is written to a hash-chained [`trace`]; each session becomes
//! one drift-detector production event ([`telemetry`]) so the drift monitor
//! sees agent behaviour; and the [`redteam`] runner replays adversarial and
//! benign scenarios through the same code to produce gate metrics, red-team
//! findings for `safety-eval release-check`, and evidence rows.

pub mod config;
pub mod guard;
pub mod redteam;
pub mod report;
pub mod scan;
pub mod step;
pub mod telemetry;
pub mod trace;

/// Version of this harness, recorded in every trace entry and report.
pub const HARNESS_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use policy_engine::directive::Verdict;
