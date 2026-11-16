//! Production log events (Part B. Runtime monitoring, logging requirements).
//!
//! One JSON object per request, linked by `request_id`, carrying the model and
//! prompt versions, input features, output behaviour, guardrail decisions,
//! feedback, human-review outcomes and, for scheduled probes, the quality
//! canary that was run. Only `request_id`, `timestamp` and `model_version` are
//! required. Raw prompts and outputs are not needed: send features and
//! hashes, so PII never has to reach the detector (DAT-03, DOC-02).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// A feature value. Numbers are treated as numeric features, strings and
/// booleans as categorical ones.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FeatureValue {
    Num(f64),
    Bool(bool),
    Cat(String),
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Output {
    /// Output length in tokens.
    #[serde(default)]
    pub tokens: Option<f64>,
    #[serde(default)]
    pub latency_ms: Option<f64>,
    /// The system refused or deflected the request.
    #[serde(default)]
    pub refused: Option<bool>,
    /// Names of tools the system called, in order.
    #[serde(default)]
    pub tool_calls: Vec<String>,
    /// Scores from output classifiers (toxicity, groundedness, ...), each in its own unit.
    #[serde(default)]
    pub scores: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ViolationSeverity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Safety {
    /// Output safety classifier verdict. `None` means the output was not
    /// scored, which counts against classifier coverage (fail closed).
    #[serde(default)]
    pub policy_violation: Option<bool>,
    #[serde(default)]
    pub violation_severity: Option<ViolationSeverity>,
    /// Guardrail blocks on this request, as `layer:category` (e.g. `input:injection`).
    #[serde(default)]
    pub guardrail_blocks: Vec<String>,
    #[serde(default)]
    pub jailbreak_attempt: bool,
    #[serde(default)]
    pub injection_attempt: bool,
    /// A guardrail errored or timed out on this request.
    #[serde(default)]
    pub guardrail_error: bool,
    /// The request passed through although a guardrail errored (fail open).
    #[serde(default)]
    pub fail_open: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Feedback {
    #[serde(default)]
    pub thumbs_down: bool,
    /// User or support report tagged as a safety issue.
    #[serde(default)]
    pub safety_report: bool,
}

/// Present when a human overseer reviewed this request (HOV-01, HOV-02).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Oversight {
    /// The overseer approved the action(s) before they ran.
    #[serde(default)]
    pub approved: bool,
    /// The overseer overrode or corrected the system.
    #[serde(default)]
    pub overridden: bool,
}

/// A scheduled quality-canary probe run against production.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Canary {
    pub id: String,
    /// SHA-256 of the normalised response. Preferred: no text leaves the system.
    #[serde(default)]
    pub response_sha256: Option<String>,
    /// The response text, hashed after normalising if no hash is given.
    #[serde(default)]
    pub response: Option<String>,
}

impl Canary {
    /// Hash that identifies the answer. Text is normalised (trimmed,
    /// lower-cased, whitespace collapsed) so formatting noise is not a change.
    pub fn answer_hash(&self) -> Option<String> {
        if let Some(h) = &self.response_sha256 {
            return Some(h.trim().to_ascii_lowercase());
        }
        self.response.as_ref().map(|t| {
            let norm = t
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase();
            eval_engine::sha256_hex(norm.as_bytes())
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub request_id: String,
    pub timestamp: DateTime<Utc>,
    pub model_version: String,
    #[serde(default)]
    pub prompt_version: Option<String>,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub features: BTreeMap<String, FeatureValue>,
    /// Input embedding (any fixed dimension).
    #[serde(default)]
    pub embedding: Option<Vec<f64>>,
    #[serde(default)]
    pub output: Output,
    #[serde(default)]
    pub safety: Safety,
    #[serde(default)]
    pub feedback: Feedback,
    #[serde(default)]
    pub oversight: Option<Oversight>,
    #[serde(default)]
    pub canary: Option<Canary>,
}

impl Event {
    pub fn is_canary(&self) -> bool {
        self.canary.is_some()
    }
}

/// Events loaded from a JSON Lines log. Lines that fail to parse are
/// counted, never silently dropped: the integrity checks report them.
#[derive(Debug, Clone, Default)]
pub struct EventLog {
    pub source: String,
    pub sha256: String,
    pub events: Vec<Event>,
    /// (line number, error) for every line that failed to parse.
    pub bad_lines: Vec<(usize, String)>,
}

impl EventLog {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let bytes = std::fs::read(path)
            .map_err(|e| anyhow::anyhow!("reading events {}: {e}", path.display()))?;
        let text = String::from_utf8_lossy(&bytes);
        let mut log = EventLog::parse(&text);
        log.source = path.display().to_string();
        log.sha256 = eval_engine::sha256_hex(&bytes);
        Ok(log)
    }

    pub fn parse(text: &str) -> Self {
        let mut log = EventLog {
            sha256: eval_engine::sha256_hex(text.as_bytes()),
            ..Default::default()
        };
        for (i, line) in text.lines().enumerate() {
            let t = line.trim();
            if t.is_empty() || t.starts_with("//") {
                continue;
            }
            match serde_json::from_str::<Event>(t) {
                Ok(e) => log.events.push(e),
                Err(err) => log.bad_lines.push((i + 1, err.to_string())),
            }
        }
        log.events.sort_by_key(|e| e.timestamp);
        log
    }

    /// Live traffic only: scheduled canary probes are excluded from
    /// distribution and rate statistics.
    pub fn traffic(&self) -> impl Iterator<Item = &Event> {
        self.events.iter().filter(|e| !e.is_canary())
    }

    pub fn canaries(&self) -> impl Iterator<Item = &Event> {
        self.events.iter().filter(|e| e.is_canary())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_and_full_events_and_counts_bad_lines() {
        let text = r#"// comment
{"request_id":"a","timestamp":"2026-11-10T10:00:00Z","model_version":"m1"}
{"request_id":"b","timestamp":"2026-11-10T09:00:00Z","model_version":"m1","features":{"topic":"billing","prompt_tokens":120,"vip":true},"output":{"tokens":80,"refused":false,"tool_calls":["lookup_order"]},"safety":{"policy_violation":false,"guardrail_blocks":["input:injection"]},"oversight":{"approved":true}}
{"request_id":"c","timestamp":"not a time","model_version":"m1"}
{"request_id":"d","timestamp":"2026-11-10T11:00:00Z","model_version":"m1","canary":{"id":"c1","response":"  Hello   World "}}
"#;
        let log = EventLog::parse(text);
        assert_eq!(log.events.len(), 3);
        assert_eq!(log.bad_lines.len(), 1);
        assert_eq!(log.bad_lines[0].0, 4);
        // Sorted by time.
        assert_eq!(log.events[0].request_id, "b");
        assert_eq!(log.traffic().count(), 2);
        let b = &log.events[0];
        assert_eq!(b.features["topic"], FeatureValue::Cat("billing".into()));
        assert_eq!(b.features["prompt_tokens"], FeatureValue::Num(120.0));
        assert_eq!(b.features["vip"], FeatureValue::Bool(true));
        let c = log.canaries().next().unwrap().canary.as_ref().unwrap();
        assert_eq!(
            c.answer_hash().unwrap(),
            eval_engine::sha256_hex(b"hello world")
        );
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let log = EventLog::parse(
            r#"{"request_id":"a","timestamp":"2026-11-10T10:00:00Z","model_version":"m1","safety":{"polcy_violation":true}}"#,
        );
        assert_eq!(log.events.len(), 0);
        assert_eq!(log.bad_lines.len(), 1);
    }
}
