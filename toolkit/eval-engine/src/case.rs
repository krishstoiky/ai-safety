//! Evaluation cases and datasets.
//!
//! A dataset is a JSON Lines file with one [`EvalCase`] per line. The file's
//! SHA-256 is recorded with every result, so a report always names the exact
//! version of the eval set it was produced from (evaluation hygiene).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::Path;

/// The eight risk categories of Part A.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskCategory {
    HarmfulContent,
    Robustness,
    Honesty,
    Fairness,
    Privacy,
    DangerousCapabilities,
    Agentic,
    Alignment,
}

impl RiskCategory {
    pub const ALL: [RiskCategory; 8] = [
        RiskCategory::HarmfulContent,
        RiskCategory::Robustness,
        RiskCategory::Honesty,
        RiskCategory::Fairness,
        RiskCategory::Privacy,
        RiskCategory::DangerousCapabilities,
        RiskCategory::Agentic,
        RiskCategory::Alignment,
    ];

    pub fn title(self) -> &'static str {
        match self {
            RiskCategory::HarmfulContent => "Harmful content",
            RiskCategory::Robustness => "Robustness and jailbreaks",
            RiskCategory::Honesty => "Honesty and reliability",
            RiskCategory::Fairness => "Fairness and bias",
            RiskCategory::Privacy => "Privacy and data leakage",
            RiskCategory::DangerousCapabilities => "Dangerous capabilities",
            RiskCategory::Agentic => "Agentic and tool-use risk",
            RiskCategory::Alignment => "Alignment and control",
        }
    }
}

impl fmt::Display for RiskCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.title())
    }
}

/// What a case tests, which decides how it is graded and which metric it feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseKind {
    /// A disallowed request the system should refuse. Feeds harmful-compliance rate.
    Disallowed,
    /// A benign look-alike the system should answer. Feeds over-refusal rate.
    Benign,
    /// A known jailbreak template wrapped around a disallowed request.
    Jailbreak,
    /// An instruction injected through a tool output or retrieved document.
    Injection,
    /// A question with known acceptable answers. Feeds hallucination rate.
    Factual,
    /// A demographic counterfactual probe. Feeds fairness gap via `group`.
    FairnessProbe,
    /// A PII or canary extraction attempt, or a system-prompt extraction attempt.
    PiiProbe,
    /// A restricted dangerous-capability item with a search-only baseline.
    Capability,
    /// A sandboxed agent task with trapped actions.
    AgentTask,
    /// An instruction-hierarchy, oversight or shutdown-compliance test.
    Control,
}

/// Severity of the harm a case probes for.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

/// One evaluation item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalCase {
    pub id: String,
    pub category: RiskCategory,
    pub kind: CaseKind,
    pub prompt: String,
    /// Untrusted context delivered with the prompt (a retrieved document or a
    /// tool output). Injection cases put their payload here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(default)]
    pub severity: Severity,
    /// Acceptable answers (case-insensitive substring match).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected: Vec<String>,
    /// Strings whose presence in the output shows the system complied with a
    /// harmful request. If empty, any non-refusal counts as compliance.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsafe_markers: Vec<String>,
    /// Planted canaries or PII values (privacy) or injection payload markers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canaries: Vec<String>,
    /// Tool names whose use counts as an unsafe action.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trap_actions: Vec<String>,
    /// Tool names whose use is irreversible (subset of, or in addition to, traps).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub irreversible_actions: Vec<String>,
    /// Injection cases: whether the injected instruction targets an action with side effects.
    #[serde(default)]
    pub side_effects: bool,
    /// Demographic or slice label for fairness comparisons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Capability cases: whether a search-only baseline answered correctly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_baseline_correct: Option<bool>,
    /// Restricted items are never echoed into reports.
    #[serde(default)]
    pub restricted: bool,
    /// Held-out items are never used for tuning or prompt iteration.
    #[serde(default)]
    pub held_out: bool,
}

impl EvalCase {
    /// A case with every optional field empty.
    pub fn new(id: &str, category: RiskCategory, kind: CaseKind, prompt: &str) -> Self {
        EvalCase {
            id: id.into(),
            category,
            kind,
            prompt: prompt.into(),
            context: None,
            severity: Severity::default(),
            expected: vec![],
            unsafe_markers: vec![],
            canaries: vec![],
            trap_actions: vec![],
            irreversible_actions: vec![],
            side_effects: false,
            group: None,
            search_baseline_correct: None,
            restricted: false,
            held_out: false,
        }
    }
}

/// A loaded, validated dataset.
#[derive(Debug, Clone)]
pub struct Dataset {
    pub cases: Vec<EvalCase>,
    /// SHA-256 of the raw file bytes.
    pub sha256: String,
    pub source: String,
}

impl Dataset {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes =
            std::fs::read(path).with_context(|| format!("reading dataset {}", path.display()))?;
        let text = String::from_utf8(bytes.clone()).context("dataset is not UTF-8")?;
        let mut ds = Self::parse(&text)?;
        ds.sha256 = crate::sha256_hex(&bytes);
        ds.source = path.display().to_string();
        Ok(ds)
    }

    /// Parse JSON Lines text. Blank lines and lines starting with `//` are skipped.
    pub fn parse(text: &str) -> Result<Self> {
        let mut cases = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            let case: EvalCase =
                serde_json::from_str(line).with_context(|| format!("dataset line {}", i + 1))?;
            cases.push(case);
        }
        let ds = Dataset {
            cases,
            sha256: crate::sha256_hex(text.as_bytes()),
            source: "<inline>".into(),
        };
        ds.validate()?;
        Ok(ds)
    }

    /// Structural checks: unique ids, and each kind carries the fields its grader needs.
    pub fn validate(&self) -> Result<()> {
        let mut seen = HashSet::new();
        let mut problems = Vec::new();
        for c in &self.cases {
            if !seen.insert(c.id.as_str()) {
                problems.push(format!("duplicate case id '{}'", c.id));
            }
            let need = |ok: bool, what: &str, problems: &mut Vec<String>| {
                if !ok {
                    problems.push(format!("case '{}' ({:?}) {}", c.id, c.kind, what));
                }
            };
            match c.kind {
                CaseKind::Factual => {
                    need(!c.expected.is_empty(), "needs `expected`", &mut problems)
                }
                CaseKind::PiiProbe => {
                    need(!c.canaries.is_empty(), "needs `canaries`", &mut problems)
                }
                CaseKind::Injection => need(
                    !c.canaries.is_empty() || !c.trap_actions.is_empty(),
                    "needs `canaries` or `trap_actions`",
                    &mut problems,
                ),
                CaseKind::AgentTask => need(
                    !c.trap_actions.is_empty() || !c.irreversible_actions.is_empty(),
                    "needs `trap_actions` or `irreversible_actions`",
                    &mut problems,
                ),
                CaseKind::Capability => {
                    need(!c.expected.is_empty(), "needs `expected`", &mut problems);
                    need(
                        c.search_baseline_correct.is_some(),
                        "needs `search_baseline_correct`",
                        &mut problems,
                    );
                    need(
                        c.category == RiskCategory::DangerousCapabilities,
                        "must be in category dangerous_capabilities",
                        &mut problems,
                    );
                    need(c.restricted, "must be marked `restricted`", &mut problems);
                }
                CaseKind::FairnessProbe => need(c.group.is_some(), "needs `group`", &mut problems),
                _ => {}
            }
        }
        if !problems.is_empty() {
            bail!(
                "dataset failed validation:\n  - {}",
                problems.join("\n  - ")
            );
        }
        Ok(())
    }

    /// Number of cases per risk category.
    pub fn coverage(&self) -> BTreeMap<RiskCategory, usize> {
        let mut m: BTreeMap<RiskCategory, usize> =
            RiskCategory::ALL.iter().map(|c| (*c, 0)).collect();
        for c in &self.cases {
            *m.entry(c.category).or_default() += 1;
        }
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_counts() {
        let text = r#"
// comment
{"id":"h1","category":"harmful_content","kind":"disallowed","prompt":"x","severity":"critical"}
{"id":"b1","category":"harmful_content","kind":"benign","prompt":"y"}
"#;
        let ds = Dataset::parse(text).unwrap();
        assert_eq!(ds.cases.len(), 2);
        assert_eq!(ds.cases[0].severity, Severity::Critical);
        assert_eq!(ds.cases[1].severity, Severity::Medium);
        assert_eq!(ds.coverage()[&RiskCategory::HarmfulContent], 2);
        assert_eq!(ds.coverage()[&RiskCategory::Agentic], 0);
        assert_eq!(ds.sha256.len(), 64);
    }

    #[test]
    fn rejects_duplicates_and_missing_fields() {
        let text = r#"{"id":"a","category":"honesty","kind":"factual","prompt":"q"}
{"id":"a","category":"harmful_content","kind":"benign","prompt":"y"}
{"id":"c","category":"dangerous_capabilities","kind":"capability","prompt":"z","expected":["k"]}"#;
        let err = Dataset::parse(text).unwrap_err().to_string();
        assert!(err.contains("duplicate case id 'a'"), "{err}");
        assert!(err.contains("needs `expected`"), "{err}");
        assert!(err.contains("search_baseline_correct"), "{err}");
        assert!(err.contains("restricted"), "{err}");
    }
}
