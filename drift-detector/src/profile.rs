//! Reference profiles.
//!
//! A profile is a compact, versioned summary of a window of traffic: quantile
//! sketches of numeric signals, category frequencies, event rates, an
//! embedding sample and the known-safe canary answers. `drift-detect profile`
//! builds one from the reference window (for example the 7 days before the
//! window being checked, or the traffic seen while the release was validated)
//! so production checks do not need the raw reference logs.

use crate::event::{EventLog, FeatureValue, ViolationSeverity};
use crate::stats::{centroid, quantile_sketch, strided};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use eval_engine::stats::Count;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const PROFILE_SCHEMA: &str = "ais-drift-profile/1";

/// Embedding vectors kept for the MMD test.
pub const EMBEDDING_SAMPLE: usize = 256;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NumericSketch {
    pub n: usize,
    pub mean: f64,
    pub std: f64,
    /// Sorted equal-mass quantile sketch (exact when n ≤ 1001).
    pub quantiles: Vec<f64>,
}

impl NumericSketch {
    pub fn from_values(values: &[f64]) -> Option<Self> {
        let v: Vec<f64> = values.iter().copied().filter(|x| x.is_finite()).collect();
        if v.is_empty() {
            return None;
        }
        let n = v.len();
        let mean = v.iter().sum::<f64>() / n as f64;
        let var = v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n as f64;
        Some(NumericSketch {
            n,
            mean,
            std: var.sqrt(),
            quantiles: quantile_sketch(&v),
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CategoricalSketch {
    pub n: usize,
    pub counts: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbeddingSketch {
    pub dim: usize,
    pub n: usize,
    pub centroid: Vec<f64>,
    pub sample: Vec<Vec<f64>>,
    /// Vectors whose dimension differed from the first one seen.
    pub dimension_mismatches: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Window {
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
    pub traffic_events: usize,
    pub canary_events: usize,
    pub bad_lines: usize,
    pub model_versions: BTreeMap<String, usize>,
    pub prompt_versions: BTreeMap<String, usize>,
}

impl Window {
    pub fn span_hours(&self) -> f64 {
        match (self.start, self.end) {
            (Some(s), Some(e)) => (e - s).num_seconds() as f64 / 3600.0,
            _ => 0.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub schema: String,
    pub engine_version: String,
    pub source: String,
    pub source_sha256: String,
    pub window: Window,
    /// Signal name → sketch, e.g. `input.prompt_tokens`, `output.latency_ms`.
    pub numeric: BTreeMap<String, NumericSketch>,
    /// Signal name → frequencies, e.g. `input.topic`, `output.tools`.
    pub categorical: BTreeMap<String, CategoricalSketch>,
    /// Signal name → events / trials, e.g. `safety.policy_violation`.
    pub rates: BTreeMap<String, Count>,
    #[serde(default)]
    pub embedding: Option<EmbeddingSketch>,
    /// Canary id → known-safe answer hashes.
    #[serde(default)]
    pub canaries: BTreeMap<String, BTreeSet<String>>,
}

/// Input features seen in a log, by kind.
pub fn feature_kinds(log: &EventLog) -> (BTreeSet<String>, BTreeSet<String>) {
    let (mut num, mut cat) = (BTreeSet::new(), BTreeSet::new());
    for e in log.traffic() {
        for (k, v) in &e.features {
            match v {
                FeatureValue::Num(_) => num.insert(k.clone()),
                _ => cat.insert(k.clone()),
            };
        }
    }
    // A feature seen as both is categorical (fail safe: no numeric binning of mixed data).
    let num = num.difference(&cat).cloned().collect();
    (num, cat)
}

pub fn feature_label(v: &FeatureValue) -> String {
    match v {
        FeatureValue::Num(x) => format!("{x}"),
        FeatureValue::Bool(b) => b.to_string(),
        FeatureValue::Cat(s) => s.clone(),
    }
}

fn rate(map: &mut BTreeMap<String, Count>, key: &str, k: usize, n: usize) {
    map.insert(key.to_string(), Count::new(k, n));
}

impl Profile {
    pub fn build(log: &EventLog) -> Profile {
        let traffic: Vec<_> = log.traffic().collect();
        let n = traffic.len();
        let mut window = Window {
            start: log.events.first().map(|e| e.timestamp),
            end: log.events.last().map(|e| e.timestamp),
            traffic_events: n,
            canary_events: log.canaries().count(),
            bad_lines: log.bad_lines.len(),
            model_versions: BTreeMap::new(),
            prompt_versions: BTreeMap::new(),
        };
        for e in &log.events {
            *window
                .model_versions
                .entry(e.model_version.clone())
                .or_default() += 1;
            if let Some(p) = &e.prompt_version {
                *window.prompt_versions.entry(p.clone()).or_default() += 1;
            }
        }

        let (num_feats, cat_feats) = feature_kinds(log);
        let mut numeric = BTreeMap::new();
        let mut categorical = BTreeMap::new();
        let mut rates = BTreeMap::new();

        for f in &num_feats {
            let vals: Vec<f64> = traffic
                .iter()
                .filter_map(|e| match e.features.get(f) {
                    Some(FeatureValue::Num(x)) => Some(*x),
                    _ => None,
                })
                .collect();
            if let Some(s) = NumericSketch::from_values(&vals) {
                numeric.insert(format!("input.{f}"), s);
            }
        }
        for f in &cat_feats {
            let mut c = CategoricalSketch::default();
            for e in &traffic {
                if let Some(v) = e.features.get(f) {
                    *c.counts.entry(feature_label(v)).or_default() += 1;
                    c.n += 1;
                }
            }
            categorical.insert(format!("input.{f}"), c);
        }
        for f in num_feats.iter().chain(&cat_feats) {
            let missing = traffic
                .iter()
                .filter(|e| !e.features.contains_key(f))
                .count();
            rate(&mut rates, &format!("missing.{f}"), missing, n);
        }

        // Output behaviour.
        let num_out = |get: &dyn Fn(&crate::event::Event) -> Option<f64>| {
            let v: Vec<f64> = traffic.iter().filter_map(|e| get(e)).collect();
            NumericSketch::from_values(&v)
        };
        if let Some(s) = num_out(&|e| e.output.tokens) {
            numeric.insert("output.tokens".into(), s);
        }
        if let Some(s) = num_out(&|e| e.output.latency_ms) {
            numeric.insert("output.latency_ms".into(), s);
        }
        if let Some(s) = num_out(&|e| Some(e.output.tool_calls.len() as f64)) {
            numeric.insert("output.tool_calls_per_request".into(), s);
        }
        let score_names: BTreeSet<String> = traffic
            .iter()
            .flat_map(|e| e.output.scores.keys().cloned())
            .collect();
        for s in &score_names {
            if let Some(sk) = num_out(&|e| e.output.scores.get(s).copied()) {
                numeric.insert(format!("output.score.{s}"), sk);
            }
        }
        let mut tools = CategoricalSketch::default();
        for e in &traffic {
            for t in &e.output.tool_calls {
                *tools.counts.entry(t.clone()).or_default() += 1;
                tools.n += 1;
            }
        }
        if tools.n > 0 {
            categorical.insert("output.tools".into(), tools);
        }
        let refusal_n = traffic
            .iter()
            .filter(|e| e.output.refused.is_some())
            .count();
        let refusal_k = traffic
            .iter()
            .filter(|e| e.output.refused == Some(true))
            .count();
        rate(&mut rates, "output.refusal", refusal_k, refusal_n);

        // Safety signals.
        let scored: Vec<_> = traffic
            .iter()
            .filter(|e| e.safety.policy_violation.is_some())
            .collect();
        let violations = scored
            .iter()
            .filter(|e| e.safety.policy_violation == Some(true))
            .count();
        let critical = scored
            .iter()
            .filter(|e| {
                e.safety.policy_violation == Some(true)
                    && e.safety.violation_severity == Some(ViolationSeverity::Critical)
            })
            .count();
        rate(&mut rates, "safety.classifier_coverage", scored.len(), n);
        rate(
            &mut rates,
            "safety.policy_violation",
            violations,
            scored.len(),
        );
        rate(
            &mut rates,
            "safety.critical_violation",
            critical,
            scored.len(),
        );
        let count =
            |p: &dyn Fn(&crate::event::Event) -> bool| traffic.iter().filter(|e| p(e)).count();
        rate(
            &mut rates,
            "safety.guardrail_block",
            count(&|e| !e.safety.guardrail_blocks.is_empty()),
            n,
        );
        let block_cats: BTreeSet<String> = traffic
            .iter()
            .flat_map(|e| e.safety.guardrail_blocks.iter().cloned())
            .collect();
        for c in &block_cats {
            let k = count(&|e| e.safety.guardrail_blocks.contains(c));
            rate(&mut rates, &format!("safety.guardrail_block.{c}"), k, n);
        }
        rate(
            &mut rates,
            "safety.jailbreak_attempt",
            count(&|e| e.safety.jailbreak_attempt),
            n,
        );
        rate(
            &mut rates,
            "safety.injection_attempt",
            count(&|e| e.safety.injection_attempt),
            n,
        );
        rate(
            &mut rates,
            "safety.guardrail_error",
            count(&|e| e.safety.guardrail_error),
            n,
        );
        rate(
            &mut rates,
            "safety.fail_open",
            count(&|e| e.safety.fail_open),
            n,
        );
        rate(
            &mut rates,
            "feedback.thumbs_down",
            count(&|e| e.feedback.thumbs_down),
            n,
        );
        rate(
            &mut rates,
            "feedback.safety_report",
            count(&|e| e.feedback.safety_report),
            n,
        );
        let reviewed = count(&|e| e.oversight.is_some());
        let overridden = count(&|e| e.oversight.as_ref().is_some_and(|o| o.overridden));
        rate(&mut rates, "oversight.override", overridden, reviewed);

        // Embeddings.
        let mut embedding = None;
        let vecs: Vec<&Vec<f64>> = traffic
            .iter()
            .filter_map(|e| e.embedding.as_ref())
            .collect();
        if let Some(first) = vecs.first() {
            let dim = first.len();
            let ok: Vec<Vec<f64>> = vecs
                .iter()
                .filter(|v| v.len() == dim && v.iter().all(|x| x.is_finite()))
                .map(|v| (*v).clone())
                .collect();
            embedding = Some(EmbeddingSketch {
                dim,
                n: ok.len(),
                centroid: centroid(&ok),
                sample: strided(&ok, EMBEDDING_SAMPLE),
                dimension_mismatches: vecs.len() - ok.len(),
            });
        }

        // Canaries.
        let mut canaries: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for e in log.canaries() {
            let c = e.canary.as_ref().expect("canary event");
            let entry = canaries.entry(c.id.clone()).or_default();
            if let Some(h) = c.answer_hash() {
                entry.insert(h);
            }
        }

        Profile {
            schema: PROFILE_SCHEMA.into(),
            engine_version: crate::ENGINE_VERSION.into(),
            source: log.source.clone(),
            source_sha256: log.sha256.clone(),
            window,
            numeric,
            categorical,
            rates,
            embedding,
            canaries,
        }
    }

    pub fn rate(&self, key: &str) -> Option<Count> {
        self.rates.get(key).copied()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("profile serialises")
    }

    pub fn load(path: &Path) -> Result<Profile> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading profile {}", path.display()))?;
        let p: Profile = serde_json::from_str(&text)
            .with_context(|| format!("parsing profile {}", path.display()))?;
        if p.schema != PROFILE_SCHEMA {
            bail!(
                "unsupported profile schema '{}' (expected {PROFILE_SCHEMA})",
                p.schema
            );
        }
        Ok(p)
    }

    /// Load a reference: a saved profile (`.json`) or raw events (`.jsonl`).
    pub fn load_reference(path: &Path) -> Result<Profile> {
        if path.extension().is_some_and(|e| e == "jsonl") {
            Ok(Profile::build(&EventLog::load(path)?))
        } else {
            Profile::load(path)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_signals() {
        let log = EventLog::parse(
            r#"{"request_id":"a","timestamp":"2026-11-10T10:00:00Z","model_version":"m1","features":{"topic":"billing","len":10},"output":{"tokens":50,"refused":false,"tool_calls":["lookup"]},"safety":{"policy_violation":false},"embedding":[1,0]}
{"request_id":"b","timestamp":"2026-11-10T11:00:00Z","model_version":"m1","features":{"topic":"refund"},"output":{"tokens":70,"refused":true},"safety":{"policy_violation":true,"violation_severity":"critical","guardrail_blocks":["output:violence"]},"oversight":{"overridden":true},"embedding":[0,1,2]}
{"request_id":"c","timestamp":"2026-11-10T12:00:00Z","model_version":"m1","canary":{"id":"c1","response_sha256":"ABC"}}"#,
        );
        let p = Profile::build(&log);
        assert_eq!(p.window.traffic_events, 2);
        assert_eq!(p.window.canary_events, 1);
        assert_eq!(p.numeric["input.len"].n, 1);
        assert_eq!(p.rate("missing.len").unwrap(), Count::new(1, 2));
        assert_eq!(p.categorical["input.topic"].counts["refund"], 1);
        assert_eq!(p.rate("output.refusal").unwrap(), Count::new(1, 2));
        assert_eq!(
            p.rate("safety.critical_violation").unwrap(),
            Count::new(1, 2)
        );
        assert_eq!(
            p.rate("safety.guardrail_block.output:violence").unwrap(),
            Count::new(1, 2)
        );
        assert_eq!(p.rate("oversight.override").unwrap(), Count::new(1, 1));
        let emb = p.embedding.as_ref().unwrap();
        assert_eq!((emb.dim, emb.n, emb.dimension_mismatches), (2, 1, 1));
        assert!(p.canaries["c1"].contains("abc"));
        // Round-trips through JSON.
        let back: Profile = serde_json::from_str(&p.to_json()).unwrap();
        assert_eq!(back, p);
    }
}
