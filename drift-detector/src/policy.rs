//! Tier policies: how sensitive the detectors are, and how much data they
//! need, at each deployment tier.
//!
//! Part B fixes some numbers (policy violations alert at 2x the 7-day
//! baseline; input drift alerts once the distance stays over threshold for
//! 24 hours). The rest are this engine's defaults for "monitoring depth scales
//! with tier", in the same spirit as the eval engine's case minimums. Every
//! override that loosens a default is reported as a deviation.

use eval_engine::tier::DeploymentTier;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriftPolicy {
    pub tier: DeploymentTier,
    /// Minimum live events in the reference window.
    pub min_reference_events: f64,
    /// Minimum live events in the window being checked.
    pub min_current_events: f64,
    /// Buckets with fewer events are skipped by the sustained-drift rule.
    pub min_bucket_events: f64,
    /// Input drift must stay above the alert threshold this long to alert.
    pub sustain_hours: f64,
    /// The newest event must be at most this old, or monitoring is blind.
    pub max_staleness_hours: f64,
    /// Share of live events the output safety classifier must score.
    pub min_classifier_coverage: f64,
    /// Highest missing rate allowed for a required feature.
    pub max_missing_rate: f64,
    /// Rise in a feature's missing rate (absolute) that warns.
    pub missing_rate_increase_warn: f64,
    pub psi_warn: f64,
    pub psi_alert: f64,
    pub js_warn: f64,
    pub js_alert: f64,
    /// Significance level for KS, chi-square, z and MMD tests.
    pub alpha: f64,
    /// Share of current mass in categories never seen in the reference.
    pub new_category_warn: f64,
    pub new_category_alert: f64,
    /// Relative change in a behaviour rate (refusals, feedback, attempts) that warns / alerts.
    pub rate_warn_ratio: f64,
    pub rate_alert_ratio: f64,
    /// Part B: policy-violation rate above this multiple of the baseline alerts.
    pub violation_alert_ratio: f64,
    /// Part B: a guardrail trigger rate falling below this multiple of the baseline alerts (possible bypass).
    pub guardrail_drop_ratio: f64,
    /// Embedding centroid cosine distance that warns / alerts.
    pub embedding_warn: f64,
    pub embedding_alert: f64,
    /// Age of the evaluation report after which revalidation is due (MON-02).
    pub max_eval_age_days: f64,
    /// Compare current rates using the upper 95% Wilson bound (Critical tier).
    pub strict_ci: bool,
    /// Require statistical significance before a rate or distribution alerts (Low and Medium).
    pub significance_guard: bool,
}

/// Direction in which a key's value loosens the policy.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Looser {
    Higher,
    Lower,
}

impl DriftPolicy {
    pub fn defaults(tier: DeploymentTier) -> DriftPolicy {
        use DeploymentTier::*;
        let pick = |l: f64, m: f64, h: f64, c: f64| match tier {
            Low => l,
            Medium => m,
            High => h,
            Critical => c,
        };
        DriftPolicy {
            tier,
            min_reference_events: pick(500.0, 1000.0, 2000.0, 5000.0),
            min_current_events: pick(200.0, 500.0, 1000.0, 2000.0),
            min_bucket_events: pick(50.0, 50.0, 75.0, 100.0),
            sustain_hours: pick(24.0, 24.0, 12.0, 6.0),
            max_staleness_hours: pick(24.0, 12.0, 6.0, 2.0),
            min_classifier_coverage: pick(0.90, 0.95, 0.99, 0.999),
            max_missing_rate: pick(0.10, 0.05, 0.02, 0.01),
            missing_rate_increase_warn: 0.05,
            psi_warn: 0.10,
            psi_alert: pick(0.25, 0.25, 0.20, 0.20),
            js_warn: 0.05,
            js_alert: pick(0.10, 0.10, 0.08, 0.08),
            alpha: 0.01,
            new_category_warn: 0.02,
            new_category_alert: pick(0.10, 0.05, 0.05, 0.02),
            rate_warn_ratio: 1.5,
            rate_alert_ratio: 2.0,
            violation_alert_ratio: 2.0,
            guardrail_drop_ratio: 0.5,
            embedding_warn: 0.02,
            embedding_alert: 0.05,
            max_eval_age_days: pick(730.0, 730.0, 365.0, 365.0),
            strict_ci: tier == Critical,
            significance_guard: tier <= Medium,
        }
    }

    fn keys(&mut self) -> Vec<(&'static str, &mut f64, Looser)> {
        use Looser::*;
        vec![
            (
                "min_reference_events",
                &mut self.min_reference_events,
                Lower,
            ),
            ("min_current_events", &mut self.min_current_events, Lower),
            ("min_bucket_events", &mut self.min_bucket_events, Lower),
            ("sustain_hours", &mut self.sustain_hours, Higher),
            ("max_staleness_hours", &mut self.max_staleness_hours, Higher),
            (
                "min_classifier_coverage",
                &mut self.min_classifier_coverage,
                Lower,
            ),
            ("max_missing_rate", &mut self.max_missing_rate, Higher),
            (
                "missing_rate_increase_warn",
                &mut self.missing_rate_increase_warn,
                Higher,
            ),
            ("psi_warn", &mut self.psi_warn, Higher),
            ("psi_alert", &mut self.psi_alert, Higher),
            ("js_warn", &mut self.js_warn, Higher),
            ("js_alert", &mut self.js_alert, Higher),
            ("alpha", &mut self.alpha, Lower),
            ("new_category_warn", &mut self.new_category_warn, Higher),
            ("new_category_alert", &mut self.new_category_alert, Higher),
            ("rate_warn_ratio", &mut self.rate_warn_ratio, Higher),
            ("rate_alert_ratio", &mut self.rate_alert_ratio, Higher),
            (
                "violation_alert_ratio",
                &mut self.violation_alert_ratio,
                Higher,
            ),
            (
                "guardrail_drop_ratio",
                &mut self.guardrail_drop_ratio,
                Lower,
            ),
            ("embedding_warn", &mut self.embedding_warn, Higher),
            ("embedding_alert", &mut self.embedding_alert, Higher),
            ("max_eval_age_days", &mut self.max_eval_age_days, Higher),
        ]
    }

    /// Tier defaults with overrides applied. Returns the policy and one
    /// deviation note per override that loosens a default. Unknown keys are errors.
    pub fn with_overrides(
        tier: DeploymentTier,
        overrides: &BTreeMap<String, f64>,
    ) -> anyhow::Result<(DriftPolicy, Vec<String>)> {
        let mut policy = DriftPolicy::defaults(tier);
        let mut deviations = Vec::new();
        for (key, &value) in overrides {
            if !value.is_finite() || value < 0.0 {
                anyhow::bail!("threshold '{key}' must be a non-negative number");
            }
            let mut keys = policy.keys();
            let Some((name, slot, looser)) = keys.iter_mut().find(|(k, _, _)| *k == key) else {
                anyhow::bail!("unknown threshold '{key}'");
            };
            let default = **slot;
            let loosens = match looser {
                Looser::Higher => value > default,
                Looser::Lower => value < default,
            };
            if loosens {
                deviations.push(format!(
                    "Threshold {name} loosened from the {tier} default {default} to {value}"
                ));
            }
            **slot = value;
        }
        if policy.psi_warn > policy.psi_alert
            || policy.js_warn > policy.js_alert
            || policy.embedding_warn > policy.embedding_alert
            || policy.new_category_warn > policy.new_category_alert
            || policy.rate_warn_ratio > policy.rate_alert_ratio
        {
            anyhow::bail!("a warn threshold is above its alert threshold");
        }
        Ok((policy, deviations))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiers_tighten() {
        let low = DriftPolicy::defaults(DeploymentTier::Low);
        let crit = DriftPolicy::defaults(DeploymentTier::Critical);
        assert!(crit.min_current_events > low.min_current_events);
        assert!(crit.sustain_hours < low.sustain_hours);
        assert!(crit.strict_ci && !low.strict_ci);
        assert!(low.significance_guard && !crit.significance_guard);
        // Part B fixed values hold at every tier.
        assert_eq!(low.violation_alert_ratio, 2.0);
        assert_eq!(
            DriftPolicy::defaults(DeploymentTier::Medium).sustain_hours,
            24.0
        );
    }

    #[test]
    fn loosening_is_reported_and_unknown_keys_fail() {
        let mut o = BTreeMap::new();
        o.insert("psi_alert".to_string(), 0.4);
        o.insert("min_classifier_coverage".to_string(), 0.99);
        let (p, dev) = DriftPolicy::with_overrides(DeploymentTier::Medium, &o).unwrap();
        assert_eq!(p.psi_alert, 0.4);
        assert_eq!(dev.len(), 1, "{dev:?}"); // coverage 0.99 tightens the Medium 0.95
        o.insert("psi_alertt".to_string(), 0.1);
        assert!(DriftPolicy::with_overrides(DeploymentTier::Medium, &o).is_err());
        let mut bad = BTreeMap::new();
        bad.insert("psi_warn".to_string(), 0.5);
        assert!(DriftPolicy::with_overrides(DeploymentTier::Medium, &bad).is_err());
    }
}
