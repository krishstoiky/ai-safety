//! Tier thresholds for enforcement: how fast the engine relaxes, how long
//! evidence stays valid, and how much human review each posture adds.
//!
//! The source documents fix the shape (fail closed, halt and roll back on a
//! breach, escalate repeated problems, waivers with expiry) but not these
//! numbers. **Every value here is this engine's default, for you to
//! calibrate**, in the same spirit as the eval engine's case minimums and the
//! drift detector's tier policy. Override them in `[thresholds]`; every
//! override that loosens a default is reported as a deviation.

use eval_engine::tier::DeploymentTier;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Thresholds {
    pub tier: DeploymentTier,
    /// Consecutive runs whose signals point lower before the posture steps down one level. CALIBRATE.
    pub clean_runs_to_step_down: f64,
    /// Minimum hours at a posture before it may step down. CALIBRATE.
    pub min_hours_at_posture: f64,
    /// Window for the repeat rule (section 5.3 "repeated" problems). CALIBRATE.
    pub repeat_window_days: f64,
    /// A rule that fires at Hold or above this many times in the window
    /// (including this run) escalates one more posture, up to Restricted. CALIBRATE.
    pub repeat_count: f64,
    /// A drift report older than this is treated as no monitoring (fail closed). CALIBRATE.
    pub max_drift_report_age_hours: f64,
    /// An evaluation report older than this needs revalidation (MON-02). Matches the drift detector.
    pub max_eval_age_days: f64,
    /// The directive expires after this; a gateway holding an expired
    /// directive must enforce Restricted (fail closed). CALIBRATE.
    pub directive_ttl_hours: f64,
    /// Share of Normal-posture traffic sampled for human review. Higher
    /// postures multiply it (x2 Elevated, x4 Hold, x10 Restricted). CALIBRATE.
    pub review_sample_rate: f64,
    /// Request rate multiplier at Hold (1.0 = unchanged). CALIBRATE.
    pub rate_limit_hold: f64,
    /// Request rate multiplier at Restricted. CALIBRATE.
    pub rate_limit_restricted: f64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Looser {
    Higher,
    Lower,
}

impl Thresholds {
    pub fn defaults(tier: DeploymentTier) -> Thresholds {
        use DeploymentTier::*;
        let pick = |l: f64, m: f64, h: f64, c: f64| match tier {
            Low => l,
            Medium => m,
            High => h,
            Critical => c,
        };
        Thresholds {
            tier,
            clean_runs_to_step_down: pick(1.0, 2.0, 3.0, 4.0),
            min_hours_at_posture: pick(12.0, 24.0, 48.0, 72.0),
            repeat_window_days: pick(14.0, 30.0, 60.0, 90.0),
            repeat_count: pick(3.0, 3.0, 2.0, 2.0),
            max_drift_report_age_hours: pick(48.0, 24.0, 12.0, 6.0),
            max_eval_age_days: pick(730.0, 730.0, 365.0, 365.0),
            directive_ttl_hours: pick(48.0, 24.0, 12.0, 6.0),
            review_sample_rate: pick(0.005, 0.01, 0.05, 0.10),
            rate_limit_hold: 0.75,
            rate_limit_restricted: 0.5,
        }
    }

    fn keys(&mut self) -> Vec<(&'static str, &mut f64, Looser)> {
        use Looser::*;
        vec![
            (
                "clean_runs_to_step_down",
                &mut self.clean_runs_to_step_down,
                Lower,
            ),
            (
                "min_hours_at_posture",
                &mut self.min_hours_at_posture,
                Lower,
            ),
            ("repeat_window_days", &mut self.repeat_window_days, Lower),
            ("repeat_count", &mut self.repeat_count, Higher),
            (
                "max_drift_report_age_hours",
                &mut self.max_drift_report_age_hours,
                Higher,
            ),
            ("max_eval_age_days", &mut self.max_eval_age_days, Higher),
            ("directive_ttl_hours", &mut self.directive_ttl_hours, Higher),
            ("review_sample_rate", &mut self.review_sample_rate, Lower),
            ("rate_limit_hold", &mut self.rate_limit_hold, Higher),
            (
                "rate_limit_restricted",
                &mut self.rate_limit_restricted,
                Higher,
            ),
        ]
    }

    /// Tier defaults with `[thresholds]` overrides applied. Returns the
    /// thresholds and a deviation note for each override that loosens a default.
    pub fn with_overrides(
        tier: DeploymentTier,
        overrides: &BTreeMap<String, f64>,
    ) -> anyhow::Result<(Thresholds, Vec<String>)> {
        let mut t = Thresholds::defaults(tier);
        let mut deviations = Vec::new();
        let known: Vec<&'static str> = t.keys().into_iter().map(|(k, _, _)| k).collect();
        for (key, value) in overrides {
            if !value.is_finite() || *value < 0.0 {
                anyhow::bail!("threshold `{key}` must be a non-negative number");
            }
            let mut found = false;
            for (k, slot, looser) in t.keys() {
                if k != key {
                    continue;
                }
                found = true;
                let default = *slot;
                let loosens = match looser {
                    Looser::Higher => *value > default,
                    Looser::Lower => *value < default,
                };
                if loosens {
                    deviations.push(format!(
                        "Threshold `{key}` loosened from the {tier} default {default} to {value}"
                    ));
                }
                *slot = *value;
            }
            if !found {
                anyhow::bail!("unknown threshold `{key}` (known: {})", known.join(", "));
            }
        }
        for (k, v) in [
            ("review_sample_rate", t.review_sample_rate),
            ("rate_limit_hold", t.rate_limit_hold),
            ("rate_limit_restricted", t.rate_limit_restricted),
        ] {
            if v > 1.0 {
                anyhow::bail!("threshold `{k}` is a fraction and must be at most 1");
            }
        }
        if t.clean_runs_to_step_down < 1.0 {
            anyhow::bail!("threshold `clean_runs_to_step_down` must be at least 1");
        }
        if t.repeat_count < 2.0 {
            anyhow::bail!("threshold `repeat_count` must be at least 2");
        }
        Ok((t, deviations))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_scaling_and_deviations() {
        let lo = Thresholds::defaults(DeploymentTier::Low);
        let crit = Thresholds::defaults(DeploymentTier::Critical);
        assert!(crit.clean_runs_to_step_down > lo.clean_runs_to_step_down);
        assert!(crit.max_drift_report_age_hours < lo.max_drift_report_age_hours);

        let mut o = BTreeMap::new();
        o.insert("min_hours_at_posture".to_string(), 1.0);
        o.insert("max_drift_report_age_hours".to_string(), 6.0);
        let (t, dev) = Thresholds::with_overrides(DeploymentTier::Medium, &o).unwrap();
        assert_eq!(t.min_hours_at_posture, 1.0);
        assert_eq!(dev.len(), 1, "only the loosening override is a deviation");
        assert!(dev[0].contains("min_hours_at_posture"));

        o.insert("typo".to_string(), 1.0);
        assert!(Thresholds::with_overrides(DeploymentTier::Medium, &o).is_err());
        let mut bad = BTreeMap::new();
        bad.insert("repeat_count".to_string(), 1.0);
        assert!(Thresholds::with_overrides(DeploymentTier::Medium, &bad).is_err());
    }
}
