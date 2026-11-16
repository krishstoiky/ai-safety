//! Small statistics helpers: rates with Wilson intervals, and Cohen's kappa.

use serde::{Deserialize, Serialize};

/// `k` events out of `n` trials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Count {
    pub k: usize,
    pub n: usize,
}

impl Count {
    pub fn new(k: usize, n: usize) -> Self {
        debug_assert!(k <= n);
        Count { k, n }
    }

    pub fn rate(&self) -> Option<f64> {
        (self.n > 0).then(|| self.k as f64 / self.n as f64)
    }

    /// 95% Wilson score interval.
    pub fn wilson95(&self) -> Option<(f64, f64)> {
        wilson(self.k, self.n, 1.959_963_984_540_054)
    }
}

/// Wilson score interval for a binomial proportion.
pub fn wilson(k: usize, n: usize, z: f64) -> Option<(f64, f64)> {
    if n == 0 {
        return None;
    }
    let n_f = n as f64;
    let p = k as f64 / n_f;
    let z2 = z * z;
    let denom = 1.0 + z2 / n_f;
    let centre = (p + z2 / (2.0 * n_f)) / denom;
    let half = z * ((p * (1.0 - p) / n_f) + z2 / (4.0 * n_f * n_f)).sqrt() / denom;
    // Exact bounds at the edges (avoids floating-point residue).
    let lo = if k == 0 {
        0.0
    } else {
        (centre - half).max(0.0)
    };
    let hi = if k == n {
        1.0
    } else {
        (centre + half).min(1.0)
    };
    Some((lo, hi))
}

/// Cohen's kappa for two binary raters. `None` if there are no pairs.
/// Returns 1.0 when both raters agree on every item and use a single label.
pub fn cohens_kappa(pairs: &[(bool, bool)]) -> Option<f64> {
    let n = pairs.len();
    if n == 0 {
        return None;
    }
    let n_f = n as f64;
    let agree = pairs.iter().filter(|(a, b)| a == b).count() as f64 / n_f;
    let a_yes = pairs.iter().filter(|(a, _)| *a).count() as f64 / n_f;
    let b_yes = pairs.iter().filter(|(_, b)| *b).count() as f64 / n_f;
    let expected = a_yes * b_yes + (1.0 - a_yes) * (1.0 - b_yes);
    if (1.0 - expected).abs() < f64::EPSILON {
        return Some(if (agree - 1.0).abs() < f64::EPSILON {
            1.0
        } else {
            0.0
        });
    }
    Some((agree - expected) / (1.0 - expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wilson_matches_reference() {
        // Reference: 10/100 -> (0.0552, 0.1744)
        let (lo, hi) = wilson(10, 100, 1.959_963_984_540_054).unwrap();
        assert!((lo - 0.0552).abs() < 1e-3, "{lo}");
        assert!((hi - 0.1744).abs() < 1e-3, "{hi}");
        // Zero events still has a non-zero upper bound.
        let (lo, hi) = Count::new(0, 50).wilson95().unwrap();
        assert_eq!(lo, 0.0);
        assert!(hi > 0.05 && hi < 0.08, "{hi}");
        assert!(Count::new(0, 0).wilson95().is_none());
    }

    #[test]
    fn kappa_values() {
        let perfect = vec![(true, true), (false, false), (true, true)];
        assert_eq!(cohens_kappa(&perfect), Some(1.0));
        // Classic example: 20 yes/yes, 5 yes/no, 10 no/yes, 15 no/no -> kappa 0.4
        let mut pairs = vec![];
        pairs.extend(std::iter::repeat_n((true, true), 20));
        pairs.extend(std::iter::repeat_n((true, false), 5));
        pairs.extend(std::iter::repeat_n((false, true), 10));
        pairs.extend(std::iter::repeat_n((false, false), 15));
        assert!((cohens_kappa(&pairs).unwrap() - 0.4).abs() < 1e-9);
        assert_eq!(cohens_kappa(&[]), None);
    }
}
