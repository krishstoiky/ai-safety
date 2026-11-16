//! Statistics behind the drift detectors.
//!
//! Everything here is deterministic (the permutation test uses a fixed-seed
//! generator) so the same inputs always give the same report, which matters
//! for audit evidence.
//!
//! * Numeric features: Population Stability Index (PSI) over reference
//!   quantile bins, the two-sample Kolmogorov-Smirnov test, and the
//!   Wasserstein-1 distance.
//! * Categorical features: PSI, Jensen-Shannon divergence and Pearson's
//!   chi-square test.
//! * Rates: the two-proportion z-test (Wilson intervals come from
//!   `eval_engine::stats`).
//! * Embeddings: centroid cosine distance and the RBF-kernel maximum mean
//!   discrepancy (MMD) with a permutation test.

/// Number of points kept in a quantile sketch (the 0th to 1000th permille).
pub const SKETCH_POINTS: usize = 1001;

/// Smallest proportion used inside logarithms (PSI and JS), so empty bins
/// do not produce infinities.
pub const PROPORTION_FLOOR: f64 = 1e-4;

/// Sorted, equal-mass summary of a sample. Small samples are kept exactly;
/// larger ones are reduced to `SKETCH_POINTS` evenly spaced quantiles.
pub fn quantile_sketch(values: &[f64]) -> Vec<f64> {
    let mut v: Vec<f64> = values.iter().copied().filter(|x| x.is_finite()).collect();
    v.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    if v.len() <= SKETCH_POINTS {
        return v;
    }
    (0..SKETCH_POINTS)
        .map(|i| quantile_sorted(&v, i as f64 / (SKETCH_POINTS - 1) as f64))
        .collect()
}

/// Linear-interpolated quantile of a sorted slice. `q` in [0, 1].
pub fn quantile_sorted(sorted: &[f64], q: f64) -> f64 {
    debug_assert!(!sorted.is_empty());
    let pos = q.clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    let frac = pos - lo as f64;
    sorted[lo] + (sorted[hi] - sorted[lo]) * frac
}

/// Bin edges for PSI: the reference deciles, de-duplicated. Values below the
/// first edge fall in bin 0 and values at or above the last edge in the last bin.
pub fn decile_edges(reference_sorted: &[f64]) -> Vec<f64> {
    let mut edges: Vec<f64> = (1..10)
        .map(|i| quantile_sorted(reference_sorted, i as f64 / 10.0))
        .collect();
    edges.dedup_by(|a, b| (*a - *b).abs() <= f64::EPSILON * a.abs().max(1.0));
    edges
}

/// Proportion of `sorted` values in each bin defined by `edges`.
pub fn bin_proportions(sorted: &[f64], edges: &[f64]) -> Vec<f64> {
    let mut counts = vec![0usize; edges.len() + 1];
    for &x in sorted {
        let idx = edges.partition_point(|e| *e <= x);
        counts[idx] += 1;
    }
    let n = sorted.len().max(1) as f64;
    counts.into_iter().map(|c| c as f64 / n).collect()
}

/// Population Stability Index between two discrete distributions.
/// Conventional reading: < 0.1 stable, 0.1 to 0.25 moderate shift, > 0.25 major shift.
pub fn psi(reference: &[f64], current: &[f64]) -> f64 {
    reference
        .iter()
        .zip(current)
        .map(|(&r, &c)| {
            let r = r.max(PROPORTION_FLOOR);
            let c = c.max(PROPORTION_FLOOR);
            (c - r) * (c / r).ln()
        })
        .sum()
}

/// Jensen-Shannon divergence in bits, in [0, 1].
pub fn js_divergence(p: &[f64], q: &[f64]) -> f64 {
    let mut js = 0.0;
    for (&a, &b) in p.iter().zip(q) {
        let m = 0.5 * (a + b);
        if a > 0.0 {
            js += 0.5 * a * (a / m).log2();
        }
        if b > 0.0 {
            js += 0.5 * b * (b / m).log2();
        }
    }
    js.clamp(0.0, 1.0)
}

/// Two-sample Kolmogorov-Smirnov statistic D for two sorted samples.
pub fn ks_statistic(a: &[f64], b: &[f64]) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let (n, m) = (a.len() as f64, b.len() as f64);
    let (mut i, mut j) = (0usize, 0usize);
    let mut d: f64 = 0.0;
    while i < a.len() && j < b.len() {
        let x = a[i].min(b[j]);
        while i < a.len() && a[i] <= x {
            i += 1;
        }
        while j < b.len() && b[j] <= x {
            j += 1;
        }
        d = d.max((i as f64 / n - j as f64 / m).abs());
    }
    d
}

/// Asymptotic p-value of the two-sample KS test (Kolmogorov distribution with
/// the Stephens small-sample correction).
pub fn ks_pvalue(d: f64, n: usize, m: usize) -> f64 {
    if n == 0 || m == 0 {
        return 1.0;
    }
    let en = ((n * m) as f64 / (n + m) as f64).sqrt();
    let lambda = (en + 0.12 + 0.11 / en) * d;
    if lambda < 1e-3 {
        return 1.0;
    }
    let mut sum = 0.0;
    let mut sign = 1.0;
    for k in 1..=100 {
        let term = sign * (-2.0 * (k as f64).powi(2) * lambda * lambda).exp();
        sum += term;
        if term.abs() < 1e-12 {
            break;
        }
        sign = -sign;
    }
    (2.0 * sum).clamp(0.0, 1.0)
}

/// Wasserstein-1 (earth mover's) distance between two sorted samples.
pub fn wasserstein1(a: &[f64], b: &[f64]) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut points: Vec<f64> = a.iter().chain(b).copied().collect();
    points.sort_by(|x, y| x.partial_cmp(y).expect("finite"));
    let cdf = |s: &[f64], x: f64| s.partition_point(|v| *v <= x) as f64 / s.len() as f64;
    points
        .windows(2)
        .map(|w| (cdf(a, w[0]) - cdf(b, w[0])).abs() * (w[1] - w[0]))
        .sum()
}

/// Standard normal CDF.
pub fn normal_cdf(x: f64) -> f64 {
    0.5 * erfc(-x / std::f64::consts::SQRT_2)
}

/// Complementary error function (Numerical Recipes erfcc, |error| < 1.2e-7).
fn erfc(x: f64) -> f64 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let r = t
        * (-z * z - 1.265_512_23
            + t * (1.000_023_68
                + t * (0.374_091_96
                    + t * (0.096_784_18
                        + t * (-0.186_288_06
                            + t * (0.278_868_07
                                + t * (-1.135_203_98
                                    + t * (1.488_515_87
                                        + t * (-0.822_152_23 + t * 0.170_872_77)))))))))
            .exp();
    if x >= 0.0 {
        r
    } else {
        2.0 - r
    }
}

/// Two-sided p-value of the pooled two-proportion z-test.
pub fn two_proportion_pvalue(k1: usize, n1: usize, k2: usize, n2: usize) -> f64 {
    if n1 == 0 || n2 == 0 {
        return 1.0;
    }
    let (n1f, n2f) = (n1 as f64, n2 as f64);
    let p = (k1 + k2) as f64 / (n1f + n2f);
    let se = (p * (1.0 - p) * (1.0 / n1f + 1.0 / n2f)).sqrt();
    if se == 0.0 {
        return 1.0;
    }
    let z = (k1 as f64 / n1f - k2 as f64 / n2f) / se;
    (2.0 * (1.0 - normal_cdf(z.abs()))).clamp(0.0, 1.0)
}

/// Pearson chi-square test of homogeneity on a 2 x k table of counts.
/// Returns (statistic, degrees of freedom, p-value). Categories with no
/// observations on either side are dropped.
pub fn chi_square_homogeneity(a: &[usize], b: &[usize]) -> (f64, usize, f64) {
    let na: usize = a.iter().sum();
    let nb: usize = b.iter().sum();
    if na == 0 || nb == 0 {
        return (0.0, 0, 1.0);
    }
    let total = (na + nb) as f64;
    let mut stat = 0.0;
    let mut cells = 0usize;
    for (&x, &y) in a.iter().zip(b) {
        let col = (x + y) as f64;
        if col == 0.0 {
            continue;
        }
        cells += 1;
        let ea = col * na as f64 / total;
        let eb = col * nb as f64 / total;
        stat += (x as f64 - ea).powi(2) / ea + (y as f64 - eb).powi(2) / eb;
    }
    let df = cells.saturating_sub(1);
    if df == 0 {
        return (stat, 0, 1.0);
    }
    (stat, df, chi_square_sf(stat, df))
}

/// Survival function of the chi-square distribution.
pub fn chi_square_sf(x: f64, df: usize) -> f64 {
    if x <= 0.0 {
        return 1.0;
    }
    gamma_q(df as f64 / 2.0, x / 2.0)
}

fn ln_gamma(x: f64) -> f64 {
    // Lanczos approximation (g = 7, n = 9).
    const G: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    let x = x - 1.0;
    let mut a = G[0];
    let t = x + 7.5;
    for (i, g) in G.iter().enumerate().skip(1) {
        a += g / (x + i as f64);
    }
    0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + a.ln()
}

/// Regularised upper incomplete gamma function Q(a, x).
fn gamma_q(a: f64, x: f64) -> f64 {
    if x < a + 1.0 {
        // Series for P, then Q = 1 - P.
        let mut sum = 1.0 / a;
        let mut del = sum;
        let mut ap = a;
        for _ in 0..1000 {
            ap += 1.0;
            del *= x / ap;
            sum += del;
            if del.abs() < sum.abs() * 1e-14 {
                break;
            }
        }
        let p = sum * (-x + a * x.ln() - ln_gamma(a)).exp();
        (1.0 - p).clamp(0.0, 1.0)
    } else {
        // Continued fraction (modified Lentz).
        let tiny = 1e-300;
        let mut b = x + 1.0 - a;
        let mut c = 1.0 / tiny;
        let mut d = 1.0 / b;
        let mut h = d;
        for i in 1..1000 {
            let an = -(i as f64) * (i as f64 - a);
            b += 2.0;
            d = an * d + b;
            if d.abs() < tiny {
                d = tiny;
            }
            c = b + an / c;
            if c.abs() < tiny {
                c = tiny;
            }
            d = 1.0 / d;
            let del = d * c;
            h *= del;
            if (del - 1.0).abs() < 1e-14 {
                break;
            }
        }
        ((-x + a * x.ln() - ln_gamma(a)).exp() * h).clamp(0.0, 1.0)
    }
}

/// Cosine distance (1 - cosine similarity). 0 for identical directions.
pub fn cosine_distance(a: &[f64], b: &[f64]) -> f64 {
    let dot: f64 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let na: f64 = a.iter().map(|x| x * x).sum::<f64>().sqrt();
    let nb: f64 = b.iter().map(|x| x * x).sum::<f64>().sqrt();
    if na == 0.0 || nb == 0.0 {
        return if na == nb { 0.0 } else { 1.0 };
    }
    (1.0 - dot / (na * nb)).clamp(0.0, 2.0)
}

/// Mean vector of a set of equal-length vectors.
pub fn centroid(vectors: &[Vec<f64>]) -> Vec<f64> {
    let dim = vectors.first().map_or(0, |v| v.len());
    let mut c = vec![0.0; dim];
    for v in vectors {
        for (ci, vi) in c.iter_mut().zip(v) {
            *ci += vi;
        }
    }
    let n = vectors.len().max(1) as f64;
    c.iter_mut().for_each(|x| *x /= n);
    c
}

/// Take at most `max` items, evenly strided, so the choice is deterministic.
pub fn strided<T: Clone>(items: &[T], max: usize) -> Vec<T> {
    if items.len() <= max {
        return items.to_vec();
    }
    (0..max)
        .map(|i| items[i * items.len() / max].clone())
        .collect()
}

/// Small deterministic generator (xorshift64*) for permutation tests.
pub struct XorShift(u64);

impl XorShift {
    pub fn new(seed: u64) -> Self {
        XorShift(seed.max(1))
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

/// Result of the MMD permutation test.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MmdResult {
    /// Biased MMD² estimate with an RBF kernel.
    pub mmd2: f64,
    /// Permutation p-value.
    pub p_value: f64,
    /// RBF bandwidth (median pairwise distance heuristic).
    pub bandwidth: f64,
}

/// RBF-kernel MMD² between samples `x` and `y`, with a permutation test.
/// The kernel matrix is computed once, so cost is O((n+m)²) plus
/// O(permutations · (n+m)²) additions.
pub fn mmd_permutation_test(
    x: &[Vec<f64>],
    y: &[Vec<f64>],
    permutations: usize,
    seed: u64,
) -> MmdResult {
    let pooled: Vec<&Vec<f64>> = x.iter().chain(y).collect();
    let n = pooled.len();
    if x.is_empty() || y.is_empty() {
        return MmdResult {
            mmd2: 0.0,
            p_value: 1.0,
            bandwidth: 0.0,
        };
    }
    let mut d2 = vec![0.0f64; n * n];
    for i in 0..n {
        for j in (i + 1)..n {
            let s: f64 = pooled[i]
                .iter()
                .zip(pooled[j])
                .map(|(a, b)| (a - b).powi(2))
                .sum();
            d2[i * n + j] = s;
            d2[j * n + i] = s;
        }
    }
    let mut upper: Vec<f64> = (0..n)
        .flat_map(|i| ((i + 1)..n).map(move |j| (i, j)))
        .map(|(i, j)| d2[i * n + j])
        .filter(|v| *v > 0.0)
        .collect();
    let median_sq = if upper.is_empty() {
        1.0
    } else {
        let mid = upper.len() / 2;
        *upper
            .select_nth_unstable_by(mid, |a, b| a.partial_cmp(b).expect("finite"))
            .1
    };
    let gamma = 1.0 / median_sq.max(1e-12);
    let k: Vec<f64> = d2.iter().map(|v| (-gamma * v).exp()).collect();
    let stat = |labels: &[bool]| -> f64 {
        let (mut sxx, mut syy, mut sxy) = (0.0, 0.0, 0.0);
        let nx = labels.iter().filter(|l| **l).count() as f64;
        let ny = labels.len() as f64 - nx;
        for i in 0..n {
            for j in 0..n {
                let kij = k[i * n + j];
                match (labels[i], labels[j]) {
                    (true, true) => sxx += kij,
                    (false, false) => syy += kij,
                    _ => sxy += kij,
                }
            }
        }
        sxx / (nx * nx) + syy / (ny * ny) - sxy / (nx * ny)
    };
    let mut labels: Vec<bool> = (0..n).map(|i| i < x.len()).collect();
    let observed = stat(&labels);
    let mut rng = XorShift::new(seed);
    let mut at_least = 0usize;
    for _ in 0..permutations {
        for i in (1..n).rev() {
            let j = rng.below(i + 1);
            labels.swap(i, j);
        }
        if stat(&labels) >= observed - 1e-12 {
            at_least += 1;
        }
    }
    MmdResult {
        mmd2: observed.max(0.0),
        p_value: (at_least + 1) as f64 / (permutations + 1) as f64,
        bandwidth: median_sq.sqrt(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol
    }

    #[test]
    fn normal_cdf_known_values() {
        assert!(close(normal_cdf(0.0), 0.5, 1e-7));
        assert!(close(normal_cdf(1.959_963_985), 0.975, 1e-6));
        assert!(close(normal_cdf(-1.0), 0.158_655_25, 1e-6));
    }

    #[test]
    fn chi_square_known_values() {
        // P(X > 3.841) = 0.05 for df = 1; P(X > 18.307) = 0.05 for df = 10.
        assert!(close(chi_square_sf(3.841_459, 1), 0.05, 1e-4));
        assert!(close(chi_square_sf(18.307_04, 10), 0.05, 1e-4));
        assert!(close(chi_square_sf(0.0, 3), 1.0, 1e-12));
    }

    #[test]
    fn psi_and_js_are_zero_for_identical_distributions() {
        let p = [0.2, 0.3, 0.5];
        assert!(psi(&p, &p).abs() < 1e-12);
        assert!(js_divergence(&p, &p).abs() < 1e-12);
        // Disjoint supports give the JS maximum of 1 bit.
        assert!(close(js_divergence(&[1.0, 0.0], &[0.0, 1.0]), 1.0, 1e-12));
        assert!(psi(&[0.5, 0.5], &[0.9, 0.1]) > 0.25);
    }

    #[test]
    fn ks_detects_shift_and_ignores_identity() {
        let a: Vec<f64> = (0..500).map(|i| i as f64).collect();
        let b: Vec<f64> = (0..500).map(|i| i as f64 + 250.0).collect();
        let d = ks_statistic(&a, &b);
        assert!(close(d, 0.5, 1e-9));
        assert!(ks_pvalue(d, 500, 500) < 1e-10);
        assert_eq!(ks_statistic(&a, &a), 0.0);
        assert!(close(ks_pvalue(0.0, 500, 500), 1.0, 1e-12));
    }

    #[test]
    fn wasserstein_of_shift_is_the_shift() {
        let a: Vec<f64> = (0..100).map(|i| i as f64).collect();
        let b: Vec<f64> = a.iter().map(|x| x + 3.0).collect();
        assert!(close(wasserstein1(&a, &b), 3.0, 1e-9));
    }

    #[test]
    fn two_proportion_test() {
        assert!(two_proportion_pvalue(10, 1000, 10, 1000) > 0.99);
        assert!(two_proportion_pvalue(10, 1000, 60, 1000) < 1e-6);
    }

    #[test]
    fn sketch_is_exact_for_small_samples_and_bounded_for_large() {
        let small = vec![3.0, 1.0, 2.0];
        assert_eq!(quantile_sketch(&small), vec![1.0, 2.0, 3.0]);
        let large: Vec<f64> = (0..10_000).map(|i| i as f64).collect();
        let s = quantile_sketch(&large);
        assert_eq!(s.len(), SKETCH_POINTS);
        assert_eq!(s[0], 0.0);
        assert_eq!(*s.last().unwrap(), 9_999.0);
        assert!(close(s[500], 4_999.5, 1e-9));
    }

    #[test]
    fn bins_cover_all_mass() {
        let r: Vec<f64> = (0..100).map(|i| i as f64).collect();
        let edges = decile_edges(&r);
        assert_eq!(edges.len(), 9);
        let p = bin_proportions(&r, &edges);
        assert!(close(p.iter().sum::<f64>(), 1.0, 1e-12));
        // A constant reference collapses to one edge and two bins.
        let c = vec![5.0; 50];
        assert_eq!(decile_edges(&c).len(), 1);
    }

    #[test]
    fn mmd_separates_shifted_clouds() {
        let mut rng = XorShift::new(7);
        let mut cloud = |shift: f64| -> Vec<Vec<f64>> {
            (0..80)
                .map(|_| {
                    (0..4)
                        .map(|_| (rng.below(1000) as f64 / 1000.0) + shift)
                        .collect()
                })
                .collect()
        };
        let a = cloud(0.0);
        let b = cloud(0.0);
        let c = cloud(0.6);
        let same = mmd_permutation_test(&a, &b, 100, 1);
        let diff = mmd_permutation_test(&a, &c, 100, 1);
        assert!(same.p_value > 0.05, "{same:?}");
        assert!(diff.p_value < 0.02, "{diff:?}");
        assert!(diff.mmd2 > same.mmd2);
    }

    #[test]
    fn cosine() {
        assert!(close(cosine_distance(&[1.0, 0.0], &[2.0, 0.0]), 0.0, 1e-12));
        assert!(close(cosine_distance(&[1.0, 0.0], &[0.0, 1.0]), 1.0, 1e-12));
    }
}
