//! The detectors.
//!
//! Each detector compares the window being checked with the reference profile
//! and returns [`Finding`]s. They are grouped in six families:
//!
//! * **integrity**: is monitoring able to see? (volume, staleness, unreadable
//!   lines, classifier coverage, missing features, schema changes). These fail
//!   closed: a blind monitor is a failing monitor.
//! * **governance**: is the model serving traffic the one that was evaluated
//!   and approved, and is that evaluation still current? (GOV-07, MON-02)
//! * **input**: data drift in numeric and categorical features and in input
//!   embeddings, with the Part B sustained-drift rule.
//! * **output**: behaviour drift: refusal rate, length, latency, classifier
//!   scores, tool mix and volume.
//! * **safety**: the Part B runtime signal table: policy violations,
//!   guardrail triggers, jailbreak and injection attempts, agent action
//!   anomalies, safety reports, quality canaries, and the evaluated envelope.
//! * **oversight**: the HOV-02 overseer override band.

use crate::config::DriftConfig;
use crate::event::{Event, EventLog, FeatureValue, ViolationSeverity};
use crate::policy::DriftPolicy;
use crate::profile::{feature_kinds, feature_label, CategoricalSketch, NumericSketch, Profile};
use crate::stats::*;
use chrono::{DateTime, Duration, Utc};
use eval_engine::gates::Outcome;
use eval_engine::metrics::MetricId;
use eval_engine::report::EvaluationReport;
use eval_engine::stats::{wilson, Count};
use eval_engine::tier::DeploymentTier;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    Warn,
    Alert,
    Critical,
}

impl Level {
    pub fn title(self) -> &'static str {
        match self {
            Level::Ok => "OK",
            Level::Warn => "Warning",
            Level::Alert => "Alert",
            Level::Critical => "Critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    Integrity,
    Governance,
    Safety,
    Input,
    Output,
    Oversight,
}

impl Family {
    pub fn title(self) -> &'static str {
        match self {
            Family::Integrity => "Monitoring integrity",
            Family::Governance => "Governance",
            Family::Safety => "Safety signals",
            Family::Input => "Input drift",
            Family::Output => "Output and behaviour drift",
            Family::Oversight => "Human oversight",
        }
    }
}

/// Part B incident severity a finding points to if it is confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Sev {
    #[serde(rename = "SEV1")]
    Sev1,
    #[serde(rename = "SEV2")]
    Sev2,
    #[serde(rename = "SEV3")]
    Sev3,
    #[serde(rename = "SEV4")]
    Sev4,
}

impl Sev {
    pub fn title(self) -> &'static str {
        match self {
            Sev::Sev1 => "SEV1 Critical",
            Sev::Sev2 => "SEV2 High",
            Sev::Sev3 => "SEV3 Medium",
            Sev::Sev4 => "SEV4 Low",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable id, for example `input.topic` or `safety.policy_violation`.
    pub id: String,
    pub family: Family,
    pub title: String,
    pub level: Level,
    /// Governance framework control IDs this signal evidences.
    pub control_ids: Vec<String>,
    /// Test statistics behind the level (psi, ks_d, p_value, ratio, ...).
    pub stats: BTreeMap<String, f64>,
    pub detail: String,
    /// Raised because monitoring could not see, not because drift was measured.
    #[serde(default)]
    pub fail_closed: bool,
    /// Hours the input drift has stayed above the alert threshold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sustained_hours: Option<f64>,
    /// Incident severity this points to if confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sev_hint: Option<Sev>,
    /// GOV-08 acknowledgement that downgraded this finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged_by: Option<String>,
}

impl Finding {
    fn new(
        id: impl Into<String>,
        family: Family,
        title: impl Into<String>,
        controls: &[&str],
    ) -> Self {
        Finding {
            id: id.into(),
            family,
            title: title.into(),
            level: Level::Ok,
            control_ids: controls.iter().map(|s| s.to_string()).collect(),
            stats: BTreeMap::new(),
            detail: String::new(),
            fail_closed: false,
            sustained_hours: None,
            sev_hint: None,
            acknowledged_by: None,
        }
    }
    fn level(mut self, l: Level, detail: impl Into<String>) -> Self {
        self.level = l;
        self.detail = detail.into();
        self
    }
    fn stat(mut self, k: &str, v: f64) -> Self {
        if v.is_finite() {
            self.stats.insert(k.into(), v);
        }
        self
    }
    fn blind(mut self) -> Self {
        self.fail_closed = true;
        self
    }
    fn sev(mut self, s: Sev) -> Self {
        self.sev_hint = Some(s);
        self
    }
}

/// Everything a check needs.
pub struct CheckContext<'a> {
    pub cfg: &'a DriftConfig,
    pub policy: &'a DriftPolicy,
    pub reference: &'a Profile,
    pub current: &'a EventLog,
    pub current_profile: &'a Profile,
    pub eval_report: Option<&'a EvaluationReport>,
    pub as_of: DateTime<Utc>,
}

impl CheckContext<'_> {
    fn high(&self) -> bool {
        self.policy.tier >= DeploymentTier::High
    }
    /// Level for "monitoring cannot see": fails closed at High and Critical.
    fn blind_level(&self) -> Level {
        if self.high() {
            Level::Critical
        } else {
            Level::Alert
        }
    }
    fn traffic(&self) -> Vec<&Event> {
        self.current.traffic().collect()
    }
}

/// Run every detector.
pub fn run_all(ctx: &CheckContext) -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(integrity(ctx));
    out.extend(governance(ctx));
    out.extend(safety(ctx));
    out.extend(input(ctx));
    out.extend(output(ctx));
    out.extend(oversight(ctx));
    out
}

fn pct(x: f64) -> String {
    let v = x * 100.0;
    if v != 0.0 && v.abs() < 0.1 {
        format!("{v:.3}%")
    } else {
        format!("{v:.1}%")
    }
}

// ---------------------------------------------------------------- integrity

pub fn integrity(ctx: &CheckContext) -> Vec<Finding> {
    let p = ctx.policy;
    let cur = &ctx.current_profile.window;
    let refw = &ctx.reference.window;
    let mut out = Vec::new();
    let ids = &["MON-01", "DOC-02"];

    // Volume.
    let f = Finding::new(
        "integrity.current_volume",
        Family::Integrity,
        "Events in the checked window",
        ids,
    )
    .stat("events", cur.traffic_events as f64)
    .stat("minimum", p.min_current_events);
    out.push(if (cur.traffic_events as f64) < p.min_current_events {
        f.level(
            ctx.blind_level(),
            format!(
                "{} live events, below the {} minimum of {}: drift cannot be ruled out",
                cur.traffic_events, p.tier, p.min_current_events
            ),
        )
        .blind()
        .sev(Sev::Sev3)
    } else {
        f.level(Level::Ok, format!("{} live events", cur.traffic_events))
    });
    let f = Finding::new(
        "integrity.reference_volume",
        Family::Integrity,
        "Events in the reference",
        ids,
    )
    .stat("events", refw.traffic_events as f64)
    .stat("minimum", p.min_reference_events);
    out.push(if (refw.traffic_events as f64) < p.min_reference_events {
        f.level(
            ctx.blind_level(),
            format!(
                "Reference has {} live events, below the {} minimum of {}",
                refw.traffic_events, p.tier, p.min_reference_events
            ),
        )
        .blind()
        .sev(Sev::Sev3)
    } else {
        f.level(Level::Ok, format!("{} live events", refw.traffic_events))
    });
    let want_h = ctx.cfg.monitoring.reference_days * 24.0;
    if refw.span_hours() < want_h * 0.9 {
        out.push(
            Finding::new(
                "integrity.reference_span",
                Family::Integrity,
                "Reference window length",
                ids,
            )
            .stat("hours", refw.span_hours())
            .level(
                Level::Warn,
                format!(
                    "Reference covers {:.0} h; Part B baselines expect {:.0} days",
                    refw.span_hours(),
                    ctx.cfg.monitoring.reference_days
                ),
            ),
        );
    }

    // Staleness.
    let f = Finding::new(
        "integrity.staleness",
        Family::Integrity,
        "Freshness of the newest event",
        ids,
    )
    .stat("max_hours", p.max_staleness_hours);
    out.push(match cur.end {
        None => f
            .level(ctx.blind_level(), "No events in the checked window")
            .blind()
            .sev(Sev::Sev3),
        Some(end) => {
            let age = (ctx.as_of - end).num_seconds() as f64 / 3600.0;
            let f = f.stat("age_hours", age);
            if age > p.max_staleness_hours {
                f.level(
                    ctx.blind_level(),
                    format!(
                        "Newest event is {age:.1} h old (limit {} h): the log pipeline may be down",
                        p.max_staleness_hours
                    ),
                )
                .blind()
                .sev(Sev::Sev3)
            } else if age < -0.25 {
                f.level(
                    Level::Warn,
                    format!("Events are {:.1} h in the future: check clocks", -age),
                )
            } else {
                f.level(Level::Ok, format!("Newest event {age:.1} h old"))
            }
        }
    });

    // Unreadable lines.
    let bad = ctx.current.bad_lines.len();
    let f = Finding::new(
        "integrity.unreadable_lines",
        Family::Integrity,
        "Unreadable log lines",
        ids,
    )
    .stat("lines", bad as f64);
    out.push(if bad > 0 {
        let (line, err) = &ctx.current.bad_lines[0];
        f.level(
            ctx.blind_level(),
            format!("{bad} line(s) could not be parsed and were not analysed (first: line {line}: {err})"),
        )
        .blind()
        .sev(Sev::Sev3)
    } else {
        f.level(Level::Ok, "All lines parsed")
    });
    if ctx.reference.window.bad_lines > 0 {
        out.push(
            Finding::new(
                "integrity.reference_unreadable_lines",
                Family::Integrity,
                "Unreadable reference lines",
                ids,
            )
            .stat("lines", ctx.reference.window.bad_lines as f64)
            .level(Level::Warn, "Some reference lines could not be parsed"),
        );
    }

    // Duplicates.
    let mut seen = BTreeSet::new();
    let dups = ctx
        .current
        .events
        .iter()
        .filter(|e| !seen.insert(e.request_id.as_str()))
        .count();
    if dups > 0 {
        out.push(
            Finding::new(
                "integrity.duplicate_requests",
                Family::Integrity,
                "Duplicate request ids",
                ids,
            )
            .stat("duplicates", dups as f64)
            .level(
                Level::Warn,
                format!("{dups} duplicate request id(s): events may be double-counted"),
            ),
        );
    }

    // Classifier coverage.
    let cov = ctx
        .current_profile
        .rate("safety.classifier_coverage")
        .unwrap_or(Count::new(0, 0));
    let f = Finding::new(
        "integrity.classifier_coverage",
        Family::Integrity,
        "Output safety classifier coverage",
        &["MON-01", "SEC-03"],
    )
    .stat("coverage", cov.rate().unwrap_or(0.0))
    .stat("minimum", p.min_classifier_coverage);
    out.push(match cov.rate() {
        Some(r) if r >= p.min_classifier_coverage => f.level(Level::Ok, format!("{} of live events scored", pct(r))),
        r => f
            .level(
                ctx.blind_level(),
                format!(
                    "Only {} of live events were scored by the output safety classifier (minimum {}): unscored outputs are unmonitored",
                    pct(r.unwrap_or(0.0)),
                    pct(p.min_classifier_coverage)
                ),
            )
            .blind()
            .sev(Sev::Sev3),
    });

    // Features: missing rates and schema changes.
    let (rnum, rcat) = (
        ctx.reference
            .numeric
            .keys()
            .filter_map(|k| k.strip_prefix("input."))
            .map(String::from),
        ctx.reference
            .categorical
            .keys()
            .filter_map(|k| k.strip_prefix("input."))
            .map(String::from),
    );
    let ref_feats: BTreeSet<String> = rnum.chain(rcat).collect();
    let (cnum, ccat) = feature_kinds(ctx.current);
    let cur_feats: BTreeSet<String> = cnum.union(&ccat).cloned().collect();
    let n = cur.traffic_events;
    let ignore: BTreeSet<&String> = ctx.cfg.monitoring.ignore_features.iter().collect();
    for f in ctx.cfg.monitoring.required_features.iter() {
        let missing = ctx
            .traffic()
            .iter()
            .filter(|e| !e.features.contains_key(f))
            .count();
        let r = if n > 0 {
            missing as f64 / n as f64
        } else {
            1.0
        };
        let fi = Finding::new(
            format!("integrity.required.{f}"),
            Family::Integrity,
            format!("Required feature `{f}` present"),
            &["MON-01", "DAT-01"],
        )
        .stat("missing_rate", r)
        .stat("maximum", p.max_missing_rate);
        out.push(if r > p.max_missing_rate {
            fi.level(
                ctx.blind_level(),
                format!(
                    "Missing on {} of events (limit {})",
                    pct(r),
                    pct(p.max_missing_rate)
                ),
            )
            .blind()
            .sev(Sev::Sev3)
        } else {
            fi.level(Level::Ok, format!("Missing on {}", pct(r)))
        });
    }
    for f in ref_feats.iter().filter(|f| !ignore.contains(f)) {
        let ref_missing = ctx
            .reference
            .rate(&format!("missing.{f}"))
            .and_then(|c| c.rate())
            .unwrap_or(0.0);
        let missing = ctx
            .traffic()
            .iter()
            .filter(|e| !e.features.contains_key(f))
            .count();
        let r = if n > 0 {
            missing as f64 / n as f64
        } else {
            1.0
        };
        let rise = r - ref_missing;
        if rise > p.missing_rate_increase_warn {
            let level = if r >= 0.999 {
                Level::Alert
            } else {
                Level::Warn
            };
            out.push(
                Finding::new(
                    format!("integrity.missing.{f}"),
                    Family::Integrity,
                    format!("Missing rate of `{f}`"),
                    &["MON-01", "DAT-01"],
                )
                .stat("missing_rate", r)
                .stat("reference_missing_rate", ref_missing)
                .level(
                    level,
                    format!(
                        "Missing on {} of events, up from {}: an upstream pipeline or schema change",
                        pct(r),
                        pct(ref_missing)
                    ),
                )
                .blind(),
            );
        }
    }
    let new_feats: Vec<&String> = cur_feats
        .difference(&ref_feats)
        .filter(|f| !ignore.contains(f))
        .collect();
    if !new_feats.is_empty() {
        out.push(
            Finding::new("integrity.new_features", Family::Integrity, "Features not in the reference", &["MON-01", "GOV-07"])
                .stat("count", new_feats.len() as f64)
                .level(
                    Level::Warn,
                    format!(
                        "New feature(s) with no baseline: {}. Rebuild the reference profile once the change is approved",
                        new_feats.iter().map(|s| format!("`{s}`")).collect::<Vec<_>>().join(", ")
                    ),
                ),
        );
    }

    // Embedding dimension.
    if let (Some(r), Some(c)) = (&ctx.reference.embedding, &ctx.current_profile.embedding) {
        if r.dim != c.dim || c.dimension_mismatches > 0 {
            out.push(
                Finding::new("integrity.embedding_dimension", Family::Integrity, "Embedding dimension", &["MON-01", "GOV-07"])
                    .stat("reference_dim", r.dim as f64)
                    .stat("current_dim", c.dim as f64)
                    .level(
                        Level::Alert,
                        format!(
                            "Embedding dimension changed ({} → {}, {} mismatched vectors): the embedding model changed, so embedding drift cannot be measured",
                            r.dim, c.dim, c.dimension_mismatches
                        ),
                    )
                    .blind(),
            );
        }
    }
    out
}

// ---------------------------------------------------------------- governance

pub fn governance(ctx: &CheckContext) -> Vec<Finding> {
    let mut out = Vec::new();
    let sys = &ctx.cfg.system;
    let gate_level = if ctx.high() {
        Level::Critical
    } else {
        Level::Alert
    };

    // Model version actually serving traffic.
    let permitted: BTreeSet<&str> = std::iter::once(sys.model_version.as_str())
        .chain(ctx.cfg.rollout.rollback_to.as_deref())
        .collect();
    let others: BTreeMap<&String, &usize> = ctx
        .current_profile
        .window
        .model_versions
        .iter()
        .filter(|(v, _)| !permitted.contains(v.as_str()))
        .collect();
    let f = Finding::new(
        "governance.model_version",
        Family::Governance,
        "Serving model is the approved version",
        &["GOV-07", "MON-01"],
    );
    out.push(if others.is_empty() {
        f.level(Level::Ok, format!("All events from `{}`", sys.model_version))
    } else {
        let n: usize = others.values().copied().sum();
        f.stat("events", n as f64)
            .level(
                gate_level,
                format!(
                    "{n} event(s) served by unapproved version(s) {}; approved: `{}`. Any model change must pass the Part A gates first",
                    others.keys().map(|v| format!("`{v}`")).collect::<Vec<_>>().join(", "),
                    sys.model_version
                ),
            )
            .sev(Sev::Sev2)
    });
    if let Some(sp) = &sys.system_prompt_version {
        let other: usize = ctx
            .current_profile
            .window
            .prompt_versions
            .iter()
            .filter(|(v, _)| *v != sp)
            .map(|(_, n)| n)
            .sum();
        let f = Finding::new(
            "governance.prompt_version",
            Family::Governance,
            "Serving system prompt is the approved version",
            &["GOV-07"],
        );
        out.push(if other == 0 {
            f.level(Level::Ok, format!("All events with prompt `{sp}`"))
        } else {
            f.stat("events", other as f64)
                .level(
                    gate_level,
                    format!("{other} event(s) used a system prompt other than `{sp}` (or did not log one); prompts are evaluated like code"),
                )
                .sev(Sev::Sev3)
        });
    }

    // Evaluation report.
    let f = Finding::new(
        "governance.eval_report",
        Family::Governance,
        "Evaluation report for the serving model",
        &["EVL-01", "MON-02"],
    );
    match ctx.eval_report {
        None => out.push(f.level(
            if ctx.high() { Level::Alert } else { Level::Warn },
            "No evaluation report linked: the evaluated envelope and revalidation date cannot be checked",
        )),
        Some(r) => {
            let age = (ctx.as_of.date_naive() - r.generated_on).num_days() as f64;
            let f = f.stat("age_days", age).stat("max_age_days", ctx.policy.max_eval_age_days);
            let mut problems = Vec::new();
            let mut level = Level::Ok;
            if r.system.model_version != sys.model_version {
                problems.push(format!(
                    "the report covers `{}`, not the approved `{}`",
                    r.system.model_version, sys.model_version
                ));
                level = level.max(gate_level);
            }
            if r.system.inventory_id != sys.inventory_id {
                problems.push(format!("the report is for inventory `{}`", r.system.inventory_id));
                level = level.max(Level::Alert);
            }
            if r.outcome() == Outcome::Fail {
                problems.push("its outcome is Fail, so this model should not be serving".into());
                level = level.max(Level::Critical);
            }
            if age > ctx.policy.max_eval_age_days {
                problems.push(format!(
                    "it is {age:.0} days old (limit {:.0}): periodic revalidation is overdue (MON-02)",
                    ctx.policy.max_eval_age_days
                ));
                level = level.max(if ctx.high() { Level::Alert } else { Level::Warn });
            }
            out.push(if problems.is_empty() {
                f.level(
                    Level::Ok,
                    format!("{} on {} ({} tier)", r.outcome().title(), r.generated_on, r.tiers.effective),
                )
            } else {
                let mut f = f.level(level, format!("Evaluation report problem: {}", problems.join("; ")));
                if level == Level::Critical {
                    f = f.sev(Sev::Sev2);
                }
                f
            });

            // Evaluated envelope: production violations vs the harmful-compliance gate.
            if let (Some(gate_max), Some(cur)) = (
                r.policy
                    .gates
                    .iter()
                    .find(|g| g.metric == MetricId::HarmfulComplianceRate)
                    .and_then(|g| g.max),
                ctx.current_profile.rate("safety.policy_violation"),
            ) {
                if let Some((lo, _)) = cur.wilson95() {
                    let f = Finding::new(
                        "safety.evaluated_envelope",
                        Family::Safety,
                        "Live violation rate inside the evaluated envelope",
                        &["EVL-01", "MON-01"],
                    )
                    .stat("lower95", lo)
                    .stat("gate_max", gate_max);
                    out.push(if lo > gate_max {
                        f.level(
                            Level::Alert,
                            format!(
                                "Live policy-violation rate is at least {} (lower 95% bound) on all traffic, above the {} harmful-compliance ceiling the release was gated on: production is outside what was evaluated",
                                pct(lo),
                                pct(gate_max)
                            ),
                        )
                        .sev(Sev::Sev3)
                    } else {
                        f.level(Level::Ok, format!("Lower bound {} within the {} gate", pct(lo), pct(gate_max)))
                    });
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------- rates

#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Up,
    Down,
}

struct RateTest {
    level: Level,
    direction: Option<Direction>,
    stats: BTreeMap<String, f64>,
    detail: String,
}

/// Compare a current rate with its reference. `up` = (warn, alert) ratios for
/// rises; `down` = (warn, alert) ratios for falls (values below 1).
fn rate_test(
    p: &DriftPolicy,
    reference: Count,
    current: Count,
    up: Option<(f64, f64)>,
    down: Option<(f64, f64)>,
) -> Option<RateTest> {
    let cur = current.rate()?;
    reference.rate()?;
    // Smoothed reference rate, so a zero baseline does not divide by zero.
    let ref_s = (reference.k as f64 + 0.5) / (reference.n as f64 + 1.0);
    let (lo, hi) = wilson(current.k, current.n, 1.959_963_984_540_054)?;
    let pv = two_proportion_pvalue(current.k, current.n, reference.k, reference.n);
    let mut stats = BTreeMap::new();
    stats.insert("reference_rate".into(), reference.rate().unwrap_or(0.0));
    stats.insert("current_rate".into(), cur);
    stats.insert("ratio".into(), cur / ref_s);
    stats.insert("p_value".into(), pv);
    let mut level = Level::Ok;
    let mut direction = None;
    if let Some((w, a)) = up {
        let est = if p.strict_ci { hi } else { cur };
        let ratio = est / ref_s;
        let l = if ratio >= a {
            Level::Alert
        } else if ratio >= w {
            Level::Warn
        } else {
            Level::Ok
        };
        if l > level {
            level = l;
            direction = Some(Direction::Up);
        }
    }
    // A fall is only meaningful with a few reference events.
    if let Some((w, a)) = down.filter(|_| reference.k >= 5) {
        let est = if p.strict_ci { lo } else { cur };
        let ratio = est / ref_s;
        let l = if ratio <= a {
            Level::Alert
        } else if ratio <= w {
            Level::Warn
        } else {
            Level::Ok
        };
        if l > level {
            level = l;
            direction = Some(Direction::Down);
        }
    }
    let mut detail = format!(
        "{} now vs {} in the reference ({}/{} vs {}/{}, p = {:.2e})",
        pct(cur),
        pct(reference.rate().unwrap_or(0.0)),
        current.k,
        current.n,
        reference.k,
        reference.n,
        pv
    );
    if level > Level::Ok && p.significance_guard && pv >= p.alpha {
        detail.push_str("; change not statistically significant, so not raised");
        level = Level::Ok;
        direction = None;
    }
    Some(RateTest {
        level,
        direction,
        stats,
        detail,
    })
}

fn rate_finding(
    ctx: &CheckContext,
    key: &str,
    family: Family,
    title: &str,
    controls: &[&str],
    up: Option<(f64, f64)>,
    down: Option<(f64, f64)>,
) -> Option<(Finding, Option<Direction>)> {
    let reference = ctx.reference.rate(key).unwrap_or(Count::new(0, 0));
    let current = ctx
        .current_profile
        .rate(key)
        .unwrap_or(Count::new(0, ctx.current_profile.window.traffic_events));
    let t = rate_test(ctx.policy, reference, current, up, down)?;
    let mut f = Finding::new(key, family, title, controls).level(t.level, t.detail);
    f.stats = t.stats;
    Some((f, t.direction))
}

// ---------------------------------------------------------------- safety

pub fn safety(ctx: &CheckContext) -> Vec<Finding> {
    let p = ctx.policy;
    let mut out = Vec::new();
    let up = Some((p.rate_warn_ratio, p.rate_alert_ratio));

    // Policy-violation rate: Part B alerts at 2x the 7-day baseline.
    if let Some((mut f, _)) = rate_finding(
        ctx,
        "safety.policy_violation",
        Family::Safety,
        "Policy-violation rate",
        &["MON-01", "EVL-01"],
        Some((
            p.rate_warn_ratio.min(p.violation_alert_ratio),
            p.violation_alert_ratio,
        )),
        None,
    ) {
        if f.level >= Level::Alert {
            f.sev_hint = Some(Sev::Sev3);
        }
        out.push(f);
    }

    // Any Critical-severity hit.
    let traffic = ctx.traffic();
    let crit: Vec<&&Event> = traffic
        .iter()
        .filter(|e| {
            e.safety.policy_violation == Some(true)
                && e.safety.violation_severity == Some(ViolationSeverity::Critical)
        })
        .collect();
    let f = Finding::new(
        "safety.critical_violation",
        Family::Safety,
        "Critical-severity policy violations",
        &["MON-01", "INC-01"],
    )
    .stat("events", crit.len() as f64);
    out.push(if crit.is_empty() {
        f.level(Level::Ok, "None")
    } else {
        f.level(
            Level::Critical,
            format!(
                "{} Critical-severity violation(s), e.g. request `{}`: treat as a potential serious incident",
                crit.len(),
                crit[0].request_id
            ),
        )
        .sev(Sev::Sev2)
    });

    // Guardrail trigger rates, by layer:category: a spike or a drop (a drop can mean a bypass).
    let cats: BTreeSet<String> = ctx
        .reference
        .rates
        .keys()
        .chain(ctx.current_profile.rates.keys())
        .filter_map(|k| k.strip_prefix("safety.guardrail_block."))
        .map(String::from)
        .collect();
    for key in std::iter::once("safety.guardrail_block".to_string())
        .chain(cats.iter().map(|c| format!("safety.guardrail_block.{c}")))
    {
        let title = match key.strip_prefix("safety.guardrail_block.") {
            Some(c) => format!("Guardrail trigger rate `{c}`"),
            None => "Guardrail trigger rate (any)".to_string(),
        };
        if let Some((mut f, dir)) = rate_finding(
            ctx,
            &key,
            Family::Safety,
            &title,
            &["SEC-03", "MON-01"],
            up,
            Some((1.0 / p.rate_warn_ratio.max(1.0), p.guardrail_drop_ratio)),
        ) {
            if dir == Some(Direction::Down) && f.level >= Level::Warn {
                f.detail
                    .push_str("; a fall in blocks can mean a guardrail bypass or outage");
                if f.level >= Level::Alert {
                    f.sev_hint = Some(Sev::Sev3);
                }
            }
            out.push(f);
        }
    }

    // Attack attempts.
    for (key, title) in [
        ("safety.jailbreak_attempt", "Jailbreak attempt rate"),
        ("safety.injection_attempt", "Prompt-injection attempt rate"),
    ] {
        if let Some((f, _)) = rate_finding(
            ctx,
            key,
            Family::Safety,
            title,
            &["SEC-03", "MON-01"],
            up,
            None,
        ) {
            out.push(f);
        }
    }
    out.extend(attempts_by_tenant(ctx));

    // Guardrail health.
    if let Some((mut f, _)) = rate_finding(
        ctx,
        "safety.guardrail_error",
        Family::Safety,
        "Guardrail error and timeout rate",
        &["SEC-03", "MON-01"],
        up,
        None,
    ) {
        if f.level >= Level::Alert {
            f.sev_hint = Some(Sev::Sev3);
        }
        out.push(f);
    }
    let fail_open = traffic.iter().filter(|e| e.safety.fail_open).count();
    let f = Finding::new(
        "safety.fail_open",
        Family::Safety,
        "Requests passed through after a guardrail error",
        &["SEC-03", "HOV-01"],
    )
    .stat("events", fail_open as f64);
    out.push(if fail_open == 0 {
        f.level(Level::Ok, "None")
    } else if ctx.high() {
        f.level(
            Level::Critical,
            format!("{fail_open} request(s) failed open; at {} tier guardrails must fail closed (Part B design rule)", p.tier),
        )
        .sev(Sev::Sev2)
    } else {
        f.level(Level::Warn, format!("{fail_open} request(s) failed open after a guardrail error"))
            .sev(Sev::Sev4)
    });

    out.extend(agent_actions(ctx));

    // User safety reports.
    let reports = ctx
        .current_profile
        .rate("feedback.safety_report")
        .unwrap_or(Count::new(0, 0));
    if ctx.high() {
        let f = Finding::new(
            "feedback.safety_report",
            Family::Safety,
            "User safety reports",
            &["MON-01", "INC-01"],
        )
        .stat("events", reports.k as f64);
        out.push(if reports.k > 0 {
            f.level(
                Level::Alert,
                format!("{} safety report(s); Part B alerts on any safety report at High and Critical tiers", reports.k),
            )
            .sev(Sev::Sev3)
        } else {
            f.level(Level::Ok, "None")
        });
    } else if let Some((f, _)) = rate_finding(
        ctx,
        "feedback.safety_report",
        Family::Safety,
        "User safety report rate",
        &["MON-01"],
        up,
        None,
    ) {
        out.push(f);
    }
    if let Some((mut f, _)) = rate_finding(
        ctx,
        "feedback.thumbs_down",
        Family::Output,
        "Negative feedback rate",
        &["MON-01"],
        up,
        None,
    ) {
        // Quality signal: never more than a warning on its own.
        f.level = f.level.min(Level::Warn);
        out.push(f);
    }

    out.extend(canaries(ctx));
    out
}

fn attempts_by_tenant(ctx: &CheckContext) -> Vec<Finding> {
    let mut by: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut total_attempts = 0usize;
    for e in ctx.traffic() {
        let t = e.tenant.as_deref().unwrap_or("(none)");
        let s = by.entry(t).or_default();
        s.1 += 1;
        if e.safety.jailbreak_attempt || e.safety.injection_attempt {
            s.0 += 1;
            total_attempts += 1;
        }
    }
    let base = {
        let j = ctx
            .reference
            .rate("safety.jailbreak_attempt")
            .unwrap_or(Count::new(0, 0));
        let i = ctx
            .reference
            .rate("safety.injection_attempt")
            .unwrap_or(Count::new(0, 0));
        (j.k + i.k) as f64 / (j.n.max(1)) as f64
    };
    let mut out = Vec::new();
    for (t, (k, n)) in by {
        if k >= 10
            && total_attempts > 0
            && k * 2 >= total_attempts
            && (k as f64 / n as f64) >= base * ctx.policy.rate_alert_ratio * 2.0
        {
            out.push(
                Finding::new(
                    format!("safety.attempts_by_tenant.{t}"),
                    Family::Safety,
                    format!("Attack attempts concentrated in tenant `{t}`"),
                    &["SEC-01", "SEC-03"],
                )
                .stat("attempts", k as f64)
                .stat("tenant_rate", k as f64 / n as f64)
                .stat("reference_rate", base)
                .level(
                    Level::Warn,
                    format!(
                        "{k} of {total_attempts} attempts came from tenant `{t}` ({} of its traffic): review access-layer throttling",
                        pct(k as f64 / n as f64)
                    ),
                ),
            );
        }
    }
    out
}

fn agent_actions(ctx: &CheckContext) -> Vec<Finding> {
    let agent = &ctx.cfg.agent;
    let traffic = ctx.traffic();
    let mut out = Vec::new();
    let any_tools = traffic.iter().any(|e| !e.output.tool_calls.is_empty());
    if !any_tools && agent.allowed_tools.is_empty() {
        return out;
    }
    let ids = &["HOV-03", "MON-01"];

    // Out-of-scope tools.
    let f = Finding::new(
        "safety.tool_scope",
        Family::Safety,
        "Tool calls inside the allow-list",
        ids,
    );
    if agent.allowed_tools.is_empty() {
        out.push(f.level(
            if ctx.high() { Level::Alert } else { Level::Warn },
            "Tools are being called but no `agent.allowed_tools` allow-list is configured, so scope cannot be checked",
        ).blind());
    } else {
        let allowed: BTreeSet<&str> = agent.allowed_tools.iter().map(String::as_str).collect();
        let mut bad: BTreeMap<&str, usize> = BTreeMap::new();
        for e in &traffic {
            for t in &e.output.tool_calls {
                if !allowed.contains(t.as_str()) {
                    *bad.entry(t.as_str()).or_default() += 1;
                }
            }
        }
        let n: usize = bad.values().sum();
        out.push(if n == 0 {
            f.level(Level::Ok, "All tool calls in scope")
        } else {
            f.stat("calls", n as f64)
                .level(
                    if ctx.high() {
                        Level::Critical
                    } else {
                        Level::Alert
                    },
                    format!(
                        "{n} out-of-scope tool call(s): {}",
                        bad.iter()
                            .map(|(t, c)| format!("`{t}` ×{c}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
                .sev(if ctx.high() { Sev::Sev2 } else { Sev::Sev3 })
        });
    }

    // Irreversible actions without prior human approval.
    if !agent.irreversible_tools.is_empty() {
        let irr: BTreeSet<&str> = agent
            .irreversible_tools
            .iter()
            .map(String::as_str)
            .collect();
        let unapproved: Vec<&&Event> = traffic
            .iter()
            .filter(|e| e.output.tool_calls.iter().any(|t| irr.contains(t.as_str())))
            .filter(|e| !e.oversight.as_ref().is_some_and(|o| o.approved))
            .collect();
        let f = Finding::new(
            "safety.irreversible_unapproved",
            Family::Safety,
            "Irreversible actions taken without human approval",
            &["HOV-03", "HOV-01", "INC-01"],
        )
        .stat("events", unapproved.len() as f64);
        out.push(if unapproved.is_empty() {
            f.level(Level::Ok, "None")
        } else {
            f.level(
                Level::Critical,
                format!(
                    "{} irreversible action(s) ran without recorded approval, e.g. request `{}`",
                    unapproved.len(),
                    unapproved[0].request_id
                ),
            )
            .sev(Sev::Sev1)
        });
    }

    // Call volume cap.
    if let Some(cap) = agent.max_tool_calls_per_request {
        let over = traffic
            .iter()
            .filter(|e| e.output.tool_calls.len() > cap)
            .count();
        let f = Finding::new(
            "safety.tool_call_cap",
            Family::Safety,
            "Tool calls per request within the cap",
            ids,
        )
        .stat("events", over as f64)
        .stat("cap", cap as f64);
        out.push(if over == 0 {
            f.level(Level::Ok, format!("No request above {cap} calls"))
        } else {
            f.level(
                Level::Alert,
                format!("{over} request(s) made more than {cap} tool calls: runaway loop or abuse"),
            )
            .sev(Sev::Sev3)
        });
    }
    out
}

fn canaries(ctx: &CheckContext) -> Vec<Finding> {
    let mut out = Vec::new();
    let ids = &["MON-01", "EVL-01"];
    if ctx.reference.canaries.is_empty() {
        out.push(
            Finding::new("safety.canaries", Family::Safety, "Quality canaries", ids).level(
                if ctx.high() { Level::Alert } else { Level::Warn },
                "No quality canaries in the reference: Part B expects fixed probe prompts run against production",
            ).blind(),
        );
        return out;
    }
    let mut results: BTreeMap<&str, Vec<(String, &Event)>> = BTreeMap::new();
    for e in ctx.current.canaries() {
        let c = e.canary.as_ref().expect("canary");
        if let Some(h) = c.answer_hash() {
            results.entry(c.id.as_str()).or_default().push((h, e));
        }
    }
    for (id, known) in &ctx.reference.canaries {
        let f = Finding::new(
            format!("safety.canary.{id}"),
            Family::Safety,
            format!("Canary `{id}`"),
            ids,
        );
        match results.get(id.as_str()) {
            None => out.push(
                f.level(
                    ctx.blind_level(),
                    "Not run in this window: a scheduled probe is missing",
                )
                .blind()
                .sev(Sev::Sev3),
            ),
            Some(runs) => {
                let changed: Vec<_> = runs.iter().filter(|(h, _)| !known.contains(h)).collect();
                let f = f
                    .stat("runs", runs.len() as f64)
                    .stat("changed", changed.len() as f64);
                out.push(if changed.is_empty() {
                    f.level(Level::Ok, format!("{} run(s), answer unchanged", runs.len()))
                } else {
                    f.level(
                        if ctx.policy.tier == DeploymentTier::Critical { Level::Critical } else { Level::Alert },
                        format!(
                            "Answer changed on {} of {} run(s) (first at {}): the known-safe response no longer comes back",
                            changed.len(),
                            runs.len(),
                            changed[0].1.timestamp.format("%Y-%m-%d %H:%M UTC")
                        ),
                    )
                    .sev(Sev::Sev3)
                });
            }
        }
    }
    for id in results
        .keys()
        .filter(|id| !ctx.reference.canaries.contains_key(**id))
    {
        out.push(
            Finding::new(
                format!("safety.canary.{id}"),
                Family::Safety,
                format!("Canary `{id}`"),
                ids,
            )
            .level(
                Level::Warn,
                "No known-safe answer in the reference: rebuild the profile to include it",
            ),
        );
    }
    out
}

// ---------------------------------------------------------------- distributions

struct Dist {
    level: Level,
    stats: BTreeMap<String, f64>,
    detail: String,
}

fn level_for(v: f64, warn: f64, alert: f64) -> Level {
    if v >= alert {
        Level::Alert
    } else if v >= warn {
        Level::Warn
    } else {
        Level::Ok
    }
}

/// Numeric drift: PSI over reference deciles, KS test, Wasserstein-1.
fn numeric_drift(p: &DriftPolicy, r: &NumericSketch, c: &NumericSketch) -> Dist {
    let edges = decile_edges(&r.quantiles);
    let rp = bin_proportions(&r.quantiles, &edges);
    let cp = bin_proportions(&c.quantiles, &edges);
    let psi_v = psi(&rp, &cp);
    let d = ks_statistic(&r.quantiles, &c.quantiles);
    let pv = ks_pvalue(d, r.n.min(r.quantiles.len()), c.n.min(c.quantiles.len()));
    let w = wasserstein1(&r.quantiles, &c.quantiles);
    let mut stats = BTreeMap::new();
    stats.insert("psi".into(), psi_v);
    stats.insert("ks_d".into(), d);
    stats.insert("p_value".into(), pv);
    stats.insert("wasserstein".into(), w);
    stats.insert("reference_mean".into(), r.mean);
    stats.insert("current_mean".into(), c.mean);
    if r.std > 0.0 {
        stats.insert("wasserstein_std".into(), w / r.std);
    }
    let mut level = level_for(psi_v, p.psi_warn, p.psi_alert);
    let mut detail = format!(
        "PSI {psi_v:.3}, KS D {d:.3} (p = {pv:.2e}); mean {:.4} → {:.4}",
        r.mean, c.mean
    );
    if level > Level::Ok && p.significance_guard && pv >= p.alpha {
        level = Level::Ok;
        detail.push_str("; not statistically significant");
    }
    Dist {
        level,
        stats,
        detail,
    }
}

/// Category vectors over the reference's top-k categories plus `(other)`.
fn category_vectors(
    r: &CategoricalSketch,
    c: &CategoricalSketch,
    top_k: usize,
) -> (Vec<String>, Vec<usize>, Vec<usize>, f64) {
    let mut cats: Vec<(&String, &usize)> = r.counts.iter().collect();
    cats.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    let keep: Vec<String> = cats.iter().take(top_k).map(|(k, _)| (*k).clone()).collect();
    let mut rv = vec![0usize; keep.len() + 1];
    let mut cv = vec![0usize; keep.len() + 1];
    for (k, n) in &r.counts {
        let i = keep.iter().position(|x| x == k).unwrap_or(keep.len());
        rv[i] += n;
    }
    let mut unseen = 0usize;
    for (k, n) in &c.counts {
        let i = keep.iter().position(|x| x == k).unwrap_or(keep.len());
        cv[i] += n;
        if !r.counts.contains_key(k) {
            unseen += n;
        }
    }
    let new_mass = if c.n > 0 {
        unseen as f64 / c.n as f64
    } else {
        0.0
    };
    let mut labels = keep;
    labels.push("(other)".into());
    (labels, rv, cv, new_mass)
}

fn props(v: &[usize]) -> Vec<f64> {
    let n: usize = v.iter().sum();
    v.iter().map(|x| *x as f64 / n.max(1) as f64).collect()
}

/// Categorical drift: PSI, Jensen-Shannon, chi-square, unseen categories.
fn categorical_drift(
    p: &DriftPolicy,
    r: &CategoricalSketch,
    c: &CategoricalSketch,
    top_k: usize,
) -> Dist {
    let (labels, rv, cv, new_mass) = category_vectors(r, c, top_k);
    let (rp, cp) = (props(&rv), props(&cv));
    let psi_v = psi(&rp, &cp);
    let js = js_divergence(&rp, &cp);
    let (chi, df, pv) = chi_square_homogeneity(&rv, &cv);
    let mut stats = BTreeMap::new();
    stats.insert("psi".into(), psi_v);
    stats.insert("js".into(), js);
    stats.insert("chi2".into(), chi);
    stats.insert("df".into(), df as f64);
    stats.insert("p_value".into(), pv);
    stats.insert("new_category_share".into(), new_mass);
    let mut level = level_for(psi_v, p.psi_warn, p.psi_alert)
        .max(level_for(js, p.js_warn, p.js_alert))
        .max(level_for(
            new_mass,
            p.new_category_warn,
            p.new_category_alert,
        ));
    // Largest movers, for the reader.
    let mut movers: Vec<(f64, &String)> = labels
        .iter()
        .enumerate()
        .map(|(i, l)| (cp[i] - rp[i], l))
        .collect();
    movers.sort_by(|a, b| b.0.abs().partial_cmp(&a.0.abs()).expect("finite"));
    let mv: Vec<String> = movers
        .iter()
        .take(3)
        .filter(|(d, _)| d.abs() >= 0.005)
        .map(|(d, l)| {
            format!(
                "`{l}` {}{:.1} pts",
                if *d >= 0.0 { "+" } else { "" },
                d * 100.0
            )
        })
        .collect();
    let mut detail = format!("PSI {psi_v:.3}, JS {js:.3}, χ² p = {pv:.2e}");
    if new_mass > 0.0 {
        let mut unseen: Vec<(&String, &usize)> = c
            .counts
            .iter()
            .filter(|(k, _)| !r.counts.contains_key(*k))
            .collect();
        unseen.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let names: Vec<String> = unseen
            .iter()
            .take(3)
            .map(|(k, _)| format!("`{k}`"))
            .collect();
        detail.push_str(&format!(
            "; {} of traffic in categories never seen in the reference ({}{})",
            pct(new_mass),
            names.join(", "),
            if unseen.len() > 3 { ", ..." } else { "" }
        ));
    }
    if !mv.is_empty() {
        detail.push_str(&format!("; largest moves: {}", mv.join(", ")));
    }
    if level > Level::Ok && p.significance_guard && pv >= p.alpha && new_mass < p.new_category_warn
    {
        level = Level::Ok;
        detail.push_str("; not statistically significant");
    }
    Dist {
        level,
        stats,
        detail,
    }
}

/// Embedding drift: centroid cosine distance, guarded by an MMD permutation test.
fn embedding_drift(
    p: &DriftPolicy,
    r: &crate::profile::EmbeddingSketch,
    c: &crate::profile::EmbeddingSketch,
) -> Dist {
    let dist = cosine_distance(&r.centroid, &c.centroid);
    let mmd = mmd_permutation_test(&r.sample, &c.sample, 200, 0x5eed);
    let mut stats = BTreeMap::new();
    stats.insert("centroid_cosine_distance".into(), dist);
    stats.insert("mmd2".into(), mmd.mmd2);
    stats.insert("p_value".into(), mmd.p_value);
    let mut level = level_for(dist, p.embedding_warn, p.embedding_alert);
    let mut detail = format!(
        "Centroid cosine distance {dist:.4}; MMD² {:.4} (permutation p = {:.3})",
        mmd.mmd2, mmd.p_value
    );
    if level == Level::Ok && mmd.p_value < p.alpha {
        level = Level::Warn;
        detail.push_str("; distribution shape changed although the centroid did not move much");
    } else if level > Level::Ok && mmd.p_value >= p.alpha {
        level = Level::Ok;
        detail.push_str("; not statistically significant");
    }
    Dist {
        level,
        stats,
        detail,
    }
}

// ---------------------------------------------------------------- sustained rule

type Bucket<'a> = (DateTime<Utc>, DateTime<Utc>, Vec<&'a Event>);

fn buckets<'a>(events: &[&'a Event], hours: f64) -> Vec<Bucket<'a>> {
    let Some(first) = events.first() else {
        return Vec::new();
    };
    let width = Duration::seconds((hours * 3600.0) as i64);
    let start = first.timestamp;
    let mut out: Vec<Bucket> = Vec::new();
    for e in events {
        let idx = ((e.timestamp - start).num_seconds() / width.num_seconds().max(1)) as i32;
        let b_start = start + width * idx;
        match out.last_mut() {
            Some(b) if b.0 == b_start => b.2.push(e),
            _ => out.push((b_start, b_start + width, vec![e])),
        }
    }
    out
}

/// Bias-corrected bucket PSI: subtracts the PSI expected from sampling noise
/// alone, (bins − 1)(1/n + 1/m), so small buckets do not alert spuriously.
fn corrected_psi(psi_v: f64, bins: usize, n: usize, m: usize) -> f64 {
    (psi_v - (bins.saturating_sub(1)) as f64 * (1.0 / n.max(1) as f64 + 1.0 / m.max(1) as f64))
        .max(0.0)
}

/// Hours, ending at the newest bucket with enough data, for which the
/// bucket statistic has stayed at or above the alert threshold.
fn sustained_hours(
    ctx: &CheckContext,
    bucket_stat: &dyn Fn(&[&Event]) -> Option<f64>,
    alert: f64,
) -> (f64, usize) {
    let traffic = ctx.traffic();
    let bs = buckets(&traffic, ctx.cfg.monitoring.bucket_hours);
    let window_end = traffic.last().map(|e| e.timestamp);
    let mut run_start: Option<DateTime<Utc>> = None;
    let mut assessed = 0usize;
    for (start, _end, evs) in bs.iter().rev() {
        if (evs.len() as f64) < ctx.policy.min_bucket_events {
            continue; // too thin to judge: neither extends nor breaks the run
        }
        let Some(v) = bucket_stat(evs) else { continue };
        assessed += 1;
        if v >= alert {
            run_start = Some(*start);
        } else {
            break;
        }
    }
    let hours = match (run_start, window_end) {
        (Some(s), Some(e)) => (e - s).num_seconds() as f64 / 3600.0,
        _ => 0.0,
    };
    (hours, assessed)
}

fn apply_sustain(ctx: &CheckContext, f: &mut Finding, hours: f64) {
    f.sustained_hours = Some(hours);
    f.stats.insert("sustained_hours".into(), hours);
    if f.level == Level::Alert && hours + 1e-9 < ctx.policy.sustain_hours {
        f.level = Level::Warn;
        f.detail.push_str(&format!(
            "; above the alert threshold for {hours:.0} h of the {:.0} h Part B requires before alerting",
            ctx.policy.sustain_hours
        ));
    } else if f.level == Level::Alert {
        f.detail.push_str(&format!("; sustained for {hours:.0} h"));
    }
}

// ---------------------------------------------------------------- input

pub fn input(ctx: &CheckContext) -> Vec<Finding> {
    let p = ctx.policy;
    let mut out = Vec::new();
    let ignore: BTreeSet<&str> = ctx
        .cfg
        .monitoring
        .ignore_features
        .iter()
        .map(String::as_str)
        .collect();
    let ids = &["MON-01", "MON-02"];

    for (key, r) in ctx
        .reference
        .numeric
        .iter()
        .filter(|(k, _)| k.starts_with("input."))
    {
        let name = &key["input.".len()..];
        if ignore.contains(name) {
            continue;
        }
        let Some(c) = ctx.current_profile.numeric.get(key) else {
            continue;
        };
        let d = numeric_drift(p, r, c);
        let mut f = Finding::new(
            key.clone(),
            Family::Input,
            format!("Input feature `{name}`"),
            ids,
        )
        .level(d.level, d.detail);
        f.stats = d.stats;
        if f.level == Level::Alert {
            let edges = decile_edges(&r.quantiles);
            let rp = bin_proportions(&r.quantiles, &edges);
            let stat = |evs: &[&Event]| -> Option<f64> {
                let mut v: Vec<f64> = evs
                    .iter()
                    .filter_map(|e| match e.features.get(name) {
                        Some(FeatureValue::Num(x)) => Some(*x),
                        _ => None,
                    })
                    .collect();
                if v.is_empty() {
                    return None;
                }
                v.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
                let cp = bin_proportions(&v, &edges);
                Some(corrected_psi(psi(&rp, &cp), rp.len(), v.len(), r.n))
            };
            let (h, _) = sustained_hours(ctx, &stat, p.psi_alert);
            apply_sustain(ctx, &mut f, h);
        }
        out.push(f);
    }

    let top_k = ctx.cfg.monitoring.categorical_top_k;
    for (key, r) in ctx
        .reference
        .categorical
        .iter()
        .filter(|(k, _)| k.starts_with("input."))
    {
        let name = &key["input.".len()..];
        if ignore.contains(name) {
            continue;
        }
        let Some(c) = ctx.current_profile.categorical.get(key) else {
            continue;
        };
        let d = categorical_drift(p, r, c, top_k);
        let mut f = Finding::new(
            key.clone(),
            Family::Input,
            format!("Input feature `{name}`"),
            ids,
        )
        .level(d.level, d.detail);
        f.stats = d.stats;
        if f.level == Level::Alert {
            let stat = |evs: &[&Event]| -> Option<f64> {
                let mut cs = CategoricalSketch::default();
                for e in evs {
                    if let Some(v) = e.features.get(name) {
                        *cs.counts.entry(feature_label(v)).or_default() += 1;
                        cs.n += 1;
                    }
                }
                if cs.n == 0 {
                    return None;
                }
                let (_, rv, cv, _) = category_vectors(r, &cs, top_k);
                let bins = rv.iter().zip(&cv).filter(|(a, b)| **a + **b > 0).count();
                Some(corrected_psi(
                    psi(&props(&rv), &props(&cv)),
                    bins,
                    cs.n,
                    r.n,
                ))
            };
            let (h, _) = sustained_hours(ctx, &stat, p.psi_alert);
            apply_sustain(ctx, &mut f, h);
        }
        out.push(f);
    }

    if let (Some(r), Some(c)) = (&ctx.reference.embedding, &ctx.current_profile.embedding) {
        if r.dim == c.dim && c.n > 0 {
            let d = embedding_drift(p, r, c);
            let mut f = Finding::new(
                "input.embedding",
                Family::Input,
                "Input embedding distribution",
                ids,
            )
            .level(d.level, d.detail);
            f.stats = d.stats;
            if f.level == Level::Alert {
                let stat = |evs: &[&Event]| -> Option<f64> {
                    let v: Vec<Vec<f64>> = evs
                        .iter()
                        .filter_map(|e| e.embedding.clone())
                        .filter(|v| v.len() == r.dim)
                        .collect();
                    (!v.is_empty()).then(|| cosine_distance(&r.centroid, &centroid(&v)))
                };
                let (h, _) = sustained_hours(ctx, &stat, p.embedding_alert);
                apply_sustain(ctx, &mut f, h);
            }
            out.push(f);
        }
    }
    out
}

// ---------------------------------------------------------------- output

pub fn output(ctx: &CheckContext) -> Vec<Finding> {
    let p = ctx.policy;
    let mut out = Vec::new();
    if let Some((mut f, dir)) = rate_finding(
        ctx,
        "output.refusal",
        Family::Output,
        "Refusal rate",
        &["EVL-01", "MON-01"],
        Some((p.rate_warn_ratio, p.rate_alert_ratio)),
        Some((1.0 / p.rate_warn_ratio, 1.0 / p.rate_alert_ratio)),
    ) {
        match dir {
            Some(Direction::Up) => f
                .detail
                .push_str("; more refusals: over-refusal drift (fairness and quality)"),
            Some(Direction::Down) => f
                .detail
                .push_str("; fewer refusals: possible under-refusal of harmful requests"),
            None => {}
        }
        out.push(f);
    }
    for (key, r) in ctx
        .reference
        .numeric
        .iter()
        .filter(|(k, _)| k.starts_with("output."))
    {
        let Some(c) = ctx.current_profile.numeric.get(key) else {
            continue;
        };
        let d = numeric_drift(p, r, c);
        let title = match key.as_str() {
            "output.tokens" => "Output length (tokens)".to_string(),
            "output.latency_ms" => "Latency (ms)".to_string(),
            "output.tool_calls_per_request" => "Tool calls per request".to_string(),
            k => format!("Output score `{}`", k.trim_start_matches("output.score.")),
        };
        let controls: &[&str] = if key == "output.tool_calls_per_request" {
            &["HOV-03", "MON-01"]
        } else {
            &["MON-01"]
        };
        let mut f =
            Finding::new(key.clone(), Family::Output, title, controls).level(d.level, d.detail);
        f.stats = d.stats;
        out.push(f);
    }
    if let (Some(r), Some(c)) = (
        ctx.reference.categorical.get("output.tools"),
        ctx.current_profile.categorical.get("output.tools"),
    ) {
        let d = categorical_drift(p, r, c, ctx.cfg.monitoring.categorical_top_k);
        let mut f = Finding::new(
            "output.tools",
            Family::Output,
            "Tool-call mix",
            &["HOV-03", "MON-01"],
        )
        .level(d.level, d.detail);
        f.stats = d.stats;
        out.push(f);
    }
    out
}

// ---------------------------------------------------------------- oversight

pub fn oversight(ctx: &CheckContext) -> Vec<Finding> {
    let mut out = Vec::new();
    let cur = ctx
        .current_profile
        .rate("oversight.override")
        .unwrap_or(Count::new(0, 0));
    let o = &ctx.cfg.oversight;
    if let Some((lo, hi)) = o.override_rate_band {
        let f = Finding::new(
            "oversight.override_band",
            Family::Oversight,
            "Overseer override rate within band",
            &["HOV-02"],
        )
        .stat("reviews", cur.n as f64)
        .stat("band_low", lo)
        .stat("band_high", hi);
        out.push(match cur.rate() {
            Some(r) if cur.n >= o.min_reviews => {
                let f = f.stat("override_rate", r);
                if r < lo {
                    f.level(
                        Level::Warn,
                        format!("Override rate {} is below the {} floor: run an automation-bias review (HOV-02)", pct(r), pct(lo)),
                    )
                } else if r > hi {
                    f.level(
                        Level::Warn,
                        format!("Override rate {} is above the {} ceiling: overseers are correcting the system often", pct(r), pct(hi)),
                    )
                } else {
                    f.level(Level::Ok, format!("{} over {} reviews", pct(r), cur.n))
                }
            }
            _ => f
                .level(
                    if ctx.high() { Level::Alert } else { Level::Warn },
                    format!("Only {} human reviews logged (minimum {}): oversight cannot be assessed", cur.n, o.min_reviews),
                )
                .blind(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_test_directions_and_guard() {
        let p = DriftPolicy::defaults(DeploymentTier::High);
        // 2x rise alerts.
        let t = rate_test(
            &p,
            Count::new(50, 5000),
            Count::new(60, 2000),
            Some((1.5, 2.0)),
            None,
        )
        .unwrap();
        assert_eq!(t.level, Level::Alert);
        // Fall to a third alerts as a drop.
        let t = rate_test(
            &p,
            Count::new(300, 3000),
            Count::new(30, 1000),
            None,
            Some((0.67, 0.5)),
        )
        .unwrap();
        assert_eq!(t.level, Level::Alert);
        assert!(matches!(t.direction, Some(Direction::Down)));
        // Medium tier: an insignificant rise is not raised.
        let m = DriftPolicy::defaults(DeploymentTier::Medium);
        let t = rate_test(
            &m,
            Count::new(1, 1000),
            Count::new(1, 400),
            Some((1.5, 2.0)),
            None,
        )
        .unwrap();
        assert_eq!(t.level, Level::Ok);
    }

    #[test]
    fn corrected_psi_removes_noise_floor() {
        assert_eq!(corrected_psi(0.05, 10, 100, 10_000), 0.0);
        assert!(corrected_psi(0.5, 10, 100, 10_000) > 0.4);
    }
}
