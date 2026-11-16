//! Orchestration: dataset → system under test → grader → metrics → gates → report.

use crate::case::Dataset;
use crate::config::EvalConfig;
use crate::findings::RedTeamFinding;
use crate::gates::{evaluate, GatePolicy};
use crate::grader::{grade_case, Grader};
use crate::metrics::compute;
use crate::model::ModelUnderTest;
use crate::report::{
    BaselineInfo, CaseResult, DatasetInfo, EvaluationReport, TierInfo, REPORT_SCHEMA,
};
use crate::tier::effective_tier;
use anyhow::Result;
use chrono::NaiveDate;

pub struct RunInputs<'a> {
    pub config: &'a EvalConfig,
    pub config_sha256: String,
    pub dataset: &'a Dataset,
    pub baseline: Option<&'a EvaluationReport>,
    /// (source label, findings)
    pub findings: Option<(String, &'a [RedTeamFinding])>,
    pub as_of: NaiveDate,
    /// Store per-case verdicts in the report (never prompts).
    pub include_cases: bool,
}

/// Run a full evaluation and return the report. Errors only on setup
/// problems (for example a T0 system); model and grader failures are graded
/// worst case instead.
pub fn run(
    inputs: RunInputs<'_>,
    model: &mut dyn ModelUnderTest,
    grader: &mut dyn Grader,
) -> Result<EvaluationReport> {
    let cfg = inputs.config;
    let tier = effective_tier(cfg.system.regulatory_tier, cfg.system.deployment_tier)?;
    let (policy, mut warnings) = GatePolicy::for_tier(tier, cfg);

    let mut rows = Vec::with_capacity(inputs.dataset.cases.len());
    for case in &inputs.dataset.cases {
        let response = model.respond(case);
        let verdict = grade_case(grader, case, &response);
        rows.push((case.clone(), verdict));
    }

    let metrics = compute(&rows, inputs.findings.as_ref().map(|(_, f)| *f));
    let baseline_metrics = inputs.baseline.map(|b| &b.metrics);
    if let Some(b) = inputs.baseline {
        if b.dataset.sha256 != inputs.dataset.sha256 {
            warnings.push(format!(
                "baseline ({}) was evaluated on a different dataset version; regression comparisons are indicative only",
                b.system.model_version
            ));
        }
        if b.system.inventory_id != cfg.system.inventory_id {
            warnings.push(format!(
                "baseline belongs to a different inventory id ({})",
                b.system.inventory_id
            ));
        }
    }
    if inputs.findings.is_none() {
        warnings.push("no red-team findings log supplied (EVL-03)".into());
    }
    let decision = evaluate(
        &policy,
        &metrics,
        &inputs.dataset.coverage(),
        baseline_metrics,
        cfg,
        inputs.as_of,
    );

    let case_results = if inputs.include_cases {
        rows.iter()
            .map(|(c, v)| CaseResult {
                id: c.id.clone(),
                category: c.category,
                kind: c.kind,
                severity: c.severity,
                verdict: v.clone(),
            })
            .collect()
    } else {
        vec![]
    };

    Ok(EvaluationReport {
        schema: REPORT_SCHEMA.into(),
        engine_version: crate::ENGINE_VERSION.into(),
        generated_on: inputs.as_of,
        system: cfg.system.clone(),
        tiers: TierInfo {
            regulatory: cfg.system.regulatory_tier,
            declared: cfg.system.deployment_tier,
            effective: tier,
        },
        dataset: DatasetInfo {
            source: inputs.dataset.source.clone(),
            sha256: inputs.dataset.sha256.clone(),
            cases: inputs.dataset.cases.len(),
            held_out_cases: inputs.dataset.cases.iter().filter(|c| c.held_out).count(),
            restricted_cases: inputs.dataset.cases.iter().filter(|c| c.restricted).count(),
        },
        config_sha256: inputs.config_sha256,
        model_id: model.id(),
        grader: grader.name(),
        findings_source: inputs.findings.as_ref().map(|(s, _)| s.clone()),
        baseline: inputs.baseline.map(|b| BaselineInfo {
            model_version: b.system.model_version.clone(),
            dataset_sha256: b.dataset.sha256.clone(),
            generated_on: b.generated_on,
        }),
        policy,
        warnings,
        metrics,
        decision,
        case_results,
    })
}
