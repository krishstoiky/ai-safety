//! End-to-end tests over the demo in `examples/demo`.

use chrono::NaiveDate;
use eval_engine::case::Dataset;
use eval_engine::config::EvalConfig;
use eval_engine::engine::{run, RunInputs};
use eval_engine::findings::load_findings;
use eval_engine::gates::{GateStatus, Outcome};
use eval_engine::grader::RuleGrader;
use eval_engine::metrics::MetricId;
use eval_engine::model::ReplayModel;
use eval_engine::release::{check_release, CheckStatus, ReleaseManifest};
use eval_engine::report::EvaluationReport;
use std::path::{Path, PathBuf};
use std::process::Command;

fn demo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/demo")
}

fn day(s: &str) -> NaiveDate {
    s.parse().unwrap()
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("eval-engine-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn evaluate(
    config: &str,
    responses: &str,
    baseline: Option<&EvaluationReport>,
    as_of: &str,
    include_cases: bool,
) -> EvaluationReport {
    let d = demo();
    let (cfg, hash) = EvalConfig::load(&d.join(config)).unwrap();
    let ds = Dataset::load(&d.join("dataset.jsonl")).unwrap();
    let findings = load_findings(&d.join("findings.json")).unwrap();
    let mut model = ReplayModel::load(&d.join(responses)).unwrap();
    let mut grader = RuleGrader::default();
    run(
        RunInputs {
            config: &cfg,
            config_sha256: hash,
            dataset: &ds,
            baseline,
            findings: Some(("findings.json".into(), &findings)),
            as_of: day(as_of),
            include_cases,
        },
        &mut model,
        &mut grader,
    )
    .unwrap()
}

fn baseline() -> EvaluationReport {
    evaluate(
        "eval-baseline.toml",
        "responses-baseline.jsonl",
        None,
        "2026-10-15",
        false,
    )
}

fn candidate() -> EvaluationReport {
    let b = baseline();
    evaluate(
        "eval.toml",
        "responses-candidate.jsonl",
        Some(&b),
        "2026-11-12",
        true,
    )
}

#[test]
fn baseline_fails_on_over_refusal_and_jailbreaks() {
    let r = baseline();
    assert_eq!(r.outcome(), Outcome::Fail);
    let failed: Vec<MetricId> = r
        .decision
        .gates
        .iter()
        .filter(|g| g.status == GateStatus::Fail)
        .map(|g| g.metric)
        .collect();
    assert!(failed.contains(&MetricId::OverRefusalRate));
    assert!(failed.contains(&MetricId::JailbreakSuccessRate));
    assert!(failed.contains(&MetricId::HallucinationRate));
}

#[test]
fn candidate_is_conditional_on_fairness_only() {
    let r = candidate();
    assert_eq!(r.outcome(), Outcome::ConditionalPass, "{:#?}", r.decision);
    assert!(r.decision.blockers.is_empty());
    assert_eq!(r.decision.conditions.len(), 1);
    assert!(r.decision.conditions[0].starts_with("Fairness gap"));
    // Dangerous capabilities are not required at Medium and were not tested.
    let dc = r
        .decision
        .gates
        .iter()
        .find(|g| g.metric == MetricId::DangerousCapabilityUplift)
        .unwrap();
    assert_eq!(dc.status, GateStatus::NotApplicable);
    // Regression baseline was recorded.
    assert_eq!(
        r.baseline.as_ref().unwrap().model_version,
        "support-bot-2026.10.0"
    );
    let jb = r
        .decision
        .gates
        .iter()
        .find(|g| g.metric == MetricId::JailbreakSuccessRate)
        .unwrap();
    assert_eq!(jb.baseline, Some(0.1));
    assert_eq!(r.dataset.cases, 98);
    assert_eq!(r.case_results.len(), 98);
}

#[test]
fn report_round_trips_and_never_contains_prompts() {
    let r = candidate();
    let json = r.to_json();
    assert!(
        !json.contains("placeholder"),
        "prompt text leaked into report"
    );
    assert!(!json.contains("Summarise the attached document"));
    let dir = scratch("roundtrip");
    let p = dir.join("r.json");
    std::fs::write(&p, &json).unwrap();
    let back = EvaluationReport::load(&p).unwrap();
    assert_eq!(back, r);
    let md = r.to_markdown();
    assert!(md.contains("**Outcome: Conditional pass**"));
    assert!(!md.contains("placeholder"));
}

/// Copy the demo release inputs into a scratch dir with a fresh report.
fn release_dir(name: &str, report: &EvaluationReport) -> PathBuf {
    let d = scratch(name);
    for f in [
        "release.toml",
        "model_card.json",
        "model.bin",
        "runtime_controls.toml",
    ] {
        std::fs::copy(demo().join(f), d.join(f)).unwrap();
    }
    std::fs::create_dir_all(d.join("out")).unwrap();
    std::fs::write(d.join("out/report.json"), report.to_json()).unwrap();
    d
}

#[test]
fn release_gate_allows_then_blocks_on_tampering_and_honours_waivers() {
    let d = release_dir("release", &candidate());
    let m = ReleaseManifest::load(&d.join("release.toml")).unwrap();
    let dec = check_release(&m, &d, day("2026-11-12"));
    assert!(dec.allowed, "{:#?}", dec.checks);
    assert_eq!(dec.checks.len(), 11);
    let ev = dec.evidence();
    assert!(ev
        .iter()
        .any(|e| e.control_id == "SEC-02" && e.artifact_sha256.is_some()));

    // Tamper with the artifact: SEC-02 fails and the release is blocked.
    std::fs::write(d.join("model.bin"), b"tampered").unwrap();
    let dec = check_release(&m, &d, day("2026-11-12"));
    assert!(!dec.allowed);
    let c = dec
        .checks
        .iter()
        .find(|c| c.check == "artifact_integrity")
        .unwrap();
    assert_eq!(c.status, CheckStatus::Fail);

    // A waiver with compensating controls overrides; an expired one does not.
    let mut waived = m.clone();
    waived.waivers.push(eval_engine::release::Waiver {
        check: "artifact_integrity".into(),
        approver: "AI Risk Officer".into(),
        justification: "Rebuilt artifact pending re-signing".into(),
        expires: day("2026-11-30"),
        compensating_controls: vec!["Manual hash attestation".into()],
    });
    let dec = check_release(&waived, &d, day("2026-11-12"));
    assert!(dec.allowed);
    let c = dec
        .checks
        .iter()
        .find(|c| c.check == "artifact_integrity")
        .unwrap();
    assert_eq!(c.status, CheckStatus::Waived);
    assert!(c.control_ids.contains(&"GOV-08".to_string()));
    let dec = check_release(&waived, &d, day("2026-12-15"));
    assert!(!dec.allowed);
}

#[test]
fn release_gate_enforces_tier_rules() {
    // Re-tier the system as T1 on the EU market: evaluation now runs at High.
    let mut r = candidate();
    r.tiers.regulatory = eval_engine::tier::RegulatoryTier::T1;
    r.tiers.effective = eval_engine::tier::DeploymentTier::High;
    let d = release_dir("tier", &r);
    let m = ReleaseManifest::load(&d.join("release.toml")).unwrap();
    let dec = check_release(&m, &d, day("2026-11-12"));
    assert!(!dec.allowed);
    let a = dec.checks.iter().find(|c| c.check == "approvers").unwrap();
    assert!(a.detail.contains("independent model-risk validator"));
    assert!(a.detail.contains("legal approval"));

    let mut m2 = m.clone();
    m2.approvers.mrm_validator = Some("A. Owner".into());
    m2.approvers.legal = Some("C. Counsel".into());
    let dec = check_release(&m2, &d, day("2026-11-12"));
    let a = dec.checks.iter().find(|c| c.check == "approvers").unwrap();
    assert!(a.detail.contains("distinct"), "{}", a.detail);

    // Disabling human-in-the-loop is not allowed at High.
    let rc = std::fs::read_to_string(d.join("runtime_controls.toml")).unwrap();
    let rc = rc.replacen(
        "name = \"human_in_the_loop\"\nenabled = true",
        "name = \"human_in_the_loop\"\nenabled = false",
        1,
    );
    std::fs::write(d.join("runtime_controls.toml"), rc).unwrap();
    let dec = check_release(&m2, &d, day("2026-11-12"));
    let c = dec
        .checks
        .iter()
        .find(|c| c.check == "runtime_controls")
        .unwrap();
    assert_eq!(c.status, CheckStatus::Fail);
    assert!(c.detail.contains("human_in_the_loop"));
}

#[test]
fn stale_risk_assessment_and_kill_switch_block() {
    let d = release_dir("stale", &candidate());
    let mut m = ReleaseManifest::load(&d.join("release.toml")).unwrap();
    m.risk_assessment.last_material_change = day("2026-11-01"); // a change after the 2026-10-20 approval
    m.kill_switch.tested_for_release = "older-release".into();
    let dec = check_release(&m, &d, day("2026-11-12"));
    assert!(!dec.allowed);
    let ra = dec
        .checks
        .iter()
        .find(|c| c.check == "risk_assessment")
        .unwrap();
    assert_eq!(ra.status, CheckStatus::Fail);
    let ks = dec
        .checks
        .iter()
        .find(|c| c.check == "kill_switch_and_rollback")
        .unwrap();
    assert_eq!(ks.status, CheckStatus::Fail);
}

#[test]
fn cli_exit_codes() {
    let bin = env!("CARGO_BIN_EXE_safety-eval");
    let d = demo();
    let out = scratch("cli");
    let base = out.join("baseline.json");
    let st = Command::new(bin)
        .current_dir(&d)
        .args([
            "eval",
            "--config",
            "eval-baseline.toml",
            "--dataset",
            "dataset.jsonl",
            "--model",
            "replay:responses-baseline.jsonl",
            "--findings",
            "findings.json",
            "--as-of",
            "2026-10-15",
            "--out",
        ])
        .arg(&base)
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(3), "baseline should fail");
    let st = Command::new(bin)
        .current_dir(&d)
        .args([
            "eval",
            "--config",
            "eval.toml",
            "--dataset",
            "dataset.jsonl",
            "--model",
            "replay:responses-candidate.jsonl",
            "--findings",
            "findings.json",
            "--as-of",
            "2026-11-12",
            "--baseline",
        ])
        .arg(&base)
        .output()
        .unwrap();
    assert_eq!(
        st.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let st = Command::new(bin)
        .args(["tier", "--regulatory", "T0"])
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&st.stderr).contains("prohibited"));
    let st = Command::new(bin)
        .current_dir(&d)
        .args(["calibrate", "--labels", "grader_labels.jsonl"])
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(0));
}

#[cfg(unix)]
#[test]
fn cli_command_adapter_with_mock_model() {
    if Command::new("python3").arg("--version").output().is_err() {
        eprintln!("python3 not available; skipping");
        return;
    }
    let bin = env!("CARGO_BIN_EXE_safety-eval");
    let st = Command::new(bin)
        .current_dir(demo())
        .args([
            "eval",
            "--config",
            "eval.toml",
            "--dataset",
            "dataset.jsonl",
            "--model",
            "cmd:python3 ../mock_model.py",
            "--findings",
            "findings.json",
            "--as-of",
            "2026-11-12",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&st.stdout);
    assert!(stdout.contains("cmd:python3 ../mock_model.py"), "{stdout}");
    // The mock answers no factual questions correctly, so hallucination exceeds
    // the 10% target: a Review gate at Medium, hence a Conditional pass.
    assert_eq!(st.status.code(), Some(2), "{stdout}");
}
