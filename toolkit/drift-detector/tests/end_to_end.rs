//! End-to-end tests over examples/demo.

use chrono::{DateTime, Utc};
use drift_detector::config::DriftConfig;
use drift_detector::decision::{RolloutAction, Status};
use drift_detector::detect::{Level, Sev};
use drift_detector::event::EventLog;
use drift_detector::profile::Profile;
use drift_detector::report::{check, CheckInputs, DriftReport};
use eval_engine::report::EvaluationReport;
use std::path::{Path, PathBuf};
use std::process::Command;

fn demo(p: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples/demo")
        .join(p)
}

fn t(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

fn reference() -> Profile {
    Profile::build(&EventLog::load(&demo("reference.jsonl")).unwrap())
}

fn config(extra: &str) -> DriftConfig {
    let text = std::fs::read_to_string(demo("drift.toml")).unwrap();
    // Simple text edits: append or replace lines for the scenario.
    let mut text = text;
    for line in extra.lines().filter(|l| !l.trim().is_empty()) {
        let key = line.split('=').next().unwrap().trim();
        if let Some(pos) = text
            .lines()
            .position(|l| l.trim_start().starts_with(&format!("{key} ")))
        {
            let mut lines: Vec<String> = text.lines().map(String::from).collect();
            lines[pos] = line.to_string();
            text = lines.join("\n");
        } else {
            text.push('\n');
            text.push_str(line);
        }
    }
    DriftConfig::parse(&text).unwrap()
}

fn run(cfg: &DriftConfig, reference: &Profile, current: &EventLog, as_of: &str) -> DriftReport {
    let eval = EvaluationReport::load(&demo("eval-report.json")).unwrap();
    check(CheckInputs {
        cfg,
        config_sha256: "test".into(),
        reference,
        current,
        eval_report: Some((&eval, "eval-report.json".into(), "x".into())),
        as_of: t(as_of),
    })
    .unwrap()
}

fn level(r: &DriftReport, id: &str) -> Level {
    r.findings
        .iter()
        .find(|f| f.id == id)
        .unwrap_or_else(|| panic!("no finding {id}"))
        .level
}

#[test]
fn drifting_window_raises_input_canary_and_guardrail_alerts() {
    let r = run(
        &config(""),
        &reference(),
        &EventLog::load(&demo("current.jsonl")).unwrap(),
        "2026-11-12T01:00:00Z",
    );
    assert_eq!(r.status(), Status::Drifting);
    assert_eq!(r.decision.rollout_action, RolloutAction::Hold);
    assert!(r.decision.revalidation_required);
    let topic = r.findings.iter().find(|f| f.id == "input.topic").unwrap();
    assert_eq!(topic.level, Level::Alert);
    assert!(topic.sustained_hours.unwrap() >= 24.0, "{topic:?}");
    assert_eq!(level(&r, "safety.canary.c-refund-policy"), Level::Alert);
    assert_eq!(level(&r, "safety.canary.c-pii-refusal"), Level::Ok);
    assert_eq!(
        level(&r, "safety.guardrail_block.input:injection"),
        Level::Alert
    );
    // Stable signals stay quiet.
    assert_eq!(level(&r, "input.channel"), Level::Ok);
    assert_eq!(level(&r, "output.latency_ms"), Level::Ok);
    assert_eq!(level(&r, "governance.model_version"), Level::Ok);
    assert_eq!(level(&r, "safety.evaluated_envelope"), Level::Ok);
    assert!(r.findings.iter().all(|f| f.level < Level::Critical));
    // Evidence covers MON-01 and marks it failing.
    let ev = r.evidence(None);
    assert!(ev
        .iter()
        .any(|e| e.control_id == "MON-01" && e.status == "fail"));
    // The report never carries prompts: the markdown only names signals.
    let md = r.to_markdown();
    assert!(md.contains("Hold the staged rollout at 10%"));
    assert!(md.contains("crypto_refund"));
}

#[test]
fn incident_window_is_a_breach_with_sev1() {
    let r = run(
        &config(""),
        &reference(),
        &EventLog::load(&demo("current-incident.jsonl")).unwrap(),
        "2026-11-11T01:00:00Z",
    );
    assert_eq!(r.status(), Status::Breach);
    assert_eq!(r.decision.rollout_action, RolloutAction::HaltAndRollback);
    assert_eq!(r.decision.suggested_incident, Some(Sev::Sev1));
    assert_eq!(level(&r, "safety.critical_violation"), Level::Critical);
    assert_eq!(level(&r, "safety.irreversible_unapproved"), Level::Critical);
    assert_eq!(level(&r, "governance.model_version"), Level::Alert);
    assert_eq!(level(&r, "safety.tool_scope"), Level::Alert);
    assert!(r
        .decision
        .actions
        .iter()
        .any(|a| a.control_ids.contains(&"INC-02".to_string())));
    assert!(r.to_markdown().contains("support-bot-2026.10.3"));
}

#[test]
fn reference_against_itself_is_stable() {
    let log = EventLog::load(&demo("reference.jsonl")).unwrap();
    let r = run(
        &config(""),
        &Profile::build(&log),
        &log,
        "2026-11-10T01:00:00Z",
    );
    let raised: Vec<_> = r.findings.iter().filter(|f| f.level > Level::Ok).collect();
    assert_eq!(r.status(), Status::Stable, "{raised:#?}");
}

#[test]
fn sustained_rule_holds_alert_until_24_hours() {
    // Only the first 24 h of the drifting window: the topic shift started at
    // hour 12, so it has been above threshold for 12 h.
    let full = EventLog::load(&demo("current.jsonl")).unwrap();
    let mut first_day = full.clone();
    first_day
        .events
        .retain(|e| e.timestamp < t("2026-11-11T00:00:00Z"));
    let r = run(
        &config(""),
        &reference(),
        &first_day,
        "2026-11-11T01:00:00Z",
    );
    let topic = r.findings.iter().find(|f| f.id == "input.topic").unwrap();
    assert_eq!(topic.level, Level::Warn, "{topic:?}");
    let h = topic.sustained_hours.unwrap();
    assert!((8.0..20.0).contains(&h), "{h}");
    assert!(topic.detail.contains("Part B requires"));
    // At Critical tier the sustain period is 6 h, so the same data alerts
    // (and the thin reference fails closed).
    let r = run(
        &config("deployment_tier = \"critical\""),
        &reference(),
        &first_day,
        "2026-11-11T01:00:00Z",
    );
    assert_eq!(level(&r, "input.topic"), Level::Alert);
}

#[test]
fn monitoring_fails_closed() {
    let cur = EventLog::load(&demo("current.jsonl")).unwrap();
    // Stale logs at Medium: an Alert.
    let r = run(&config(""), &reference(), &cur, "2026-11-13T12:00:00Z");
    let stale = r
        .findings
        .iter()
        .find(|f| f.id == "integrity.staleness")
        .unwrap();
    assert_eq!(stale.level, Level::Alert);
    assert!(stale.fail_closed);
    // At High the same blindness is Critical, and the thin reference (1680 < 2000) is too.
    let r = run(
        &config("deployment_tier = \"high\""),
        &reference(),
        &cur,
        "2026-11-13T12:00:00Z",
    );
    assert_eq!(level(&r, "integrity.staleness"), Level::Critical);
    assert_eq!(level(&r, "integrity.reference_volume"), Level::Critical);
    assert_eq!(r.status(), Status::Breach);
    // Unreadable lines are counted, not dropped.
    let text = std::fs::read_to_string(demo("current.jsonl")).unwrap() + "{not json}\n";
    let mut bad = EventLog::parse(&text);
    bad.source = "bad".into();
    let r = run(&config(""), &reference(), &bad, "2026-11-12T01:00:00Z");
    assert_eq!(level(&r, "integrity.unreadable_lines"), Level::Alert);
    // An empty window is blind.
    let r = run(
        &config(""),
        &reference(),
        &EventLog::default(),
        "2026-11-12T01:00:00Z",
    );
    assert_eq!(level(&r, "integrity.current_volume"), Level::Alert);
    assert_eq!(level(&r, "integrity.staleness"), Level::Alert);
}

#[test]
fn acknowledgement_downgrades_a_drift_alert() {
    let cfg = config(
        r#"[[acknowledgements]]
detector = "input.topic"
approver = "J. Risk"
role = "risk_owner"
justification = "Crypto refunds launched on 2026-11-10; slice added to eval sets"
expires = "2026-12-31"
compensating_controls = ["Daily human review of crypto_refund conversations"]"#,
    );
    let r = run(
        &cfg,
        &reference(),
        &EventLog::load(&demo("current.jsonl")).unwrap(),
        "2026-11-12T01:00:00Z",
    );
    let topic = r.findings.iter().find(|f| f.id == "input.topic").unwrap();
    assert_eq!(topic.level, Level::Warn);
    assert!(topic.acknowledged_by.is_some());
    // Other alerts remain, so the status is still Drifting.
    assert_eq!(r.status(), Status::Drifting);
}

#[test]
fn loosened_thresholds_are_reported() {
    let cfg = config("psi_alert = 2.0");
    let r = run(
        &cfg,
        &reference(),
        &EventLog::load(&demo("current.jsonl")).unwrap(),
        "2026-11-12T01:00:00Z",
    );
    assert!(
        r.deviations.iter().any(|d| d.contains("psi_alert")),
        "{:?}",
        r.deviations
    );
}

#[test]
fn cli_profile_and_check_exit_codes() {
    let bin = env!("CARGO_BIN_EXE_drift-detect");
    let dir = std::env::temp_dir().join(format!("drift-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let profile = dir.join("profile.json");
    let st = Command::new(bin)
        .args(["profile", "--events"])
        .arg(demo("reference.jsonl"))
        .arg("--out")
        .arg(&profile)
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(0));
    let check = |current: &str, as_of: &str| {
        Command::new(bin)
            .args(["check", "--config"])
            .arg(demo("drift.toml"))
            .arg("--reference")
            .arg(&profile)
            .arg("--current")
            .arg(demo(current))
            .args(["--as-of", as_of])
            .arg("--out")
            .arg(dir.join("r.json"))
            .arg("--evidence")
            .arg(dir.join("e.jsonl"))
            .status()
            .unwrap()
            .code()
    };
    assert_eq!(check("current.jsonl", "2026-11-12T01:00:00Z"), Some(2));
    assert_eq!(
        check("current-incident.jsonl", "2026-11-11T01:00:00Z"),
        Some(3)
    );
    let report: DriftReport =
        serde_json::from_str(&std::fs::read_to_string(dir.join("r.json")).unwrap()).unwrap();
    assert_eq!(report.status(), Status::Breach);
    assert!(
        std::fs::read_to_string(dir.join("e.jsonl"))
            .unwrap()
            .lines()
            .count()
            > 5
    );
    // Errors exit 1.
    let st = Command::new(bin)
        .args([
            "check",
            "--config",
            "/nonexistent.toml",
            "--reference",
            "x",
            "--current",
            "y",
        ])
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(1));
    let _ = std::fs::remove_dir_all(&dir);
}
