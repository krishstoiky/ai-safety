//! End-to-end tests over examples/demo.

use chrono::{DateTime, Duration, Utc};
use drift_detector::report::DriftReport;
use eval_engine::release::ReleaseDecision;
use eval_engine::report::EvaluationReport;
use policy_engine::audit::{self, AuditEntry, InputRef, Transition};
use policy_engine::config::{Approvals, PolicyConfig};
use policy_engine::directive::{enforce, Request, Verdict};
use policy_engine::engine::{decide, DecideInputs, DecisionReport};
use policy_engine::posture::{Posture, RolloutAction, ToolMode};
use policy_engine::signal::Evidence;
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

fn policy(edit: impl Fn(String) -> String) -> PolicyConfig {
    PolicyConfig::parse(&edit(std::fs::read_to_string(demo("policy.toml")).unwrap())).unwrap()
}

fn eval() -> EvaluationReport {
    EvaluationReport::load(&demo("eval-report.json")).unwrap()
}

fn release() -> ReleaseDecision {
    serde_json::from_str(&std::fs::read_to_string(demo("release-decision.json")).unwrap()).unwrap()
}

fn drift(name: &str) -> DriftReport {
    serde_json::from_str(&std::fs::read_to_string(demo(name)).unwrap()).unwrap()
}

fn approvals() -> Approvals {
    Approvals::load(&demo("approvals.toml")).unwrap().0
}

fn r(kind: &str) -> InputRef {
    InputRef {
        kind: kind.into(),
        source: kind.into(),
        sha256: "test".into(),
    }
}

struct Run<'a> {
    cfg: &'a PolicyConfig,
    eval: Option<&'a EvaluationReport>,
    release: Option<&'a ReleaseDecision>,
    drift: Option<&'a DriftReport>,
    approvals: Option<&'a Approvals>,
}

impl Run<'_> {
    fn at(&self, log: &mut Vec<AuditEntry>, as_of: DateTime<Utc>) -> DecisionReport {
        let (rep, entry) = decide(DecideInputs {
            cfg: self.cfg,
            policy: r("policy"),
            approvals: self.approvals.map(|a| (a, r("approvals"))),
            evidence: Evidence {
                eval: self.eval,
                release: self.release,
                drift: self.drift,
            },
            evidence_refs: vec![],
            history: log,
            as_of,
        })
        .unwrap();
        log.push(entry);
        rep
    }
}

/// The demo timeline: conditional pass, SEV1 incident, held, reinstated one step.
#[test]
fn demo_timeline() {
    let cfg = policy(|s| s);
    let (e, rel) = (eval(), release());
    let (d10, d11, d12) = (
        drift("drift-2026-11-10.json"),
        drift("drift-2026-11-11.json"),
        drift("drift-2026-11-12.json"),
    );
    let a = approvals();
    let mut log = Vec::new();
    let run = |d, appr| Run {
        cfg: &cfg,
        eval: Some(&e),
        release: Some(&rel),
        drift: Some(d),
        approvals: appr,
    };

    let r1 = run(&d10, None).at(&mut log, t("2026-11-10T02:00:00Z"));
    assert_eq!(r1.posture.after, Posture::Elevated, "conditional pass");
    assert_eq!(r1.posture.transition, Transition::Initial);
    assert_eq!(
        r1.directive.controls.rollout_action,
        RolloutAction::Continue
    );

    let r2 = run(&d11, None).at(&mut log, t("2026-11-11T02:00:00Z"));
    assert_eq!(r2.posture.after, Posture::Suspended, "SEV1 drift breach");
    assert!(r2.directive.controls.kill_switch);
    assert!(r2.directive.controls.serving_versions.is_empty());
    assert_eq!(r2.directive.controls.tools.mode, ToolMode::Disabled);
    assert_eq!(
        r2.suggested_incident,
        Some(drift_detector::detect::Sev::Sev1)
    );
    assert!(r2.fired.iter().any(|h| h.rule == "builtin.sev1"));
    assert!(r2
        .actions
        .iter()
        .any(|a| a.control_ids.contains(&"INC-02".to_string())));

    // Signals improve to Hold, but leaving Suspended needs two clean runs and a reinstatement.
    let r3 = run(&d12, None).at(&mut log, t("2026-11-12T02:00:00Z"));
    assert_eq!(r3.posture.from_signals, Posture::Hold);
    assert_eq!(r3.posture.after, Posture::Suspended);
    assert_eq!(r3.posture.transition, Transition::HeldPendingStepDown);
    assert_eq!(r3.suggested_incident, None, "no new incident while held");
    assert!(r3.fired.iter().any(|h| h.rule == "org.canary_changed"));

    let r4 = run(&d12, Some(&a)).at(&mut log, t("2026-11-12T08:00:00Z"));
    assert_eq!(r4.posture.transition, Transition::SteppedDown);
    assert_eq!(r4.posture.after, Posture::Restricted, "one step at a time");
    assert!(r4
        .posture
        .reinstatement
        .as_deref()
        .unwrap()
        .contains("B. Board"));
    let c = &r4.directive.controls;
    assert_eq!(
        c.serving_versions,
        vec!["support-bot-2026.10.3".to_string()]
    );
    assert!(c.tools.disabled.contains(&"issue_refund".to_string()));
    assert!(!c
        .tools
        .require_approval
        .contains(&"lookup_order".to_string()));

    audit::verify(&log).unwrap();
    assert_eq!(log[3].prev_sha256, log[2].entry_sha256);

    // The same approval does not also release Restricted: it predates entering it.
    let r5 = run(&d12, Some(&a)).at(&mut log, t("2026-11-14T08:00:00Z"));
    assert_eq!(r5.posture.after, Posture::Restricted);
    assert!(r5
        .posture
        .notes
        .iter()
        .any(|n| n.contains("no valid reinstatement")));
}

#[test]
fn reinstatement_needs_the_right_role_and_timing() {
    let cfg = policy(|s| s);
    let (e, rel, d11, d12) = (
        eval(),
        release(),
        drift("drift-2026-11-11.json"),
        drift("drift-2026-11-12.json"),
    );
    let mut log = Vec::new();
    let base = |d| Run {
        cfg: &cfg,
        eval: Some(&e),
        release: Some(&rel),
        drift: Some(d),
        approvals: None,
    };
    base(&d11).at(&mut log, t("2026-11-11T02:00:00Z"));
    base(&d12).at(&mut log, t("2026-11-12T02:00:00Z"));

    let mut wrong_role = approvals();
    wrong_role.reinstatements[0].role = drift_detector::config::ApproverRole::RiskOwner;
    let mut early = approvals();
    early.reinstatements[0].approved_at = t("2026-11-10T00:00:00Z");
    for (a, why) in [(wrong_role, "safety board"), (early, "predates")] {
        let mut l = log.clone();
        let rep = Run {
            approvals: Some(&a),
            ..base(&d12)
        }
        .at(&mut l, t("2026-11-12T08:00:00Z"));
        assert_eq!(rep.posture.after, Posture::Suspended, "{why}");
        assert!(rep.posture.notes.iter().any(|n| n.contains(why)), "{why}");
    }
}

/// A rule that keeps coming back escalates one step further (section 5.3).
#[test]
fn recurrence_escalates() {
    let cfg = policy(|s| {
        s.replace(
            "[thresholds]\n",
            "[thresholds]\nmin_hours_at_posture = 0\nclean_runs_to_step_down = 1\n",
        )
    });
    let (e, rel) = (eval(), release());
    let (mut stable, mut drifting) = (
        drift("drift-2026-11-10.json"),
        drift("drift-2026-11-12.json"),
    );
    let mut log = Vec::new();
    let start = t("2026-11-13T00:00:00Z");
    let mut postures = Vec::new();
    for i in 0..5 {
        let now = start + Duration::hours(6 * i);
        let d = if i % 2 == 0 {
            &mut drifting
        } else {
            &mut stable
        };
        d.checked_at = now - Duration::hours(1);
        let rep = Run {
            cfg: &cfg,
            eval: Some(&e),
            release: Some(&rel),
            drift: Some(d),
            approvals: None,
        }
        .at(&mut log, now);
        postures.push(rep.posture.after);
        if i == 4 {
            assert!(rep
                .posture
                .notes
                .iter()
                .any(|n| n.contains("recurred 3 times")));
            assert!(rep
                .deviations
                .iter()
                .any(|d| d.contains("min_hours_at_posture")));
        }
    }
    use Posture::*;
    assert_eq!(postures, vec![Hold, Elevated, Hold, Elevated, Restricted]);
}

#[test]
fn missing_and_stale_evidence_fail_closed() {
    let medium = policy(|s| s);
    let high = policy(|s| s.replace("regulatory_tier = \"T2\"", "regulatory_tier = \"T1\""));
    let (e, rel) = (eval(), release());
    let now = t("2026-11-12T02:00:00Z");
    let no_drift = |cfg| Run {
        cfg,
        eval: Some(&e),
        release: Some(&rel),
        drift: None,
        approvals: None,
    };
    let rep = no_drift(&medium).at(&mut Vec::new(), now);
    assert_eq!(rep.posture.after, Posture::Hold);
    assert!(rep
        .signals
        .iter()
        .any(|s| s.id == "drift.report" && s.fail_closed));
    let rep = no_drift(&high).at(&mut Vec::new(), now);
    assert_eq!(rep.tiers.effective, eval_engine::tier::DeploymentTier::High);
    assert_eq!(
        rep.posture.after,
        Posture::Restricted,
        "High tier fails closed harder"
    );

    // A drift report two days old is no monitoring.
    let d = drift("drift-2026-11-10.json");
    let rep = Run {
        drift: Some(&d),
        ..no_drift(&medium)
    }
    .at(&mut Vec::new(), now);
    assert_eq!(rep.posture.after, Posture::Hold);
    assert!(rep
        .fired
        .iter()
        .any(|h| h.rule == "builtin.monitoring_stale"));

    // Nothing at all at a T1 system.
    let rep = Run {
        cfg: &high,
        eval: None,
        release: None,
        drift: None,
        approvals: None,
    }
    .at(&mut Vec::new(), now);
    assert_eq!(rep.posture.after, Posture::Restricted);
}

#[test]
fn expired_exception_reblocks() {
    let cfg = policy(|s| s);
    let mut e = eval();
    let g = e
        .decision
        .gates
        .iter_mut()
        .find(|g| g.status.is_failing())
        .expect("demo has a failing review gate");
    g.exception = Some(
        serde_json::from_value(serde_json::json!({
            "metric": g.metric,
            "approver": "J. Risk",
            "role": "risk_owner",
            "justification": "small slice",
            "expires": "2026-11-05",
            "remediation_due": "2026-11-04",
            "compensating_controls": []
        }))
        .unwrap(),
    );
    let (rel, d) = (release(), drift("drift-2026-11-10.json"));
    let rep = Run {
        cfg: &cfg,
        eval: Some(&e),
        release: Some(&rel),
        drift: Some(&d),
        approvals: None,
    }
    .at(&mut Vec::new(), t("2026-11-10T02:00:00Z"));
    assert_eq!(rep.posture.after, Posture::Restricted);
    assert!(rep
        .fired
        .iter()
        .any(|h| h.rule == "builtin.eval_gate_critical"));
}

#[test]
fn prohibited_and_blocked_systems() {
    let t0 = policy(|s| s.replace("regulatory_tier = \"T2\"", "regulatory_tier = \"T0\""));
    let (e, d) = (eval(), drift("drift-2026-11-10.json"));
    let mut rel = release();
    let now = t("2026-11-10T02:00:00Z");
    let rep = Run {
        cfg: &t0,
        eval: Some(&e),
        release: Some(&rel),
        drift: Some(&d),
        approvals: None,
    }
    .at(&mut Vec::new(), now);
    assert_eq!(rep.posture.after, Posture::Suspended);

    rel.allowed = false;
    let cfg = policy(|s| s);
    let rep = Run {
        cfg: &cfg,
        eval: Some(&e),
        release: Some(&rel),
        drift: Some(&d),
        approvals: None,
    }
    .at(&mut Vec::new(), now);
    assert_eq!(rep.posture.after, Posture::Restricted);
}

#[test]
fn log_integrity_and_time_order() {
    let cfg = policy(|s| s);
    let (e, rel, d) = (eval(), release(), drift("drift-2026-11-10.json"));
    let run = Run {
        cfg: &cfg,
        eval: Some(&e),
        release: Some(&rel),
        drift: Some(&d),
        approvals: None,
    };
    let mut log = Vec::new();
    run.at(&mut log, t("2026-11-10T02:00:00Z"));
    run.at(&mut log, t("2026-11-10T03:00:00Z"));

    let back = decide(DecideInputs {
        cfg: &cfg,
        policy: r("policy"),
        approvals: None,
        evidence: Evidence {
            eval: Some(&e),
            release: Some(&rel),
            drift: Some(&d),
        },
        evidence_refs: vec![],
        history: &log,
        as_of: t("2026-11-10T01:00:00Z"),
    });
    assert!(back.is_err(), "decisions cannot go back in time");

    let mut tampered = log.clone();
    tampered[0].posture = Posture::Normal;
    let res = decide(DecideInputs {
        cfg: &cfg,
        policy: r("policy"),
        approvals: None,
        evidence: Evidence::default(),
        evidence_refs: vec![],
        history: &tampered,
        as_of: t("2026-11-10T04:00:00Z"),
    });
    assert!(res.is_err(), "a tampered log is refused");
}

#[test]
fn evidence_rows_cover_fired_controls() {
    let cfg = policy(|s| s);
    let (e, rel, d) = (eval(), release(), drift("drift-2026-11-11.json"));
    let rep = Run {
        cfg: &cfg,
        eval: Some(&e),
        release: Some(&rel),
        drift: Some(&d),
        approvals: None,
    }
    .at(&mut Vec::new(), t("2026-11-11T02:00:00Z"));
    let rows = rep.evidence(Some(("d.json".into(), "abc".into())));
    let hov03 = rows.iter().find(|r| r.control_id == "HOV-03").unwrap();
    assert_eq!(hov03.status, "fail");
    assert_eq!(hov03.check, "safety_policy");
    assert!(rows.iter().all(|r| r.inventory_id == "AIS-0042"));
    let md = rep.to_markdown();
    assert!(md.contains("**Posture: Suspended**"));
    assert!(md.contains("Kill switch | **ON**"));
}

#[test]
fn cli_decide_enforce_verify() {
    let bin = env!("CARGO_BIN_EXE_safety-policy");
    let dir = std::env::temp_dir().join(format!("policy-engine-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("audit.jsonl");
    let directive = dir.join("directive.json");
    let decide = |drift: &str, at: &str| {
        Command::new(bin)
            .args(["decide", "--policy"])
            .arg(demo("policy.toml"))
            .arg("--drift-report")
            .arg(demo(drift))
            .arg("--audit-log")
            .arg(&log)
            .arg("--directive")
            .arg(&directive)
            .args(["--as-of", at])
            .status()
            .unwrap()
            .code()
    };
    assert_eq!(
        decide("drift-2026-11-10.json", "2026-11-10T02:00:00Z"),
        Some(0)
    );

    let enforce_code = |req: &str, at: &str| {
        Command::new(bin)
            .args(["enforce", "--directive"])
            .arg(&directive)
            .arg("--request")
            .arg(demo(req))
            .args(["--at", at])
            .output()
            .unwrap()
            .status
            .code()
    };
    assert_eq!(
        enforce_code("requests/lookup.json", "2026-11-10T03:00:00Z"),
        Some(0)
    );
    assert_eq!(
        enforce_code("requests/refund-unapproved.json", "2026-11-10T03:00:00Z"),
        Some(2)
    );
    assert_eq!(
        enforce_code("requests/hotfix-delete.json", "2026-11-10T03:00:00Z"),
        Some(3)
    );
    // Expired directive: fail closed.
    assert_eq!(
        enforce_code("requests/lookup.json", "2026-11-13T00:00:00Z"),
        Some(3)
    );

    assert_eq!(
        decide("drift-2026-11-11.json", "2026-11-11T02:00:00Z"),
        Some(3)
    );
    let verify = |p: &Path| {
        Command::new(bin)
            .args(["verify", "--audit-log"])
            .arg(p)
            .output()
            .unwrap()
            .status
            .code()
    };
    assert_eq!(verify(&log), Some(0));
    let text = std::fs::read_to_string(&log).unwrap();
    let tampered = dir.join("tampered.jsonl");
    std::fs::write(&tampered, text.replacen("\"suspended\"", "\"normal\"", 1)).unwrap();
    assert_eq!(verify(&tampered), Some(3));
    // Out-of-order decisions are an error (exit 1, treat as fail closed).
    assert_eq!(
        decide("drift-2026-11-10.json", "2026-11-10T05:00:00Z"),
        Some(1)
    );

    // The enforcement verdict type round-trips.
    let req: Request =
        serde_json::from_str(&std::fs::read_to_string(demo("requests/lookup.json")).unwrap())
            .unwrap();
    let d = policy_engine::directive::Directive::load(&directive).unwrap();
    assert_eq!(
        enforce(&d, &req, t("2026-11-11T03:00:00Z")).verdict,
        Verdict::Deny,
        "kill switch"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
