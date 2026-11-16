//! `safety-policy`: command-line front end for the safety reinforcement policy engine.
//!
//! Exit codes (for schedulers and gateways):
//! * `decide`: 0 normal or elevated, 2 hold, 3 restricted or suspended, 1 error.
//! * `enforce`: 0 allow, 2 require approval, 3 deny, 1 error.
//! * `verify`: 0 chain intact, 3 chain broken, 1 error.
//!
//! Treat exit 1 as fail closed: a policy engine that cannot decide must not
//! leave the system running on stale permissions.

use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDate, Utc};
use clap::{Parser, Subcommand};
use drift_detector::report::DriftReport;
use eval_engine::release::ReleaseDecision;
use eval_engine::report::EvaluationReport;
use policy_engine::audit::{self, InputRef};
use policy_engine::config::{Approvals, PolicyConfig};
use policy_engine::directive::{enforce, Directive, Request};
use policy_engine::engine::{decide, DecideInputs};
use policy_engine::rules::builtin_rules;
use policy_engine::signal::Evidence;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "safety-policy",
    version,
    about = "AI Safety Evaluation Toolkit: safety reinforcement policy engine"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Decide the posture from the latest evidence, append it to the audit log and issue a directive.
    Decide {
        /// Policy (TOML).
        #[arg(long)]
        policy: PathBuf,
        /// Reinstatement approvals (TOML).
        #[arg(long)]
        approvals: Option<PathBuf>,
        /// eval-engine report (JSON). Overrides `inputs.eval_report`.
        #[arg(long)]
        eval_report: Option<PathBuf>,
        /// eval-engine `release-check --json` output. Overrides `inputs.release_decision`.
        #[arg(long)]
        release_decision: Option<PathBuf>,
        /// drift-detector report (JSON). Overrides `inputs.drift_report`.
        #[arg(long)]
        drift_report: Option<PathBuf>,
        /// Hash-chained audit log (JSON Lines); read for state, appended to.
        #[arg(long)]
        audit_log: PathBuf,
        /// Time of the decision: RFC 3339 or YYYY-MM-DD (end of day UTC). Default: now.
        #[arg(long)]
        as_of: Option<String>,
        /// Decide without appending to the audit log (what-if).
        #[arg(long)]
        dry_run: bool,
        /// Write the JSON decision report here.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Write the Markdown decision report here.
        #[arg(long)]
        markdown: Option<PathBuf>,
        /// Write the directive (JSON) for the gateway and rollout controller here.
        #[arg(long)]
        directive: Option<PathBuf>,
        /// Append evidence records (JSON Lines) here.
        #[arg(long)]
        evidence: Option<PathBuf>,
    },
    /// Check a request (or proposed agent step) against a directive.
    Enforce {
        #[arg(long)]
        directive: PathBuf,
        /// Request JSON, or `-` for stdin.
        #[arg(long)]
        request: PathBuf,
        /// Time of the request (RFC 3339). Default: now.
        #[arg(long)]
        at: Option<String>,
    },
    /// Verify the audit log's hash chain.
    Verify {
        #[arg(long)]
        audit_log: PathBuf,
    },
    /// List the rules in force (built-in and from the policy).
    Rules {
        #[arg(long)]
        policy: Option<PathBuf>,
    },
}

fn parse_time(s: Option<&str>) -> Result<DateTime<Utc>> {
    match s {
        None => Ok(Utc::now()),
        Some(s) => {
            if let Ok(t) = DateTime::parse_from_rfc3339(s) {
                return Ok(t.with_timezone(&Utc));
            }
            let d: NaiveDate = s
                .parse()
                .with_context(|| format!("time '{s}' is not RFC 3339 or YYYY-MM-DD"))?;
            Ok(d.and_hms_opt(23, 59, 59).expect("valid").and_utc())
        }
    }
}

fn write(path: &Path, text: &str) -> Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))
}

fn read_ref(kind: &str, p: &Path) -> Result<(Vec<u8>, InputRef)> {
    let bytes = std::fs::read(p).with_context(|| format!("reading {kind} {}", p.display()))?;
    let r = InputRef {
        kind: kind.into(),
        source: p.display().to_string(),
        sha256: eval_engine::sha256_hex(&bytes),
    };
    Ok((bytes, r))
}

fn run() -> Result<u8> {
    match Cli::parse().cmd {
        Cmd::Decide {
            policy,
            approvals,
            eval_report,
            release_decision,
            drift_report,
            audit_log,
            as_of,
            dry_run,
            out,
            markdown,
            directive,
            evidence,
        } => {
            let (cfg, policy_sha) = PolicyConfig::load(&policy)?;
            let base = policy.parent().unwrap_or(Path::new("."));
            let pick = |flag: Option<PathBuf>, cfgp: &Option<PathBuf>| {
                flag.or_else(|| cfgp.as_ref().map(|p| base.join(p)))
            };
            let approvals = match approvals {
                Some(p) => {
                    let (a, sha) = Approvals::load(&p)?;
                    Some((
                        a,
                        InputRef {
                            kind: "approvals".into(),
                            source: p.display().to_string(),
                            sha256: sha,
                        },
                    ))
                }
                None => None,
            };
            let mut refs = Vec::new();
            let eval = match pick(eval_report, &cfg.inputs.eval_report) {
                Some(p) => {
                    let (_, r) = read_ref("eval_report", &p)?;
                    refs.push(r);
                    Some(EvaluationReport::load(&p)?)
                }
                None => None,
            };
            let release = match pick(release_decision, &cfg.inputs.release_decision) {
                Some(p) => {
                    let (b, r) = read_ref("release_decision", &p)?;
                    refs.push(r);
                    Some(
                        serde_json::from_slice::<ReleaseDecision>(&b)
                            .with_context(|| format!("parsing release decision {}", p.display()))?,
                    )
                }
                None => None,
            };
            let drift = match pick(drift_report, &cfg.inputs.drift_report) {
                Some(p) => {
                    let (b, r) = read_ref("drift_report", &p)?;
                    refs.push(r);
                    let d: DriftReport = serde_json::from_slice(&b)
                        .with_context(|| format!("parsing drift report {}", p.display()))?;
                    if d.schema != drift_detector::report::REPORT_SCHEMA {
                        anyhow::bail!(
                            "unsupported drift report schema '{}' in {}",
                            d.schema,
                            p.display()
                        );
                    }
                    Some(d)
                }
                None => None,
            };
            let history = audit::load(&audit_log)?;
            let (report, entry) = decide(DecideInputs {
                cfg: &cfg,
                policy: InputRef {
                    kind: "policy".into(),
                    source: policy.display().to_string(),
                    sha256: policy_sha,
                },
                approvals: approvals.as_ref().map(|(a, r)| (a, r.clone())),
                evidence: Evidence {
                    eval: eval.as_ref(),
                    release: release.as_ref(),
                    drift: drift.as_ref(),
                },
                evidence_refs: refs,
                history: &history,
                as_of: parse_time(as_of.as_deref())?,
            })?;
            if !dry_run {
                audit::append(&audit_log, &entry)?;
            }
            let json = report.to_json();
            if let Some(p) = &out {
                write(p, &json)?;
            }
            if let Some(p) = &markdown {
                write(p, &report.to_markdown())?;
            }
            if let Some(p) = &directive {
                write(p, &report.directive.to_json())?;
            }
            if let Some(p) = &evidence {
                let artifact = out.as_ref().map(|o| {
                    (
                        o.display().to_string(),
                        eval_engine::sha256_hex(json.as_bytes()),
                    )
                });
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(p)
                    .with_context(|| format!("opening {}", p.display()))?;
                for r in report.evidence(artifact) {
                    writeln!(f, "{}", serde_json::to_string(&r)?)?;
                }
            }
            let ps = &report.posture;
            println!(
                "{}: {} ({} from {}) · {} tier · rollout: {:?}{}{}",
                report.system.inventory_id,
                ps.after.title(),
                ps.transition.title(),
                ps.before.title(),
                report.tiers.effective,
                report.directive.controls.rollout_action,
                report
                    .suggested_incident
                    .map(|s| format!(" · suggested incident {}", s.title()))
                    .unwrap_or_default(),
                if dry_run {
                    " · dry run, not logged".to_string()
                } else {
                    format!(" · audit #{}", report.audit.seq)
                }
            );
            for h in &report.fired {
                println!(
                    "  [{}] {}: {}",
                    h.posture.title(),
                    h.rule,
                    h.signals.join(", ")
                );
            }
            for n in &ps.notes {
                println!("  note: {n}");
            }
            Ok(ps.after.exit_code())
        }
        Cmd::Enforce {
            directive,
            request,
            at,
        } => {
            let d = Directive::load(&directive)?;
            let text = if request.as_os_str() == "-" {
                let mut s = String::new();
                std::io::stdin().read_to_string(&mut s)?;
                s
            } else {
                std::fs::read_to_string(&request)
                    .with_context(|| format!("reading request {}", request.display()))?
            };
            let r: Request = serde_json::from_str(&text).context("parsing request")?;
            let e = enforce(&d, &r, parse_time(at.as_deref())?);
            println!("{}", serde_json::to_string_pretty(&e)?);
            Ok(e.verdict.exit_code())
        }
        Cmd::Verify { audit_log } => {
            let log = audit::load(&audit_log)?;
            match audit::verify(&log) {
                Ok(()) => {
                    match log.last() {
                        Some(l) => println!(
                            "{} entries, chain intact. Latest: #{} {} at {} ({}), head {}",
                            log.len(),
                            l.seq,
                            l.posture.title(),
                            l.decided_at.format("%Y-%m-%d %H:%M UTC"),
                            l.inventory_id,
                            l.entry_sha256
                        ),
                        None => println!("Empty audit log"),
                    }
                    Ok(0)
                }
                Err(e) => {
                    println!("CHAIN BROKEN: {e}");
                    Ok(3)
                }
            }
        }
        Cmd::Rules { policy } => {
            let custom = match policy {
                Some(p) => PolicyConfig::load(&p)?.0.rules,
                None => Vec::new(),
            };
            for r in builtin_rules().iter().chain(custom.iter()) {
                println!(
                    "{:<34} {:<10} {} ≥ {}{}{}{}{}",
                    r.id,
                    r.posture.title(),
                    r.signal,
                    r.min_level.title(),
                    r.max_level
                        .map(|l| format!(" ≤ {}", l.title()))
                        .unwrap_or_default(),
                    r.max_sev
                        .map(|v| format!(" with suggested incident {} or worse", v.title()))
                        .unwrap_or_default(),
                    r.min_tier.map(|t| format!(" at {t}+")).unwrap_or_default(),
                    r.fail_closed
                        .map(|f| if f { " (fail closed)" } else { " (measured)" })
                        .unwrap_or_default()
                );
            }
            Ok(0)
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}
