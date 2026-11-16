//! `drift-detect`: command-line front end for the drift detector.
//!
//! Exit codes (for CI and schedulers): 0 stable or watch, 1 error,
//! 2 drifting (alerts), 3 breach (halt rollout / contain).

use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDate, Utc};
use clap::{Parser, Subcommand};
use drift_detector::config::DriftConfig;
use drift_detector::event::EventLog;
use drift_detector::profile::Profile;
use drift_detector::report::{check, CheckInputs};
use eval_engine::report::EvaluationReport;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "drift-detect",
    version,
    about = "AI Safety Evaluation Toolkit: runtime drift detector"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Build a reference profile from a window of production events.
    Profile {
        /// Events (JSON Lines).
        #[arg(long)]
        events: PathBuf,
        /// Write the profile (JSON) here.
        #[arg(long)]
        out: PathBuf,
    },
    /// Check a window of events against a reference and decide.
    Check {
        /// Drift config (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Reference: a profile (.json) or raw events (.jsonl).
        #[arg(long)]
        reference: PathBuf,
        /// Events to check (JSON Lines).
        #[arg(long)]
        current: PathBuf,
        /// Evaluation report (eval-engine JSON) for the approved model. Overrides `system.eval_report`.
        #[arg(long)]
        eval_report: Option<PathBuf>,
        /// Time of the check: RFC 3339 or YYYY-MM-DD (end of day UTC). Default: now.
        #[arg(long)]
        as_of: Option<String>,
        /// Write the JSON report here.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Write the Markdown drift report here.
        #[arg(long)]
        markdown: Option<PathBuf>,
        /// Append evidence records (JSON Lines) here.
        #[arg(long)]
        evidence: Option<PathBuf>,
    },
}

fn parse_as_of(s: Option<&str>) -> Result<DateTime<Utc>> {
    match s {
        None => Ok(Utc::now()),
        Some(s) => {
            if let Ok(t) = DateTime::parse_from_rfc3339(s) {
                return Ok(t.with_timezone(&Utc));
            }
            let d: NaiveDate = s
                .parse()
                .with_context(|| format!("--as-of '{s}' is not RFC 3339 or YYYY-MM-DD"))?;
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

fn run() -> Result<u8> {
    match Cli::parse().cmd {
        Cmd::Profile { events, out } => {
            let log = EventLog::load(&events)?;
            let p = Profile::build(&log);
            write(&out, &p.to_json())?;
            println!(
                "Profile of {} live events and {} canary runs ({} numeric, {} categorical signals, {} canaries) written to {}",
                p.window.traffic_events,
                p.window.canary_events,
                p.numeric.len(),
                p.categorical.len(),
                p.canaries.len(),
                out.display()
            );
            if !log.bad_lines.is_empty() {
                eprintln!(
                    "warning: {} unreadable line(s) skipped; the first is line {}: {}",
                    log.bad_lines.len(),
                    log.bad_lines[0].0,
                    log.bad_lines[0].1
                );
            }
            Ok(0)
        }
        Cmd::Check {
            config,
            reference,
            current,
            eval_report,
            as_of,
            out,
            markdown,
            evidence,
        } => {
            let (cfg, cfg_sha) = DriftConfig::load(&config)?;
            let base = config.parent().unwrap_or(Path::new("."));
            let reference = Profile::load_reference(&reference)?;
            let current = EventLog::load(&current)?;
            let eval_path =
                eval_report.or_else(|| cfg.system.eval_report.as_ref().map(|p| base.join(p)));
            let eval = match &eval_path {
                Some(p) => {
                    let bytes = std::fs::read(p)
                        .with_context(|| format!("reading eval report {}", p.display()))?;
                    Some((
                        EvaluationReport::load(p)?,
                        p.display().to_string(),
                        eval_engine::sha256_hex(&bytes),
                    ))
                }
                None => None,
            };
            let report = check(CheckInputs {
                cfg: &cfg,
                config_sha256: cfg_sha,
                reference: &reference,
                current: &current,
                eval_report: eval.as_ref().map(|(r, s, h)| (r, s.clone(), h.clone())),
                as_of: parse_as_of(as_of.as_deref())?,
            })?;
            let json = report.to_json();
            if let Some(p) = &out {
                write(p, &json)?;
            }
            if let Some(p) = &markdown {
                write(p, &report.to_markdown())?;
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
            let d = &report.decision;
            println!(
                "{}: {} ({} tier) · rollout: {:?}{}",
                report.system.inventory_id,
                d.status.title(),
                report.tiers.effective,
                d.rollout_action,
                d.suggested_incident
                    .map(|s| format!(" · suggested incident {}", s.title()))
                    .unwrap_or_default()
            );
            for f in report
                .findings
                .iter()
                .filter(|f| f.level > drift_detector::detect::Level::Ok)
            {
                println!("  [{}] {}: {}", f.level.title(), f.title, f.detail);
            }
            Ok(d.status.exit_code())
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
