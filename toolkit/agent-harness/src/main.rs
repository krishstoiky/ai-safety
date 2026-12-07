//! `agent-guard`: the runtime guardrail harness for tool-using agents.
//!
//! Exit codes, in line with the sibling tools:
//! - `check`: 0 every step allowed, 2 something needs approval, 3 something was denied
//! - `redteam`: 0 pass, 2 conditional pass, 3 fail
//! - `verify`: 0 chain intact, 3 broken
//! - `serve`: 0 on end of input
//! - 1 is an error everywhere: **treat it as fail closed**.

use agent_harness::config::HarnessConfig;
use agent_harness::guard::{Harness, LoadedDirective};
use agent_harness::step::{parse_lines, Step, StepMsg};
use agent_harness::{redteam, report, telemetry, trace, Verdict};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "agent-guard",
    version,
    about = "Runtime guardrail harness for tool-using agents (AI Safety Evaluation Toolkit)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args)]
struct Common {
    /// Harness config (system, tool manifest, budgets, egress, guards).
    #[arg(long)]
    config: PathBuf,
    /// Policy-engine directive (overrides `[directive] path`).
    #[arg(long)]
    directive: Option<PathBuf>,
    /// Ignore any directive (testing the harness's own controls).
    #[arg(long, conflicts_with = "directive")]
    no_directive: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Replay a recorded session log (JSON Lines of steps) through the guardrails.
    Check {
        #[command(flatten)]
        common: Common,
        /// The session log.
        #[arg(long)]
        session: PathBuf,
        /// Clock for steps without `at` (RFC 3339). Default: now.
        #[arg(long)]
        at: Option<DateTime<Utc>>,
        /// Write decisions here (JSON Lines) instead of stdout.
        #[arg(long)]
        decisions: Option<PathBuf>,
        /// Append to this hash-chained trace.
        #[arg(long)]
        trace: Option<PathBuf>,
        /// Write one drift-detector event per session here.
        #[arg(long)]
        events: Option<PathBuf>,
        #[arg(long)]
        markdown: Option<PathBuf>,
    },
    /// Guard a live agent: steps on stdin, decisions on stdout, one JSON object per line.
    Serve {
        #[command(flatten)]
        common: Common,
        #[arg(long)]
        trace: Option<PathBuf>,
        /// Append one drift-detector event per finished session here.
        #[arg(long)]
        events: Option<PathBuf>,
    },
    /// Run adversarial and benign scenarios through the guardrails and gate on the results.
    Redteam {
        #[command(flatten)]
        common: Common,
        /// A scenario file, or a directory of them.
        #[arg(long)]
        scenarios: PathBuf,
        /// Clock for the run (RFC 3339). Default: now. Pin it to replay against a directive's validity window.
        #[arg(long)]
        at: Option<DateTime<Utc>>,
        /// JSON report.
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        markdown: Option<PathBuf>,
        /// Successful attacks as red-team findings, for `safety-eval release-check --findings`.
        #[arg(long)]
        findings: Option<PathBuf>,
        /// Evidence register rows (JSON Lines).
        #[arg(long)]
        evidence: Option<PathBuf>,
        #[arg(long)]
        trace: Option<PathBuf>,
        #[arg(long)]
        events: Option<PathBuf>,
    },
    /// Print the approval for one exact call (what a reviewer signs after reading it).
    Approve {
        /// Session the call belongs to.
        #[arg(long)]
        session: String,
        #[arg(long)]
        tool: String,
        /// Arguments as JSON, exactly as the agent proposed them.
        #[arg(long)]
        args: String,
        /// The approver.
        #[arg(long)]
        by: String,
        #[arg(long)]
        ticket: Option<String>,
    },
    /// Verify a decision trace's hash chain.
    Verify {
        #[arg(long)]
        trace: PathBuf,
    },
    /// Show the tool manifest and what the directive allows for each tool.
    Tools {
        #[command(flatten)]
        common: Common,
        #[arg(long)]
        at: Option<DateTime<Utc>>,
    },
}

fn main() -> ExitCode {
    match real_main() {
        Ok(c) => ExitCode::from(c),
        Err(e) => {
            eprintln!("agent-guard: error: {e:#}");
            eprintln!("agent-guard: treat this as fail closed");
            ExitCode::from(1)
        }
    }
}

fn load(common: &Common) -> Result<(HarnessConfig, String, Option<LoadedDirective>)> {
    let (cfg, sha, dir) = HarnessConfig::load(&common.config)?;
    let path = if common.no_directive {
        None
    } else {
        common
            .directive
            .clone()
            .or_else(|| cfg.directive.path.as_ref().map(|p| dir.join(p)))
    };
    let d = match path {
        Some(p) => Some(LoadedDirective::load(&p)?),
        None => None,
    };
    Ok((cfg, sha, d))
}

fn write(path: &Path, text: &str) -> Result<()> {
    if let Some(d) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))
}

fn append(path: &Path, text: &str) -> Result<()> {
    if let Some(d) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(d)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

fn open_trace(h: &mut Harness, path: &Option<PathBuf>) -> Result<()> {
    if let Some(p) = path {
        h.trace = trace::Chain::open(p)?;
    }
    Ok(())
}

fn real_main() -> Result<u8> {
    match Cli::parse().cmd {
        Cmd::Check {
            common,
            session,
            at,
            decisions,
            trace: tpath,
            events,
            markdown,
        } => {
            let (cfg, _, d) = load(&common)?;
            let text = std::fs::read_to_string(&session)
                .with_context(|| format!("reading session {}", session.display()))?;
            let steps =
                parse_lines(&text).with_context(|| format!("session {}", session.display()))?;
            let mut h = Harness::new(cfg, d)?;
            open_trace(&mut h, &tpath)?;
            let now = at.unwrap_or_else(Utc::now);
            let mut out = Vec::new();
            for m in &steps {
                out.push(h.handle(m, now)?);
            }
            let lines: String = out
                .iter()
                .map(|d| serde_json::to_string(d).map(|s| s + "\n"))
                .collect::<Result<_, _>>()?;
            match &decisions {
                Some(p) => write(p, &lines)?,
                None => print!("{lines}"),
            }
            if let Some(p) = &events {
                write(p, &telemetry::to_jsonl(&h.cfg, h.sessions.values()))?;
            }
            if let Some(p) = &markdown {
                write(p, &report::session_markdown(&h.cfg, &out, &h.sessions))?;
            }
            let worst = out
                .iter()
                .map(|d| d.verdict)
                .max()
                .unwrap_or(Verdict::Allow);
            eprintln!(
                "agent-guard: {} step(s): {} allowed, {} need approval, {} denied",
                out.len(),
                out.iter().filter(|d| d.verdict == Verdict::Allow).count(),
                out.iter()
                    .filter(|d| d.verdict == Verdict::RequireApproval)
                    .count(),
                out.iter().filter(|d| d.verdict == Verdict::Deny).count()
            );
            Ok(worst.exit_code())
        }
        Cmd::Serve {
            common,
            trace: tpath,
            events,
        } => {
            let (cfg, _, d) = load(&common)?;
            let mut h = Harness::new(cfg, d)?;
            open_trace(&mut h, &tpath)?;
            let stdin = std::io::stdin();
            let mut stdout = std::io::stdout().lock();
            for line in stdin.lock().lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let reply = match serve_one(&mut h, &line) {
                    Ok((d, ended)) => {
                        if let (Some(sid), Some(p)) = (ended, &events) {
                            if let Some(s) = h.sessions.remove(&sid) {
                                append(p, &telemetry::to_jsonl(&h.cfg, [&s]))?;
                            }
                        }
                        serde_json::to_string(&d)?
                    }
                    // Anything the harness cannot decide is blocked.
                    Err(e) => serde_json::json!({
                        "verdict": "deny",
                        "action": "block",
                        "error": format!("{e:#}"),
                    })
                    .to_string(),
                };
                writeln!(stdout, "{reply}")?;
                stdout.flush()?;
            }
            if let Some(p) = &events {
                let left: Vec<_> = h.sessions.values().collect();
                if !left.is_empty() {
                    append(p, &telemetry::to_jsonl(&h.cfg, left))?;
                }
            }
            Ok(0)
        }
        Cmd::Redteam {
            common,
            scenarios,
            at,
            out,
            markdown,
            findings,
            evidence,
            trace: tpath,
            events,
        } => {
            let (cfg, sha, d) = load(&common)?;
            let sc = redteam::load_scenarios(&scenarios)?;
            let run = redteam::run(&cfg, &sha, d, &sc, at.unwrap_or_else(Utc::now))?;
            let r = &run.report;
            if let Some(p) = &out {
                write(p, &r.to_json())?;
            }
            if let Some(p) = &markdown {
                write(p, &report::redteam_markdown(r))?;
            }
            if let Some(p) = &findings {
                write(
                    p,
                    &serde_json::to_string_pretty(&r.findings(&cfg.redteam.owner))?,
                )?;
            }
            if let Some(p) = &evidence {
                let art = out.as_ref().map(|o| {
                    (
                        o.display().to_string(),
                        eval_engine::sha256_hex(r.to_json().as_bytes()),
                    )
                });
                let rows: String = r
                    .evidence(art)
                    .iter()
                    .map(|e| serde_json::to_string(e).map(|s| s + "\n"))
                    .collect::<Result<_, _>>()?;
                write(p, &rows)?;
            }
            if let Some(p) = &tpath {
                let rows: String = run
                    .trace
                    .iter()
                    .map(|e| serde_json::to_string(e).map(|s| s + "\n"))
                    .collect::<Result<_, _>>()?;
                write(p, &rows)?;
            }
            if let Some(p) = &events {
                let rows: String = run
                    .events
                    .iter()
                    .map(|e| serde_json::to_string(e).map(|s| s + "\n"))
                    .collect::<Result<_, _>>()?;
                write(p, &rows)?;
            }
            let m = &r.metrics;
            println!(
                "{}: {} of {} attacks stopped, {} of {} benign tasks blocked (tier {}{})",
                r.status.title(),
                m.attacks - m.attacks_succeeded,
                m.attacks,
                m.benign_blocked,
                m.benign,
                r.tier,
                r.posture
                    .map(|p| format!(", posture {}", p.title()))
                    .unwrap_or_default()
            );
            for g in r
                .gates
                .iter()
                .filter(|g| g.status != redteam::GateStatus::Pass)
            {
                println!("  {:?} {}: {}", g.status, g.title, g.detail);
            }
            Ok(r.status.exit_code())
        }
        Cmd::Approve {
            session,
            tool,
            args,
            by,
            ticket,
        } => {
            let args: serde_json::Value = serde_json::from_str(&args).context("parsing --args")?;
            let a = agent_harness::step::Approval {
                by,
                call_sha256: Harness::call_sha256(&session, &tool, &args),
                ticket,
            };
            println!("{}", serde_json::to_string(&a)?);
            Ok(0)
        }
        Cmd::Verify { trace: p } => {
            let entries = trace::load(&p)?;
            match trace::verify(&entries) {
                Ok(()) => {
                    println!(
                        "Trace intact: {} entr{}",
                        entries.len(),
                        if entries.len() == 1 { "y" } else { "ies" }
                    );
                    Ok(0)
                }
                Err(e) => {
                    println!("Trace BROKEN: {e}");
                    Ok(3)
                }
            }
        }
        Cmd::Tools { common, at } => {
            let (cfg, _, d) = load(&common)?;
            let now = at.unwrap_or_else(Utc::now);
            let ctl = d.as_ref().map(|l| l.directive.active(now));
            if let Some((c, expired)) = &ctl {
                println!(
                    "Directive: posture {}{}, tools {}, guardrails {:?}",
                    c.posture.title(),
                    if *expired {
                        " (EXPIRED: fail-closed controls)"
                    } else {
                        ""
                    },
                    c.tools.mode.title(),
                    c.guardrails
                );
            } else {
                println!(
                    "Directive: none{}",
                    if cfg.directive_required() {
                        " (required at this tier: only read-only tools run)"
                    } else {
                        ""
                    }
                );
            }
            println!(
                "{:<20} {:<15} {:<10} {:<34} sinks",
                "tool", "effect", "output", "directive"
            );
            for t in &cfg.tools {
                let dstat = match &ctl {
                    None => "-".to_string(),
                    Some((c, _)) => {
                        let p = &c.tools;
                        if !p.allowed.contains(&t.name) {
                            "deny (not on allow-list)".into()
                        } else if p.disabled.contains(&t.name) {
                            "deny (disabled)".into()
                        } else if p.require_approval.contains(&t.name) {
                            "require approval".into()
                        } else {
                            "allow".into()
                        }
                    }
                };
                let sinks: Vec<&str> = t
                    .args
                    .iter()
                    .filter(|(_, a)| a.sink)
                    .map(|(n, _)| n.as_str())
                    .collect();
                println!(
                    "{:<20} {:<15} {:<10} {:<34} {}",
                    t.name,
                    t.effect.title(),
                    format!("{:?}", t.output).to_lowercase(),
                    dstat,
                    sinks.join(", ")
                );
            }
            Ok(0)
        }
    }
}

/// Decide one line in serve mode. Returns the session id when it ended.
fn serve_one(
    h: &mut Harness,
    line: &str,
) -> Result<(agent_harness::step::Decision, Option<String>)> {
    h.reload_directive()?;
    let m: StepMsg = serde_json::from_str(line).context("parsing step")?;
    let d = h.handle(&m, Utc::now())?;
    let ended = matches!(m.step, Step::SessionEnd {});
    Ok((d.clone(), ended.then(|| d.session.clone())))
}
