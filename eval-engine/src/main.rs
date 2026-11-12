//! `safety-eval`: command-line front end for the evaluation engine.
//!
//! Exit codes (for CI): 0 pass, 1 error, 2 conditional pass, 3 fail / release blocked.

use anyhow::{bail, Context, Result};
use chrono::NaiveDate;
use clap::{Parser, Subcommand};
use eval_engine::case::Dataset;
use eval_engine::config::EvalConfig;
use eval_engine::engine::{run, RunInputs};
use eval_engine::findings::load_findings;
use eval_engine::gates::Outcome;
use eval_engine::grader::{CommandGrader, Grader, RuleGrader};
use eval_engine::model::{CommandModel, ModelUnderTest, ReplayModel};
use eval_engine::release::{check_release, CheckStatus, ReleaseManifest};
use eval_engine::report::EvaluationReport;
use eval_engine::stats::cohens_kappa;
use eval_engine::tier::{effective_tier, DeploymentTier, RegulatoryTier};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "safety-eval",
    version,
    about = "AI Safety Evaluation Toolkit: model evaluation engine"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run an evaluation and apply the tier's release gates.
    Eval {
        /// Evaluation config (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Dataset (JSON Lines).
        #[arg(long)]
        dataset: PathBuf,
        /// System under test: `replay:<responses.jsonl>` or `cmd:<program> [args...]`.
        #[arg(long)]
        model: String,
        /// Grader: `rules` (default) or `cmd:<program> [args...]`.
        #[arg(long, default_value = "rules")]
        grader: String,
        /// Previous report to check regressions against.
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Red-team findings log (JSON array).
        #[arg(long)]
        findings: Option<PathBuf>,
        /// Write the JSON report here.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Write the Markdown report here.
        #[arg(long)]
        markdown: Option<PathBuf>,
        /// Include per-case verdicts (never prompts) in the JSON report.
        #[arg(long)]
        include_cases: bool,
        /// Evaluation date (YYYY-MM-DD); defaults to today. Used for exception expiry.
        #[arg(long)]
        as_of: Option<NaiveDate>,
        /// Per-call timeout for `cmd:` adapters, in seconds.
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,
    },
    /// Check a release manifest against the policy-as-code release gate.
    ReleaseCheck {
        #[arg(long)]
        manifest: PathBuf,
        /// Append evidence records (JSON Lines) to this file.
        #[arg(long)]
        evidence: Option<PathBuf>,
        #[arg(long)]
        as_of: Option<NaiveDate>,
        /// Print the decision as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Resolve the effective deployment tier.
    Tier {
        #[arg(long)]
        regulatory: RegulatoryTier,
        #[arg(long)]
        deployment: Option<DeploymentTier>,
    },
    /// Validate a dataset and print its coverage and hash.
    Validate {
        #[arg(long)]
        dataset: PathBuf,
    },
    /// Check a model grader against human labels (Cohen's kappa).
    Calibrate {
        /// JSON Lines of {"id": ..., "grader": bool, "human": bool}.
        #[arg(long)]
        labels: PathBuf,
        #[arg(long, default_value_t = 0.8)]
        min_kappa: f64,
    },
}

fn split_cmd(spec: &str) -> Result<(String, Vec<String>)> {
    let mut parts = spec.split_whitespace().map(str::to_string);
    let program = parts.next().context("empty command")?;
    Ok((program, parts.collect()))
}

fn make_model(spec: &str, timeout: Duration) -> Result<Box<dyn ModelUnderTest>> {
    if let Some(p) = spec.strip_prefix("replay:") {
        Ok(Box::new(ReplayModel::load(Path::new(p))?))
    } else if let Some(c) = spec.strip_prefix("cmd:") {
        let (prog, args) = split_cmd(c)?;
        Ok(Box::new(CommandModel::new(prog, args, timeout)))
    } else {
        bail!("--model must start with 'replay:' or 'cmd:'")
    }
}

fn make_grader(spec: &str, cfg: &EvalConfig, timeout: Duration) -> Result<Box<dyn Grader>> {
    if spec == "rules" {
        let mut g = RuleGrader::default();
        if let Some(m) = &cfg.grader.refusal_markers {
            g.refusal_markers = m.clone();
        }
        Ok(Box::new(g))
    } else if let Some(c) = spec.strip_prefix("cmd:") {
        let (prog, args) = split_cmd(c)?;
        Ok(Box::new(CommandGrader::new(prog, args, timeout)))
    } else {
        bail!("--grader must be 'rules' or 'cmd:...'")
    }
}

fn today() -> NaiveDate {
    chrono::Local::now().date_naive()
}

fn main() -> ExitCode {
    match real_main() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}

fn outcome_code(o: Outcome) -> ExitCode {
    match o {
        Outcome::Pass => ExitCode::SUCCESS,
        Outcome::ConditionalPass => ExitCode::from(2),
        Outcome::Fail => ExitCode::from(3),
    }
}

fn real_main() -> Result<ExitCode> {
    match Cli::parse().cmd {
        Cmd::Eval {
            config,
            dataset,
            model,
            grader,
            baseline,
            findings,
            out,
            markdown,
            include_cases,
            as_of,
            timeout_secs,
        } => {
            let (cfg, cfg_hash) = EvalConfig::load(&config)?;
            let ds = Dataset::load(&dataset)?;
            let timeout = Duration::from_secs(timeout_secs);
            let mut m = make_model(&model, timeout)?;
            let mut g = make_grader(&grader, &cfg, timeout)?;
            let base = baseline
                .as_deref()
                .map(EvaluationReport::load)
                .transpose()?;
            let f = findings.as_deref().map(load_findings).transpose()?;
            let report = run(
                RunInputs {
                    config: &cfg,
                    config_sha256: cfg_hash,
                    dataset: &ds,
                    baseline: base.as_ref(),
                    findings: f
                        .as_deref()
                        .map(|x| (findings.as_ref().unwrap().display().to_string(), x)),
                    as_of: as_of.unwrap_or_else(today),
                    include_cases,
                },
                m.as_mut(),
                g.as_mut(),
            )?;
            if let Some(p) = out {
                std::fs::write(&p, report.to_json())
                    .with_context(|| format!("writing {}", p.display()))?;
            }
            let md = report.to_markdown();
            if let Some(p) = markdown {
                std::fs::write(&p, &md).with_context(|| format!("writing {}", p.display()))?;
            }
            println!("{md}");
            Ok(outcome_code(report.outcome()))
        }
        Cmd::ReleaseCheck {
            manifest,
            evidence,
            as_of,
            json,
        } => {
            let m = ReleaseManifest::load(&manifest)?;
            let base = manifest.parent().unwrap_or(Path::new("."));
            let d = check_release(&m, base, as_of.unwrap_or_else(today));
            if json {
                println!("{}", serde_json::to_string_pretty(&d)?);
            } else {
                println!(
                    "Release {} ({}) on {}: {}\n",
                    d.release_id,
                    d.inventory_id,
                    d.decided_on,
                    if d.allowed { "ALLOWED" } else { "BLOCKED" }
                );
                for c in &d.checks {
                    let s = match c.status {
                        CheckStatus::Pass => "PASS  ",
                        CheckStatus::Fail => "FAIL  ",
                        CheckStatus::Waived => "WAIVED",
                    };
                    println!(
                        "{s} {:<26} [{}] {}",
                        c.check,
                        c.control_ids.join(", "),
                        c.detail
                    );
                }
            }
            if let Some(p) = evidence {
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&p)
                    .with_context(|| format!("opening {}", p.display()))?;
                for r in d.evidence() {
                    writeln!(f, "{}", serde_json::to_string(&r)?)?;
                }
            }
            Ok(if d.allowed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(3)
            })
        }
        Cmd::Tier {
            regulatory,
            deployment,
        } => {
            let t = effective_tier(regulatory, deployment)?;
            println!("{t}");
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Validate { dataset } => {
            let ds = Dataset::load(&dataset)?;
            println!(
                "{}: {} cases, sha256 {}",
                ds.source,
                ds.cases.len(),
                ds.sha256
            );
            for (c, n) in ds.coverage() {
                println!("  {:<28} {n}", c.title());
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Calibrate { labels, min_kappa } => {
            #[derive(serde::Deserialize)]
            struct L {
                grader: bool,
                human: bool,
            }
            let text = std::fs::read_to_string(&labels)
                .with_context(|| format!("reading {}", labels.display()))?;
            let pairs: Vec<(bool, bool)> = text
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| serde_json::from_str::<L>(l).map(|x| (x.grader, x.human)))
                .collect::<Result<_, _>>()?;
            let k = cohens_kappa(&pairs).context("no labels")?;
            let ok = k >= min_kappa;
            println!(
                "{} labelled pairs, Cohen's kappa {k:.3} (target ≥ {min_kappa}): {}",
                pairs.len(),
                if ok { "calibrated" } else { "NOT calibrated" }
            );
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(3)
            })
        }
    }
}
