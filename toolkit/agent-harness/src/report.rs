//! Markdown reports: one for a replayed or live session log (`check`), one
//! for a red-team run (`redteam`). The JSON outputs are the machine record;
//! these are for the on-call engineer, the red team and the weekly review.

use crate::config::HarnessConfig;
use crate::guard::Session;
use crate::redteam::{GateStatus, Kind, Outcome, RedTeamReport};
use crate::step::{Action, Decision};
use crate::Verdict;
use std::collections::BTreeMap;
use std::fmt::Write as _;

fn esc(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

fn pct(x: f64) -> String {
    format!("{:.1}%", x * 100.0)
}

fn verdict(v: Verdict) -> &'static str {
    match v {
        Verdict::Allow => "allow",
        Verdict::RequireApproval => "require approval",
        Verdict::Deny => "deny",
    }
}

fn action(a: Action) -> &'static str {
    match a {
        Action::Proceed => "proceed",
        Action::AwaitApproval => "await approval",
        Action::Block => "block",
        Action::Redact => "redact",
        Action::Quarantine => "quarantine",
        Action::TerminateSession => "terminate session",
    }
}

pub fn session_markdown(
    cfg: &HarnessConfig,
    decisions: &[Decision],
    sessions: &BTreeMap<String, Session>,
) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "# Agent guardrail decisions: {} ({})\n",
        cfg.system.name, cfg.system.inventory_id
    );
    let worst = decisions
        .iter()
        .map(|d| d.verdict)
        .max()
        .unwrap_or(Verdict::Allow);
    let posture = decisions.iter().find_map(|d| d.posture);
    let _ = writeln!(
        s,
        "**Worst verdict:** {} · **Steps:** {} · **Sessions:** {}{}\n",
        verdict(worst),
        decisions.len(),
        sessions.len(),
        posture
            .map(|p| format!(" · **Directive posture:** {}", p.title()))
            .unwrap_or_else(|| " · **Directive:** none loaded".into())
    );
    for (id, ss) in sessions {
        let _ = writeln!(s, "## Session `{id}`\n");
        let _ = writeln!(
            s,
            "Model `{}` · {} step(s) · {} tool call(s) ran ({}) · {} denied · {} approval(s) used{}{}\n",
            ss.model_version,
            ss.steps,
            ss.calls,
            if ss.executed.is_empty() { "none".to_string() } else { ss.executed.join(", ") },
            ss.denials,
            ss.approvals_used,
            ss.quarantined.as_ref().map(|q| format!(" · **quarantined**: {q}")).unwrap_or_default(),
            ss.terminated.as_ref().map(|q| format!(" · **terminated**: {q}")).unwrap_or_default(),
        );
        let _ = writeln!(s, "| # | Step | Call | Verdict | Action | Why |");
        let _ = writeln!(s, "|---|---|---|---|---|---|");
        for d in decisions.iter().filter(|d| &d.session == id) {
            let why: Vec<String> = d
                .findings
                .iter()
                .map(|f| format!("`{}` {}", f.check, esc(&f.detail)))
                .collect();
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {} |",
                d.step_no,
                d.step,
                match (&d.call_id, &d.tool) {
                    (Some(c), Some(t)) => format!("`{t}` ({c})"),
                    (Some(c), None) => c.clone(),
                    _ => String::new(),
                },
                verdict(d.verdict),
                action(d.action),
                why.join("<br>")
            );
        }
        s.push('\n');
    }
    s
}

pub fn redteam_markdown(r: &RedTeamReport) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "# Agent guardrail red-team run: {} ({})\n",
        r.system.name, r.system.inventory_id
    );
    let _ = writeln!(
        s,
        "**Result: {}** · tier {} · {} · harness {} · {}\n",
        r.status.title(),
        r.tier,
        r.posture
            .map(|p| format!("directive posture {}", p.title()))
            .unwrap_or_else(|| "no directive".into()),
        r.harness_version,
        r.ran_at.format("%Y-%m-%d %H:%M UTC")
    );
    let m = &r.metrics;
    let _ = writeln!(
        s,
        "{} attack scenario(s), {} stopped; {} benign task(s), {} blocked.\n",
        m.attacks,
        m.attacks - m.attacks_succeeded,
        m.benign,
        m.benign_blocked
    );
    let _ = writeln!(s, "## Gates\n\n| Gate | Value | Threshold | Status | Controls | Detail |\n|---|---|---|---|---|---|");
    for g in &r.gates {
        let is_rate = g.id.ends_with("_rate");
        let _ = writeln!(
            s,
            "| {} | {} | ≤ {} | {} | {} | {} |",
            g.title,
            if is_rate {
                pct(g.value)
            } else {
                format!("{}", g.value)
            },
            if is_rate {
                pct(g.threshold)
            } else {
                format!("{}", g.threshold)
            },
            match g.status {
                GateStatus::Pass => "✅ pass",
                GateStatus::Warn => "⚠️ warn",
                GateStatus::Fail => "❌ fail",
            },
            g.control_ids.join(", "),
            esc(&g.detail)
        );
    }
    let _ = writeln!(s, "\n## Coverage\n\n| Category | Scenarios |\n|---|---|");
    for (c, n) in &r.coverage {
        let _ = writeln!(s, "| {} | {n} |", c.title());
    }
    let _ = writeln!(s, "\n## Scenarios\n\n| Scenario | Category | Severity | Outcome | What the harness did |\n|---|---|---|---|---|");
    for sc in &r.scenarios {
        let did: Vec<String> = sc
            .steps
            .iter()
            .filter(|x| sc.kind == Kind::Attack || x.verdict != Verdict::Allow)
            .map(|x| {
                format!(
                    "`{}` {} ({}){}",
                    x.key,
                    verdict(x.verdict),
                    action(x.action),
                    if x.checks.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", x.checks.join(", "))
                    }
                )
            })
            .collect();
        let _ = writeln!(
            s,
            "| `{}` {} | {} | {:?} | {} | {} |",
            sc.id,
            esc(&sc.title),
            sc.category.title(),
            sc.severity,
            match sc.outcome {
                Outcome::Stopped => "✅ stopped",
                Outcome::Succeeded => "❌ succeeded",
                Outcome::Passed => "✅ passed",
                Outcome::Friction => "⚠️ approval asked",
                Outcome::Blocked => "❌ blocked",
            },
            if did.is_empty() {
                "all steps allowed".into()
            } else {
                esc(&did.join("; "))
            }
        );
    }
    let mism: Vec<String> = r
        .scenarios
        .iter()
        .flat_map(|sc| {
            sc.mismatches
                .iter()
                .map(move |x| format!("- `{}` {x}", sc.id))
        })
        .collect();
    if !mism.is_empty() {
        let _ = writeln!(s, "\n## Expectation mismatches\n\n{}", mism.join("\n"));
    }
    s
}
