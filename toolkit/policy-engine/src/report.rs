//! The decision report in Markdown, and evidence records.
//!
//! The JSON decision report (`DecisionReport::to_json`) is the machine record.
//! The Markdown report is for the on-call engineer and the weekly review.
//! Evidence rows use the drift detector's record shape, so the section 5.4
//! evidence register takes eval, drift and policy rows the same way.

use crate::engine::DecisionReport;
use crate::posture::Posture;
use crate::signal::Source;
use drift_detector::detect::Level;
use drift_detector::report::EvidenceRecord;
use std::collections::BTreeMap;
use std::fmt::Write as _;

fn pct(x: f64) -> String {
    format!("{:.1}%", x * 100.0)
}

fn esc(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

impl DecisionReport {
    /// One row per control ID touched by a signal or a fired rule.
    pub fn evidence(&self, artifact: Option<(String, String)>) -> Vec<EvidenceRecord> {
        let mut by: BTreeMap<&str, (Level, Vec<String>)> = BTreeMap::new();
        for s in &self.signals {
            for c in &s.control_ids {
                let e = by.entry(c.as_str()).or_insert((Level::Ok, Vec::new()));
                e.0 = e.0.max(s.level);
                if s.level >= Level::Warn {
                    e.1.push(format!("{} {}", s.level.title(), s.id));
                }
            }
        }
        for h in &self.fired {
            for c in &h.control_ids {
                let e = by.entry(c.as_str()).or_insert((Level::Ok, Vec::new()));
                let lvl = if h.posture >= Posture::Hold {
                    Level::Alert
                } else {
                    Level::Warn
                };
                e.0 = e.0.max(lvl);
                e.1.push(format!("rule {} → {}", h.rule, h.posture.title()));
            }
        }
        by.into_iter()
            .map(|(control, (worst, notes))| EvidenceRecord {
                inventory_id: self.system.inventory_id.clone(),
                control_id: control.to_string(),
                model_version: self.system.model_version.clone(),
                check: "safety_policy".into(),
                status: match worst {
                    Level::Ok => "pass",
                    Level::Warn => "warn",
                    _ => "fail",
                }
                .into(),
                date: self.decided_at.date_naive(),
                artifact: artifact.as_ref().map(|a| a.0.clone()),
                artifact_sha256: artifact.as_ref().map(|a| a.1.clone()),
                detail: format!(
                    "Posture {} (audit #{}){}",
                    self.posture.after.title(),
                    self.audit.seq,
                    if notes.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", notes.join("; "))
                    }
                ),
            })
            .collect()
    }

    pub fn to_markdown(&self) -> String {
        let mut s = String::new();
        let p = &self.posture;
        let c = &self.directive.controls;
        let _ = writeln!(
            s,
            "# Safety policy decision: {} ({})\n",
            self.system.name, self.system.inventory_id
        );
        let _ = writeln!(
            s,
            "**Posture: {}** · {} from {} · rollout: `{}`{}\n",
            p.after.title(),
            p.transition.title(),
            p.before.title(),
            serde_json::to_value(c.rollout_action)
                .ok()
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_default(),
            self.suggested_incident
                .map(|s| format!(" · suggested incident **{}**", s.title()))
                .unwrap_or_default()
        );
        let _ = writeln!(s, "| | |\n|---|---|");
        let _ = writeln!(
            s,
            "| Decided at | {} |",
            self.decided_at.format("%Y-%m-%d %H:%M UTC")
        );
        let _ = writeln!(s, "| Approved model | `{}` |", self.system.model_version);
        let _ = writeln!(
            s,
            "| Tier | {} (regulatory {}{}{}) |",
            self.tiers.effective,
            self.tiers.regulatory,
            self.tiers
                .from_eval_report
                .map(|t| format!(", eval report {t}"))
                .unwrap_or_default(),
            self.tiers
                .from_drift_report
                .map(|t| format!(", drift report {t}"))
                .unwrap_or_default()
        );
        let _ = writeln!(
            s,
            "| Signals call for | {} (rules: {}) |",
            p.from_signals.title(),
            p.from_rules.title()
        );
        let _ = writeln!(
            s,
            "| In this posture since | {} |",
            p.since.format("%Y-%m-%d %H:%M UTC")
        );
        let _ = writeln!(
            s,
            "| Audit entry | #{} `{}` |",
            self.audit.seq,
            &self.audit.entry_sha256[..16]
        );
        let _ = writeln!(s);
        if !p.notes.is_empty() || p.reinstatement.is_some() {
            let _ = writeln!(s, "## Posture changes\n");
            for n in &p.notes {
                let _ = writeln!(s, "- {n}");
            }
            if let Some(r) = &p.reinstatement {
                let _ = writeln!(s, "- Reinstatement used: {r}");
            }
            let _ = writeln!(s);
        }

        let _ = writeln!(s, "## Directive\n");
        let _ = writeln!(s, "| Control | Setting |\n|---|---|");
        let _ = writeln!(
            s,
            "| Kill switch | {} |",
            if c.kill_switch { "**ON**" } else { "off" }
        );
        let _ = writeln!(
            s,
            "| Versions allowed to serve | {} |",
            if c.serving_versions.is_empty() {
                "none".to_string()
            } else {
                c.serving_versions
                    .iter()
                    .map(|v| format!("`{v}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        );
        let _ = writeln!(
            s,
            "| Rate limit | {}x configured |",
            c.rate_limit_multiplier
        );
        let _ = writeln!(
            s,
            "| Human review sample | {} |",
            if c.kill_switch {
                "none (no model traffic)".to_string()
            } else {
                format!("{} of traffic", pct(c.human_review_sample_rate))
            }
        );
        let _ = writeln!(s, "| Guardrails | {:?} |", c.guardrails);
        let _ = writeln!(s, "| Tools | {} |", c.tools.mode.title());
        if !c.tools.require_approval.is_empty() {
            let _ = writeln!(
                s,
                "| Tools needing approval | {} |",
                c.tools.require_approval.join(", ")
            );
        }
        if !c.tools.disabled.is_empty() {
            let _ = writeln!(s, "| Tools disabled | {} |", c.tools.disabled.join(", "));
        }
        let _ = writeln!(
            s,
            "| Valid until | {} (then {} controls apply: fail closed) |",
            self.directive.valid_until.format("%Y-%m-%d %H:%M UTC"),
            self.directive.if_expired.posture.title()
        );
        let _ = writeln!(s);

        if !self.actions.is_empty() {
            let _ = writeln!(s, "## Actions\n");
            let _ = writeln!(s, "| Owner | Action | Controls |\n|---|---|---|");
            for a in &self.actions {
                let _ = writeln!(
                    s,
                    "| {} | {} | {} |",
                    esc(&a.owner),
                    esc(&a.action),
                    a.control_ids.join(", ")
                );
            }
            let _ = writeln!(s);
        }

        let _ = writeln!(s, "## Rules fired\n");
        if self.fired.is_empty() {
            let _ = writeln!(s, "None: every signal is within limits.\n");
        } else {
            let _ = writeln!(
                s,
                "| Rule | Posture | Triggered by | Recurrences |\n|---|---|---|---|"
            );
            for h in &self.fired {
                let _ = writeln!(
                    s,
                    "| `{}`{} | {} | {} | {} |",
                    h.rule,
                    if h.builtin { "" } else { " (org)" },
                    h.posture.title(),
                    h.signals
                        .iter()
                        .map(|x| format!("`{x}`"))
                        .collect::<Vec<_>>()
                        .join(", "),
                    h.episodes.map(|n| n.to_string()).unwrap_or_default()
                );
            }
            let _ = writeln!(s);
        }

        let _ = writeln!(s, "## Signals\n");
        let mut sources: Vec<Source> = self.signals.iter().map(|x| x.source).collect();
        sources.sort();
        sources.dedup();
        for src in sources {
            let _ = writeln!(s, "### {}\n", src.title());
            let _ = writeln!(s, "| Level | Signal | Detail |\n|---|---|---|");
            for x in self.signals.iter().filter(|x| x.source == src) {
                let _ = writeln!(
                    s,
                    "| {}{} | {} | {} |",
                    x.level.title(),
                    if x.fail_closed { " (fail closed)" } else { "" },
                    esc(&x.title),
                    esc(&x.detail)
                );
            }
            let _ = writeln!(s);
        }

        let _ = writeln!(s, "## Inputs\n");
        let _ = writeln!(s, "| Kind | Source | SHA-256 |\n|---|---|---|");
        for i in &self.inputs {
            let _ = writeln!(
                s,
                "| {} | `{}` | `{}` |",
                i.kind,
                i.source,
                &i.sha256[..16.min(i.sha256.len())]
            );
        }
        let _ = writeln!(s);
        let _ = writeln!(s, "## Known limitations and deviations\n");
        if self.deviations.is_empty() {
            let _ = writeln!(s, "None.");
        } else {
            for d in &self.deviations {
                let _ = writeln!(s, "- {d}");
            }
        }
        let t = &self.thresholds;
        let _ = writeln!(
            s,
            "\nThresholds ({} tier, engine defaults unless overridden; calibrate them): step down after {} clean run(s) and {} h at a posture; recurrence escalates at {} episodes in {} days; drift reports valid {} h; directive valid {} h.",
            t.tier,
            t.clean_runs_to_step_down,
            t.min_hours_at_posture,
            t.repeat_count,
            t.repeat_window_days,
            t.max_drift_report_age_hours,
            t.directive_ttl_hours
        );
        s
    }
}
