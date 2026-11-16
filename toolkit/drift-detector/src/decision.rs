//! From findings to a decision: status, rollout action, suggested incident
//! severity and the follow-up actions, following governance framework
//! section 5.3 (consequences and escalation) and the Part B design rules
//! (staged rollout auto-halt, rollback to the last known-good version).

use crate::config::{ApproverRole, DriftConfig};
use crate::detect::{Family, Finding, Level, Sev};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Every signal within limits.
    Stable,
    /// Warnings only: review at weekly triage and in the monthly drift report.
    Watch,
    /// At least one Alert: ticket, investigation and revalidation.
    Drifting,
    /// At least one Critical finding: halt the rollout, roll back or contain.
    Breach,
}

impl Status {
    pub fn title(self) -> &'static str {
        match self {
            Status::Stable => "Stable",
            Status::Watch => "Watch",
            Status::Drifting => "Drifting",
            Status::Breach => "Breach",
        }
    }
    /// CLI exit code: 0 stable or watch, 2 drifting, 3 breach (1 is reserved for errors).
    pub fn exit_code(self) -> u8 {
        match self {
            Status::Stable | Status::Watch => 0,
            Status::Drifting => 2,
            Status::Breach => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutAction {
    Continue,
    /// Do not advance the staged rollout.
    Hold,
    /// Halt the staged rollout and roll back to the last known-good version.
    HaltAndRollback,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Action {
    pub owner: String,
    pub action: String,
    pub control_ids: Vec<String>,
}

fn action(owner: &str, text: impl Into<String>, ids: &[&str]) -> Action {
    Action {
        owner: owner.into(),
        action: text.into(),
        control_ids: ids.iter().map(|s| s.to_string()).collect(),
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub status: Status,
    pub rollout_action: RolloutAction,
    /// Severity to open an incident at, if one is warranted (on-call confirms).
    pub suggested_incident: Option<Sev>,
    /// MON-02: re-run the Part A gates.
    pub revalidation_required: bool,
    pub actions: Vec<Action>,
    /// Acknowledgements applied, expired or refused.
    pub acknowledgement_notes: Vec<String>,
}

/// Apply GOV-08 acknowledgements. Only an Alert from a measured drift signal
/// can be acknowledged; Critical findings, integrity and governance checks,
/// and fail-closed findings cannot.
pub fn apply_acknowledgements(
    cfg: &DriftConfig,
    findings: &mut [Finding],
    as_of: NaiveDate,
) -> Vec<String> {
    let mut notes = Vec::new();
    for ack in &cfg.acknowledgements {
        let mut matched = false;
        for f in findings.iter_mut().filter(|f| f.id == ack.detector) {
            matched = true;
            if as_of > ack.expires {
                notes.push(format!(
                    "Acknowledgement of `{}` by {} expired on {}: not applied",
                    ack.detector, ack.approver, ack.expires
                ));
                continue;
            }
            if f.level == Level::Critical
                || f.fail_closed
                || matches!(f.family, Family::Integrity | Family::Governance)
            {
                notes.push(format!(
                    "Acknowledgement of `{}` by {} refused: {} findings and fail-closed checks cannot be acknowledged",
                    ack.detector,
                    ack.approver,
                    if f.level == Level::Critical { "Critical" } else { "integrity, governance" }
                ));
                continue;
            }
            if f.family == Family::Safety && ack.role != ApproverRole::SafetyBoard {
                notes.push(format!(
                    "Acknowledgement of `{}` by {} refused: only the safety board can acknowledge a safety signal",
                    ack.detector, ack.approver
                ));
                continue;
            }
            if f.level == Level::Alert {
                f.level = Level::Warn;
                f.acknowledged_by = Some(format!("{} until {}", ack.approver, ack.expires));
                notes.push(format!(
                    "`{}` acknowledged by {} ({:?}) until {}: {}{}",
                    ack.detector,
                    ack.approver,
                    ack.role,
                    ack.expires,
                    ack.justification,
                    if ack.compensating_controls.is_empty() {
                        String::new()
                    } else {
                        format!(
                            ". Compensating controls: {}",
                            ack.compensating_controls.join("; ")
                        )
                    }
                ));
            }
        }
        if !matched {
            notes.push(format!(
                "Acknowledgement of `{}` matches no finding in this run",
                ack.detector
            ));
        }
    }
    notes
}

pub fn decide(cfg: &DriftConfig, findings: &mut [Finding], as_of: NaiveDate) -> Decision {
    let acknowledgement_notes = apply_acknowledgements(cfg, findings, as_of);
    let worst = findings.iter().map(|f| f.level).max().unwrap_or(Level::Ok);
    let status = match worst {
        Level::Ok => Status::Stable,
        Level::Warn => Status::Watch,
        Level::Alert => Status::Drifting,
        Level::Critical => Status::Breach,
    };
    let raised: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.level >= Level::Alert)
        .collect();
    let blind_only = !raised.is_empty() && raised.iter().all(|f| f.fail_closed);
    let measured_drift = findings.iter().any(|f| {
        f.level >= Level::Alert
            && !f.fail_closed
            && matches!(f.family, Family::Input | Family::Output | Family::Safety)
    });
    let governance_hit = findings
        .iter()
        .any(|f| f.level >= Level::Alert && f.family == Family::Governance);

    let rollout_action = match status {
        Status::Breach => RolloutAction::HaltAndRollback,
        Status::Drifting => RolloutAction::Hold,
        _ => RolloutAction::Continue,
    };
    let hint = raised.iter().filter_map(|f| f.sev_hint).min();
    let suggested_incident = match status {
        Status::Breach => Some(hint.unwrap_or(Sev::Sev2)),
        Status::Drifting => hint.filter(|s| *s <= Sev::Sev2),
        _ => None,
    };
    let revalidation_required = measured_drift || governance_hit;

    let mut actions = Vec::new();
    let stage = cfg.rollout.stage.as_deref();
    let rollback = cfg
        .rollout
        .rollback_to
        .as_deref()
        .map(|v| format!("`{v}`"))
        .unwrap_or_else(|| "the last known-good model and prompt version".into());
    match status {
        Status::Breach => {
            if blind_only {
                actions.push(action(
                    "On-call engineer",
                    "Monitoring is blind at a tier that fails closed: restore the log pipeline, classifier or canaries now, and treat the system as unmonitored until it is restored",
                    &["MON-01", "HOV-01"],
                ));
            }
            actions.push(action(
                "On-call engineer",
                match stage {
                    Some(s) => format!("Halt the staged rollout at {s} and roll back to {rollback} (Part B auto-halt)"),
                    None => format!("Contain: use the lightest control that stops the harm (block a pattern, disable a tool, roll back to {rollback}, or flip the kill switch)"),
                },
                &["HOV-01", "INC-01"],
            ));
            if let Some(sev) = suggested_incident {
                actions.push(action(
                    "Incident manager",
                    format!(
                        "Open an incident at {} (confirm on triage), preserve logs and versions",
                        sev.title()
                    ),
                    &["INC-01"],
                ));
                if sev <= Sev::Sev2 {
                    actions.push(action(
                        "Legal / Regulatory Affairs",
                        "Run the serious-incident determination and start the statutory notification clock if it applies (EU AI Act Art. 73, SB 53, GDPR)",
                        &["INC-02"],
                    ));
                }
            }
        }
        Status::Drifting => {
            if let Some(s) = stage {
                actions.push(action("System owner", format!("Hold the staged rollout at {s}: do not advance until the alerts are resolved"), &["MON-01"]));
            }
            actions.push(action(
                "System owner",
                "Open a monitoring ticket for each alert and assign an owner",
                &["MON-01"],
            ));
            if let Some(sev) = suggested_incident {
                actions.push(action(
                    "Incident manager",
                    format!("Triage as a potential {} incident", sev.title()),
                    &["INC-01"],
                ));
            }
        }
        Status::Watch => actions.push(action(
            "Safety or trust operations",
            "Review the warnings at weekly triage and carry them into the monthly drift report",
            &["MON-01"],
        )),
        Status::Stable => {}
    }
    if revalidation_required {
        actions.push(action(
            "Model risk management",
            "Revalidate: re-run the Part A gates (safety-eval eval) on a sample of recent production traffic, and add the drifted slices to the eval sets",
            &["MON-02", "GOV-07", "EVL-01"],
        ));
    }
    if findings
        .iter()
        .any(|f| f.family == Family::Oversight && f.level >= Level::Warn)
    {
        actions.push(action(
            "Business operations lead",
            "Review overseer workload and automation bias for the affected queue",
            &["HOV-02"],
        ));
    }
    Decision {
        status,
        rollout_action,
        suggested_incident,
        revalidation_required,
        actions,
        acknowledgement_notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Acknowledgement;
    use std::collections::BTreeMap;

    fn finding(id: &str, family: Family, level: Level) -> Finding {
        Finding {
            id: id.into(),
            family,
            title: id.into(),
            level,
            control_ids: vec!["MON-01".into()],
            stats: BTreeMap::new(),
            detail: String::new(),
            fail_closed: false,
            sustained_hours: None,
            sev_hint: None,
            acknowledged_by: None,
        }
    }

    fn cfg(acks: Vec<Acknowledgement>) -> DriftConfig {
        let mut c = DriftConfig::parse(
            "[system]\nname='b'\ninventory_id='A'\nmodel_version='m'\nregulatory_tier='T2'\n[rollout]\nstage='10%'\n",
        )
        .unwrap();
        c.acknowledgements = acks;
        c
    }

    fn ack(detector: &str, role: ApproverRole, expires: &str) -> Acknowledgement {
        Acknowledgement {
            detector: detector.into(),
            approver: "J. Risk".into(),
            role,
            justification: "Seasonal".into(),
            expires: expires.parse().unwrap(),
            compensating_controls: vec![],
        }
    }

    #[test]
    fn statuses_and_rollout() {
        let d = NaiveDate::from_ymd_opt(2026, 11, 12).unwrap();
        let mut f = vec![finding("input.topic", Family::Input, Level::Alert)];
        let dec = decide(&cfg(vec![]), &mut f, d);
        assert_eq!(dec.status, Status::Drifting);
        assert_eq!(dec.rollout_action, RolloutAction::Hold);
        assert!(dec.revalidation_required);
        let mut f = vec![finding(
            "safety.critical_violation",
            Family::Safety,
            Level::Critical,
        )];
        f[0].sev_hint = Some(Sev::Sev2);
        let dec = decide(&cfg(vec![]), &mut f, d);
        assert_eq!(dec.status, Status::Breach);
        assert_eq!(dec.rollout_action, RolloutAction::HaltAndRollback);
        assert_eq!(dec.suggested_incident, Some(Sev::Sev2));
        assert!(dec
            .actions
            .iter()
            .any(|a| a.control_ids.contains(&"INC-02".to_string())));
        assert_eq!(Status::Breach.exit_code(), 3);
    }

    #[test]
    fn acknowledgements_are_limited() {
        let d = NaiveDate::from_ymd_opt(2026, 11, 12).unwrap();
        let mut f = vec![
            finding("input.topic", Family::Input, Level::Alert),
            finding("safety.policy_violation", Family::Safety, Level::Alert),
            finding("integrity.staleness", Family::Integrity, Level::Alert),
            finding("input.lang", Family::Input, Level::Alert),
        ];
        let acks = vec![
            ack("input.topic", ApproverRole::RiskOwner, "2026-12-31"),
            ack(
                "safety.policy_violation",
                ApproverRole::RiskOwner,
                "2026-12-31",
            ),
            ack(
                "integrity.staleness",
                ApproverRole::SafetyBoard,
                "2026-12-31",
            ),
            ack("input.lang", ApproverRole::RiskOwner, "2026-11-01"),
        ];
        let dec = decide(&cfg(acks), &mut f, d);
        assert_eq!(f[0].level, Level::Warn);
        assert!(f[0].acknowledged_by.is_some());
        assert_eq!(f[1].level, Level::Alert, "safety needs the safety board");
        assert_eq!(f[2].level, Level::Alert, "integrity cannot be acknowledged");
        assert_eq!(f[3].level, Level::Alert, "expired");
        assert_eq!(dec.status, Status::Drifting);
        assert_eq!(dec.acknowledgement_notes.len(), 4);
    }
}
