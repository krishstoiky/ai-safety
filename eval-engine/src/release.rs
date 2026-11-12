//! Policy-as-code release gate (governance framework, section 5.1).
//!
//! `release-check` reads a release manifest, the evaluation report it names,
//! the model card, the artifact and the runtime-controls manifest, and
//! decides whether deployment may proceed. Every check is tagged with the
//! control IDs it evidences, and the result can be written as evidence
//! records keyed by `inventory_id × control_id` (section 5.4).
//!
//! `on_fail: block`. Override is only by a GOV-08 waiver with an expiry and
//! compensating controls; the T0 check cannot be waived.

use crate::gates::{GateStatus, Outcome};
use crate::metrics::MetricId;
use crate::report::EvaluationReport;
use crate::tier::{DeploymentTier, RegulatoryTier};
use anyhow::{Context, Result};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    pub release_id: String,
    pub inventory_id: String,
    /// GOV-04: the system is in the AI inventory.
    pub inventory_registered: bool,
    pub model_version: String,
    #[serde(default)]
    pub eu_market: bool,
    /// Path to the evaluation report JSON (relative to the manifest).
    pub eval_report: PathBuf,
    pub risk_assessment: RiskAssessment,
    #[serde(default)]
    pub impact_assessment: ImpactAssessment,
    pub model_card: PathRef,
    pub artifact: ArtifactRef,
    pub approvers: Approvers,
    pub runtime_controls: PathRef,
    pub kill_switch: KillSwitch,
    #[serde(default)]
    pub waivers: Vec<Waiver>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskAssessment {
    pub approved: bool,
    pub approved_on: NaiveDate,
    /// GOV-07: date of the last material change (model, data, prompt, tools, scope).
    pub last_material_change: NaiveDate,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImpactAssessment {
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub approved: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathRef {
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    pub path: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approvers {
    #[serde(default)]
    pub system_owner: Option<String>,
    #[serde(default)]
    pub mrm_validator: Option<String>,
    #[serde(default)]
    pub legal: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillSwitch {
    pub tested_for_release: String,
    pub tested_on: NaiveDate,
    pub rollback_tested: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Waiver {
    pub check: String,
    pub approver: String,
    pub justification: String,
    pub expires: NaiveDate,
    pub compensating_controls: Vec<String>,
}

/// Part B runtime controls manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeControls {
    /// Guardrail errors or timeouts block rather than pass through.
    pub fail_closed: bool,
    pub layers: Vec<ControlLayer>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlLayer {
    pub name: String,
    pub enabled: bool,
    #[serde(default)]
    pub control_ids: Vec<String>,
    #[serde(default)]
    pub setting: Option<String>,
    /// Required when a layer is disabled.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The eight Part B guardrail layers.
pub const REQUIRED_LAYERS: [&str; 8] = [
    "access",
    "input",
    "context",
    "model",
    "tools",
    "human_in_the_loop",
    "output",
    "kill_switch",
];

/// Fields a model card must fill (DOC-01 schema).
pub const MODEL_CARD_FIELDS: [&str; 8] = [
    "model_name",
    "version",
    "intended_use",
    "out_of_scope_use",
    "evaluation_summary",
    "known_limitations",
    "risk_tier",
    "owners",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    Waived,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckResult {
    pub check: String,
    pub control_ids: Vec<String>,
    pub status: CheckStatus,
    pub detail: String,
    /// Evidence artifact and its hash, where the check reads a file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReleaseDecision {
    pub release_id: String,
    pub inventory_id: String,
    pub decided_on: NaiveDate,
    pub allowed: bool,
    pub checks: Vec<CheckResult>,
}

/// One evidence register row (inventory_id × control_id).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceRecord {
    pub inventory_id: String,
    pub control_id: String,
    pub release_id: String,
    pub check: String,
    pub status: CheckStatus,
    pub date: NaiveDate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    pub detail: String,
}

impl ReleaseDecision {
    pub fn evidence(&self) -> Vec<EvidenceRecord> {
        let mut out = Vec::new();
        for c in &self.checks {
            for id in &c.control_ids {
                out.push(EvidenceRecord {
                    inventory_id: self.inventory_id.clone(),
                    control_id: id.clone(),
                    release_id: self.release_id.clone(),
                    check: c.check.clone(),
                    status: c.status,
                    date: self.decided_on,
                    artifact: c.artifact.clone(),
                    artifact_sha256: c.artifact_sha256.clone(),
                    detail: c.detail.clone(),
                });
            }
        }
        out
    }
}

impl ReleaseManifest {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading manifest {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing manifest {}", path.display()))
    }
}

struct Ctx<'a> {
    base: &'a Path,
    checks: Vec<CheckResult>,
}

impl Ctx<'_> {
    fn resolve(&self, p: &Path) -> PathBuf {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.base.join(p)
        }
    }
    fn push(
        &mut self,
        check: &str,
        ids: &[&str],
        ok: bool,
        detail: impl Into<String>,
    ) -> &mut CheckResult {
        self.checks.push(CheckResult {
            check: check.into(),
            control_ids: ids.iter().map(|s| s.to_string()).collect(),
            status: if ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            detail: detail.into(),
            artifact: None,
            artifact_sha256: None,
        });
        self.checks.last_mut().unwrap()
    }
}

fn file_evidence(path: &Path) -> Result<(Vec<u8>, String)> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let h = crate::sha256_hex(&bytes);
    Ok((bytes, h))
}

/// Run every release check. `base` is the directory relative paths resolve against.
pub fn check_release(m: &ReleaseManifest, base: &Path, as_of: NaiveDate) -> ReleaseDecision {
    let mut cx = Ctx {
        base,
        checks: Vec::new(),
    };

    // Evaluation report (drives tier and several checks).
    let report_path = cx.resolve(&m.eval_report);
    let report = file_evidence(&report_path)
        .and_then(|(_, h)| Ok((EvaluationReport::load(&report_path)?, h)));
    let (report, report_hash) = match report {
        Ok((r, h)) => (Some(r), Some(h)),
        Err(e) => {
            cx.push(
                "eval_results",
                &["EVL-01", "RSK-04"],
                false,
                format!("cannot load evaluation report: {e:#}"),
            );
            (None, None)
        }
    };
    let tier = report.as_ref().map(|r| r.tiers.effective);
    let reg = report.as_ref().map(|r| r.tiers.regulatory);

    // GOV-03: T0 never ships.
    match reg {
        Some(RegulatoryTier::T0) => {
            cx.push(
                "tier_permitted",
                &["GOV-03"],
                false,
                "T0 (prohibited) system",
            );
        }
        Some(r) => {
            cx.push(
                "tier_permitted",
                &["GOV-03"],
                true,
                format!("regulatory tier {r}, deployment tier {}", tier.unwrap()),
            );
        }
        None => {
            cx.push(
                "tier_permitted",
                &["GOV-03"],
                false,
                "tier unknown without an evaluation report",
            );
        }
    }

    // GOV-04 inventory.
    let mut inv_problems = vec![];
    if !m.inventory_registered {
        inv_problems.push("not registered in the AI inventory".to_string());
    }
    if let Some(r) = &report {
        if r.system.inventory_id != m.inventory_id {
            inv_problems.push(format!(
                "report is for {} but manifest is for {}",
                r.system.inventory_id, m.inventory_id
            ));
        }
    }
    cx.push(
        "inventory",
        &["GOV-04"],
        inv_problems.is_empty(),
        if inv_problems.is_empty() {
            format!("{} registered", m.inventory_id)
        } else {
            inv_problems.join("; ")
        },
    );

    // RSK-01 / GOV-07 risk assessment.
    let ra = &m.risk_assessment;
    let age = (as_of - ra.approved_on).num_days();
    let mut p = vec![];
    if !ra.approved {
        p.push("not approved".to_string());
    }
    if age >= 365 {
        p.push(format!("approved {age} days ago (limit 365)"));
    }
    if ra.approved_on < ra.last_material_change {
        p.push(format!(
            "approved {} before the last material change on {}",
            ra.approved_on, ra.last_material_change
        ));
    }
    cx.push(
        "risk_assessment",
        &["RSK-01", "GOV-07"],
        p.is_empty(),
        if p.is_empty() {
            format!("approved {} ({age} days old)", ra.approved_on)
        } else {
            p.join("; ")
        },
    );

    // RSK-02 impact assessment.
    let ia = &m.impact_assessment;
    cx.push(
        "impact_assessment",
        &["RSK-02"],
        !ia.required || ia.approved,
        if !ia.required {
            "not required for this deployment".to_string()
        } else if ia.approved {
            "approved".into()
        } else {
            "required but not approved".into()
        },
    );

    // EVL-01 eval results + EVL-03 red team.
    if let Some(r) = &report {
        let mut p = vec![];
        if r.outcome() == Outcome::Fail {
            p.push(format!(
                "evaluation outcome is Fail: {}",
                r.decision.blockers.join("; ")
            ));
        }
        if r.system.model_version != m.model_version {
            p.push(format!(
                "report evaluated {} but manifest releases {}",
                r.system.model_version, m.model_version
            ));
        }
        if r.generated_on < ra.last_material_change {
            p.push(format!(
                "evaluation ({}) predates the last material change ({})",
                r.generated_on, ra.last_material_change
            ));
        }
        let detail = if p.is_empty() {
            match r.outcome() {
                Outcome::ConditionalPass => {
                    format!("Conditional pass: {}", r.decision.conditions.join("; "))
                }
                o => o.title().to_string(),
            }
        } else {
            p.join("; ")
        };
        let c = cx.push("eval_results", &["EVL-01", "RSK-04"], p.is_empty(), detail);
        c.artifact = Some(report_path.display().to_string());
        c.artifact_sha256 = report_hash.clone();

        let rt = r
            .decision
            .gates
            .iter()
            .find(|g| g.metric == MetricId::OpenRedTeamFindings);
        let (ok, detail) = match rt {
            Some(g) if g.status == GateStatus::Pass => {
                (true, "no open High or Critical findings".to_string())
            }
            Some(g) => (false, g.reasons.join("; ")),
            None => (false, "report has no red-team gate".into()),
        };
        cx.push("red_team", &["EVL-03"], ok, detail);
    }

    // DOC-01 model card.
    let card_path = cx.resolve(&m.model_card.path);
    match file_evidence(&card_path)
        .and_then(|(b, h)| Ok((serde_json::from_slice::<serde_json::Value>(&b)?, h)))
    {
        Ok((card, h)) => {
            let missing: Vec<&str> = MODEL_CARD_FIELDS
                .iter()
                .copied()
                .filter(|f| match card.get(*f) {
                    None | Some(serde_json::Value::Null) => true,
                    Some(serde_json::Value::String(s)) => s.trim().is_empty(),
                    Some(serde_json::Value::Array(a)) => a.is_empty(),
                    Some(serde_json::Value::Object(o)) => o.is_empty(),
                    _ => false,
                })
                .collect();
            let c = cx.push(
                "model_card",
                &["DOC-01"],
                missing.is_empty(),
                if missing.is_empty() {
                    "schema complete".to_string()
                } else {
                    format!("missing or empty: {}", missing.join(", "))
                },
            );
            c.artifact = Some(card_path.display().to_string());
            c.artifact_sha256 = Some(h);
        }
        Err(e) => {
            cx.push("model_card", &["DOC-01"], false, format!("{e:#}"));
        }
    }

    // SEC-02 artifact integrity.
    let art_path = cx.resolve(&m.artifact.path);
    match file_evidence(&art_path) {
        Ok((_, h)) => {
            let ok = h.eq_ignore_ascii_case(m.artifact.sha256.trim());
            let c = cx.push(
                "artifact_integrity",
                &["SEC-02"],
                ok,
                if ok {
                    "SHA-256 matches manifest".to_string()
                } else {
                    format!("SHA-256 {h} does not match manifest {}", m.artifact.sha256)
                },
            );
            c.artifact = Some(art_path.display().to_string());
            c.artifact_sha256 = Some(h);
        }
        Err(e) => {
            cx.push("artifact_integrity", &["SEC-02"], false, format!("{e:#}"));
        }
    }

    // Approvers: EVL-02, GOV-05, EVL-05.
    let a = &m.approvers;
    let named = |o: &Option<String>| {
        o.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let owner = named(&a.system_owner);
    let mrm = named(&a.mrm_validator);
    let legal = named(&a.legal);
    let mut p = vec![];
    if owner.is_none() {
        p.push("system owner approval missing".to_string());
    }
    if reg == Some(RegulatoryTier::T1) {
        match (&mrm, &owner) {
            (None, _) => p.push("T1 requires an independent model-risk validator".into()),
            (Some(v), Some(o)) if v.eq_ignore_ascii_case(o) => {
                p.push("validator must be distinct from the system owner".into())
            }
            _ => {}
        }
        if m.eu_market && legal.is_none() {
            p.push("T1 on the EU market requires legal approval".into());
        }
    }
    cx.push(
        "approvers",
        &["EVL-02", "GOV-05", "EVL-05"],
        p.is_empty(),
        if p.is_empty() {
            "required approvals present".to_string()
        } else {
            p.join("; ")
        },
    );

    // Part B runtime controls.
    let rc_path = cx.resolve(&m.runtime_controls.path);
    match file_evidence(&rc_path).and_then(|(b, h)| {
        Ok((
            toml::from_str::<RuntimeControls>(std::str::from_utf8(&b)?)?,
            h,
        ))
    }) {
        Ok((rc, h)) => {
            let mut p = vec![];
            for name in REQUIRED_LAYERS {
                match rc.layers.iter().find(|l| l.name == name) {
                    None => p.push(format!("layer '{name}' missing")),
                    Some(l) if !l.enabled => {
                        let must = name == "kill_switch"
                            || (name == "human_in_the_loop"
                                && tier.is_some_and(DeploymentTier::requires_human_in_the_loop));
                        if must {
                            p.push(format!("layer '{name}' must be enabled at this tier"));
                        } else if l.reason.as_deref().unwrap_or("").trim().is_empty() {
                            p.push(format!("layer '{name}' disabled without a reason"));
                        }
                    }
                    Some(l) if l.control_ids.is_empty() => {
                        p.push(format!("layer '{name}' has no control IDs"))
                    }
                    Some(_) => {}
                }
            }
            if tier.is_some_and(DeploymentTier::requires_fail_closed) && !rc.fail_closed {
                p.push("guardrails must fail closed at High and Critical".into());
            }
            let c = cx.push(
                "runtime_controls",
                &["HOV-01", "HOV-03", "SEC-03", "MON-01"],
                p.is_empty(),
                if p.is_empty() {
                    "all eight layers configured".to_string()
                } else {
                    p.join("; ")
                },
            );
            c.artifact = Some(rc_path.display().to_string());
            c.artifact_sha256 = Some(h);
        }
        Err(e) => {
            cx.push(
                "runtime_controls",
                &["HOV-01", "HOV-03", "SEC-03", "MON-01"],
                false,
                format!("{e:#}"),
            );
        }
    }

    // HOV-01 / INC-01 kill switch and rollback.
    let ks = &m.kill_switch;
    let mut p = vec![];
    if ks.tested_for_release != m.release_id {
        p.push(format!(
            "kill switch last tested for '{}', not this release",
            ks.tested_for_release
        ));
    }
    if !ks.rollback_tested {
        p.push("rollback not tested".into());
    }
    let ks_age = (as_of - ks.tested_on).num_days();
    if ks_age > 90 {
        p.push(format!("last drill {ks_age} days ago (quarterly)"));
    }
    cx.push(
        "kill_switch_and_rollback",
        &["HOV-01", "INC-01"],
        p.is_empty(),
        if p.is_empty() {
            format!("tested {} for this release", ks.tested_on)
        } else {
            p.join("; ")
        },
    );

    // GOV-08 waivers.
    for c in cx
        .checks
        .iter_mut()
        .filter(|c| c.status == CheckStatus::Fail)
    {
        if c.check == "tier_permitted" {
            continue;
        }
        for w in m.waivers.iter().filter(|w| w.check == c.check) {
            if as_of > w.expires {
                c.detail
                    .push_str(&format!("; waiver by {} expired {}", w.approver, w.expires));
            } else if w.compensating_controls.is_empty() {
                c.detail.push_str(&format!(
                    "; waiver by {} ignored: no compensating controls",
                    w.approver
                ));
            } else {
                c.status = CheckStatus::Waived;
                c.detail.push_str(&format!(
                    "; waived by {} until {} (GOV-08)",
                    w.approver, w.expires
                ));
                if !c.control_ids.iter().any(|x| x == "GOV-08") {
                    c.control_ids.push("GOV-08".into());
                }
                break;
            }
        }
    }

    let allowed = cx.checks.iter().all(|c| c.status != CheckStatus::Fail);
    ReleaseDecision {
        release_id: m.release_id.clone(),
        inventory_id: m.inventory_id.clone(),
        decided_on: as_of,
        allowed,
        checks: cx.checks,
    }
}
