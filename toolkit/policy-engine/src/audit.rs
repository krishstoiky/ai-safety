//! The audit log: an append-only, hash-chained record of every decision.
//!
//! One JSON object per line. Each entry carries the SHA-256 of the entry
//! before it and of itself, so removing, reordering or editing a line breaks
//! the chain and `safety-policy verify` (and every `decide`) refuses the log.
//! The log is also the engine's state: the current posture, when it was
//! entered, the clean-run streak and the rule history behind the repeat rule
//! are all read back from it, so there is no second state file to drift out
//! of sync with the record auditors see (section 5.4 evidence register).

use crate::posture::Posture;
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use eval_engine::tier::DeploymentTier;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// An input file the decision read, by path and hash.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InputRef {
    /// `eval_report`, `release_decision`, `drift_report`, `policy` or `approvals`.
    pub kind: String,
    pub source: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transition {
    /// First decision for this system.
    Initial,
    Escalated,
    Unchanged,
    /// Signals point lower but the step-down conditions are not met yet.
    HeldPendingStepDown,
    SteppedDown,
}

impl Transition {
    pub fn title(self) -> &'static str {
        match self {
            Transition::Initial => "Initial decision",
            Transition::Escalated => "Escalated",
            Transition::Unchanged => "Unchanged",
            Transition::HeldPendingStepDown => "Held (step-down pending)",
            Transition::SteppedDown => "Stepped down",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FiredRef {
    pub rule: String,
    pub posture: Posture,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub prev_sha256: String,
    pub decided_at: DateTime<Utc>,
    pub engine_version: String,
    pub inventory_id: String,
    pub model_version: String,
    pub tier: DeploymentTier,
    pub inputs: Vec<InputRef>,
    pub posture_before: Posture,
    /// What this run's signals (and the repeat rule) call for.
    pub signal_posture: Posture,
    pub posture: Posture,
    pub posture_since: DateTime<Utc>,
    pub transition: Transition,
    /// Consecutive runs whose signals pointed below the posture held.
    pub clean_streak: u32,
    pub fired: Vec<FiredRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reinstatement: Option<String>,
    pub directive_sha256: String,
    pub entry_sha256: String,
}

impl AuditEntry {
    /// SHA-256 of the entry with `entry_sha256` blanked.
    pub fn compute_hash(&self) -> String {
        let mut e = self.clone();
        e.entry_sha256 = String::new();
        let bytes = serde_json::to_vec(&e).expect("entry serialises");
        eval_engine::sha256_hex(&bytes)
    }

    pub fn seal(mut self) -> Self {
        self.entry_sha256 = self.compute_hash();
        self
    }

    /// Whether `rule` fired at Hold or above in this entry.
    pub fn fired_at_hold(&self, rule: &str) -> bool {
        self.fired
            .iter()
            .any(|f| f.rule == rule && f.posture >= Posture::Hold)
    }
}

/// Read a log. A missing file is an empty log; anything unreadable is an error.
pub fn load(path: &Path) -> Result<Vec<AuditEntry>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading audit log {}", path.display()))?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let e: AuditEntry = serde_json::from_str(line)
            .with_context(|| format!("audit log {} line {}", path.display(), i + 1))?;
        out.push(e);
    }
    Ok(out)
}

/// Check the chain: sequence numbers, links, hashes, time order and one system per log.
pub fn verify(entries: &[AuditEntry]) -> Result<()> {
    let mut prev = GENESIS.to_string();
    let mut prev_time: Option<DateTime<Utc>> = None;
    for (i, e) in entries.iter().enumerate() {
        if e.seq != i as u64 {
            bail!("entry {i}: sequence number is {}, expected {i}", e.seq);
        }
        if e.prev_sha256 != prev {
            bail!("entry {i}: does not link to the entry before it (chain broken)");
        }
        let h = e.compute_hash();
        if h != e.entry_sha256 {
            bail!("entry {i}: content does not match its hash (edited after it was written)");
        }
        if prev_time.is_some_and(|t| e.decided_at < t) {
            bail!("entry {i}: decided before the entry before it");
        }
        if e.inventory_id != entries[0].inventory_id {
            bail!(
                "entry {i}: inventory id `{}` differs from `{}`: use one log per system",
                e.inventory_id,
                entries[0].inventory_id
            );
        }
        prev = h;
        prev_time = Some(e.decided_at);
    }
    Ok(())
}

pub fn append(path: &Path, e: &AuditEntry) -> Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("opening audit log {}", path.display()))?;
    writeln!(f, "{}", serde_json::to_string(e)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(seq: u64, prev: &str, t: &str) -> AuditEntry {
        AuditEntry {
            seq,
            prev_sha256: prev.into(),
            decided_at: DateTime::parse_from_rfc3339(t).unwrap().with_timezone(&Utc),
            engine_version: "t".into(),
            inventory_id: "AIS-1".into(),
            model_version: "m".into(),
            tier: DeploymentTier::Medium,
            inputs: vec![],
            posture_before: Posture::Normal,
            signal_posture: Posture::Hold,
            posture: Posture::Hold,
            posture_since: DateTime::parse_from_rfc3339(t).unwrap().with_timezone(&Utc),
            transition: Transition::Escalated,
            clean_streak: 0,
            fired: vec![FiredRef {
                rule: "builtin.drift_alert".into(),
                posture: Posture::Hold,
            }],
            reinstatement: None,
            directive_sha256: "d".into(),
            entry_sha256: String::new(),
        }
        .seal()
    }

    #[test]
    fn chain_detects_tampering() {
        let a = entry(0, GENESIS, "2026-11-01T00:00:00Z");
        let b = entry(1, &a.entry_sha256, "2026-11-02T00:00:00Z");
        let log = vec![a.clone(), b.clone()];
        verify(&log).unwrap();
        assert!(b.fired_at_hold("builtin.drift_alert"));

        let mut edited = log.clone();
        edited[0].posture = Posture::Normal;
        assert!(verify(&edited).unwrap_err().to_string().contains("hash"));

        let mut resealed = log.clone();
        resealed[0].posture = Posture::Normal;
        resealed[0] = resealed[0].clone().seal();
        assert!(verify(&resealed).unwrap_err().to_string().contains("chain"));

        assert!(verify(&[b]).is_err(), "a log cannot start mid-chain");
    }
}
