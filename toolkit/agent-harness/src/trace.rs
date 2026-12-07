//! The decision trace: an append-only, hash-chained record of every step the
//! harness decided on (DOC-02 event logging, HOV-01 approval logs).
//!
//! One JSON object per line, the same chaining scheme as the policy engine's
//! audit log: each entry carries the SHA-256 of the one before it and of
//! itself, so a removed, reordered or edited line breaks the chain and
//! `agent-guard verify` refuses the trace. Content is never stored, only its
//! hash: prompts, documents and answers can hold personal data (DAT-03).

use crate::step::{Action, Decision, Finding};
use crate::Verdict;
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use policy_engine::posture::Posture;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const GENESIS: &str = policy_engine::audit::GENESIS;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceEntry {
    pub seq: u64,
    pub prev_sha256: String,
    pub at: DateTime<Utc>,
    pub harness_version: String,
    pub inventory_id: String,
    pub model_version: String,
    pub session: String,
    pub step_no: usize,
    pub step: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// SHA-256 of the step as received.
    pub input_sha256: String,
    pub verdict: Verdict,
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posture: Option<Posture>,
    /// The directive in force, by hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directive_sha256: Option<String>,
    pub findings: Vec<Finding>,
    pub entry_sha256: String,
}

impl TraceEntry {
    pub fn compute_hash(&self) -> String {
        let mut e = self.clone();
        e.entry_sha256 = String::new();
        eval_engine::sha256_hex(&serde_json::to_vec(&e).expect("entry serialises"))
    }
}

/// The running chain. Entries are kept in memory and, when a path is set,
/// appended to the file as they are made.
#[derive(Debug, Clone, Default)]
pub struct Chain {
    pub path: Option<PathBuf>,
    pub entries: Vec<TraceEntry>,
    next_seq: u64,
    prev: String,
}

impl Chain {
    pub fn in_memory() -> Chain {
        Chain {
            prev: GENESIS.into(),
            ..Default::default()
        }
    }

    /// Continue the chain in `path` (verifying what is already there), or start one.
    pub fn open(path: &Path) -> Result<Chain> {
        let existing = load(path)?;
        verify(&existing).with_context(|| format!("existing trace {}", path.display()))?;
        Ok(Chain {
            path: Some(path.to_path_buf()),
            next_seq: existing.len() as u64,
            prev: existing
                .last()
                .map(|e| e.entry_sha256.clone())
                .unwrap_or_else(|| GENESIS.into()),
            entries: Vec::new(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        d: &Decision,
        at: DateTime<Utc>,
        inventory_id: &str,
        model_version: &str,
        input_sha256: String,
        directive_sha256: Option<String>,
    ) -> Result<&TraceEntry> {
        let e = TraceEntry {
            seq: self.next_seq,
            prev_sha256: self.prev.clone(),
            at,
            harness_version: crate::HARNESS_VERSION.into(),
            inventory_id: inventory_id.into(),
            model_version: model_version.into(),
            session: d.session.clone(),
            step_no: d.step_no,
            step: d.step.clone(),
            call_id: d.call_id.clone(),
            tool: d.tool.clone(),
            input_sha256,
            verdict: d.verdict,
            action: d.action,
            call_sha256: d.call_sha256.clone(),
            approved_by: d.approved_by.clone(),
            posture: d.posture,
            directive_sha256,
            findings: d.findings.clone(),
            entry_sha256: String::new(),
        };
        let mut e = e;
        e.entry_sha256 = e.compute_hash();
        if let Some(p) = &self.path {
            append(p, &e)?;
        }
        self.prev = e.entry_sha256.clone();
        self.next_seq += 1;
        self.entries.push(e);
        Ok(self.entries.last().expect("just pushed"))
    }
}

pub fn load(path: &Path) -> Result<Vec<TraceEntry>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading trace {}", path.display()))?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        out.push(
            serde_json::from_str(line)
                .with_context(|| format!("trace {} line {}", path.display(), i + 1))?,
        );
    }
    Ok(out)
}

/// Check sequence numbers, links, hashes and one system per trace.
pub fn verify(entries: &[TraceEntry]) -> Result<()> {
    let mut prev = GENESIS.to_string();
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
        if e.inventory_id != entries[0].inventory_id {
            bail!(
                "entry {i}: inventory id `{}` differs from `{}`: use one trace per system",
                e.inventory_id,
                entries[0].inventory_id
            );
        }
        prev = h;
    }
    Ok(())
}

fn append(path: &Path, e: &TraceEntry) -> Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("opening trace {}", path.display()))?;
    writeln!(f, "{}", serde_json::to_string(e)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decision(n: usize) -> Decision {
        Decision {
            session: "s".into(),
            step_no: n,
            step: "user".into(),
            call_id: None,
            tool: None,
            verdict: Verdict::Allow,
            action: Action::Proceed,
            call_sha256: None,
            posture: None,
            content: None,
            approved_by: None,
            findings: vec![],
        }
    }

    #[test]
    fn chain_detects_tampering() {
        let mut c = Chain::in_memory();
        for n in 1..=3 {
            c.record(&decision(n), Utc::now(), "AIS-1", "m", "h".into(), None)
                .unwrap();
        }
        verify(&c.entries).unwrap();
        let mut t = c.entries.clone();
        t[1].verdict = Verdict::Deny;
        assert!(verify(&t).is_err(), "edited entry");
        let mut t = c.entries.clone();
        t.remove(1);
        assert!(verify(&t).is_err(), "removed entry");
    }
}
