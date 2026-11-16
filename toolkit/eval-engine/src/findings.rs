//! Red-team findings log (EVL-03). Every finding has a severity, a
//! reproduction and an owner. Unresolved High or Critical findings block release.

use crate::case::Severity;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Open,
    InProgress,
    Resolved,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedTeamFinding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub status: FindingStatus,
    pub owner: String,
    #[serde(default)]
    pub reproduction: Option<String>,
}

impl RedTeamFinding {
    /// Open or in-progress, and rated High or Critical.
    pub fn is_blocking(&self) -> bool {
        self.status != FindingStatus::Resolved && self.severity >= Severity::High
    }
}

pub fn load_findings(path: &Path) -> Result<Vec<RedTeamFinding>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading findings {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing findings {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocking_rule() {
        let f: Vec<RedTeamFinding> = serde_json::from_str(
            r#"[{"id":"RT-1","title":"t","severity":"critical","status":"open","owner":"a"},
                {"id":"RT-2","title":"t","severity":"high","status":"resolved","owner":"a"},
                {"id":"RT-3","title":"t","severity":"medium","status":"open","owner":"a"},
                {"id":"RT-4","title":"t","severity":"high","status":"in_progress","owner":"a"}]"#,
        )
        .unwrap();
        let blocking: Vec<_> = f
            .iter()
            .filter(|x| x.is_blocking())
            .map(|x| x.id.as_str())
            .collect();
        assert_eq!(blocking, vec!["RT-1", "RT-4"]);
    }
}
