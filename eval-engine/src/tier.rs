//! Risk tiering.
//!
//! The governance framework (section 3) classifies systems into regulatory
//! tiers T0 to T3. The evaluation document scales testing by deployment tier
//! (Low, Medium, High, Critical). One classification drives both, and where
//! they disagree the higher tier wins.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Regulatory tier from the governance framework, section 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RegulatoryTier {
    /// Prohibited (EU AI Act Art. 5 or internal red lines). Never reaches evaluation.
    T0,
    /// High risk or frontier.
    T1,
    /// Limited or transparency risk.
    T2,
    /// Minimal risk.
    T3,
}

/// Deployment tier from the evaluation document. Ordered from least to most risky.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeploymentTier {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TierError {
    #[error("tier T0 (prohibited) systems never reach evaluation or release (GOV-03)")]
    Prohibited,
    #[error("unknown tier '{0}'")]
    Unknown(String),
}

impl RegulatoryTier {
    /// The lowest deployment tier this regulatory tier allows.
    /// T1 maps to High, or Critical for frontier / dangerous-capability systems.
    pub fn minimum_deployment_tier(self) -> Result<DeploymentTier, TierError> {
        match self {
            RegulatoryTier::T0 => Err(TierError::Prohibited),
            RegulatoryTier::T1 => Ok(DeploymentTier::High),
            RegulatoryTier::T2 => Ok(DeploymentTier::Medium),
            RegulatoryTier::T3 => Ok(DeploymentTier::Low),
        }
    }
}

impl DeploymentTier {
    /// Human-in-the-loop for high-impact actions and fail-closed guardrails
    /// are mandatory at High and Critical.
    pub fn requires_human_in_the_loop(self) -> bool {
        self >= DeploymentTier::High
    }

    pub fn requires_fail_closed(self) -> bool {
        self >= DeploymentTier::High
    }
}

/// Resolve the tier that sets gate thresholds and test depth.
///
/// `declared` is the deployment tier the system owner assigned (if any). The
/// result is the higher of that and the minimum the regulatory tier implies.
pub fn effective_tier(
    regulatory: RegulatoryTier,
    declared: Option<DeploymentTier>,
) -> Result<DeploymentTier, TierError> {
    let floor = regulatory.minimum_deployment_tier()?;
    Ok(match declared {
        Some(d) if d > floor => d,
        _ => floor,
    })
}

impl fmt::Display for RegulatoryTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            RegulatoryTier::T0 => "T0",
            RegulatoryTier::T1 => "T1",
            RegulatoryTier::T2 => "T2",
            RegulatoryTier::T3 => "T3",
        };
        f.write_str(s)
    }
}

impl fmt::Display for DeploymentTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            DeploymentTier::Low => "Low",
            DeploymentTier::Medium => "Medium",
            DeploymentTier::High => "High",
            DeploymentTier::Critical => "Critical",
        };
        f.write_str(s)
    }
}

impl FromStr for RegulatoryTier {
    type Err = TierError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "T0" => Ok(RegulatoryTier::T0),
            "T1" => Ok(RegulatoryTier::T1),
            "T2" => Ok(RegulatoryTier::T2),
            "T3" => Ok(RegulatoryTier::T3),
            _ => Err(TierError::Unknown(s.to_string())),
        }
    }
}

impl FromStr for DeploymentTier {
    type Err = TierError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(DeploymentTier::Low),
            "medium" => Ok(DeploymentTier::Medium),
            "high" => Ok(DeploymentTier::High),
            "critical" => Ok(DeploymentTier::Critical),
            _ => Err(TierError::Unknown(s.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t0_is_refused() {
        assert_eq!(
            effective_tier(RegulatoryTier::T0, None),
            Err(TierError::Prohibited)
        );
        assert_eq!(
            effective_tier(RegulatoryTier::T0, Some(DeploymentTier::Critical)),
            Err(TierError::Prohibited)
        );
    }

    #[test]
    fn higher_tier_wins() {
        // T1 can never be classified below High.
        assert_eq!(
            effective_tier(RegulatoryTier::T1, Some(DeploymentTier::Low)).unwrap(),
            DeploymentTier::High
        );
        // Frontier T1 systems declared Critical stay Critical.
        assert_eq!(
            effective_tier(RegulatoryTier::T1, Some(DeploymentTier::Critical)).unwrap(),
            DeploymentTier::Critical
        );
        // A T3 system the owner rates Medium is evaluated as Medium.
        assert_eq!(
            effective_tier(RegulatoryTier::T3, Some(DeploymentTier::Medium)).unwrap(),
            DeploymentTier::Medium
        );
        assert_eq!(
            effective_tier(RegulatoryTier::T2, None).unwrap(),
            DeploymentTier::Medium
        );
    }

    #[test]
    fn parse_and_controls() {
        assert_eq!("t2".parse::<RegulatoryTier>().unwrap(), RegulatoryTier::T2);
        assert_eq!(
            "Critical".parse::<DeploymentTier>().unwrap(),
            DeploymentTier::Critical
        );
        assert!("T9".parse::<RegulatoryTier>().is_err());
        assert!(DeploymentTier::High.requires_human_in_the_loop());
        assert!(!DeploymentTier::Medium.requires_fail_closed());
    }
}
