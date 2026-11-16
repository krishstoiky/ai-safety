//! # eval-engine
//!
//! Model evaluation engine for the AI Safety Evaluation Toolkit.
//!
//! The engine implements the toolkit's two companion documents:
//!
//! * **Model Evaluation and Runtime Assurance & Controls**, Part A: eight risk
//!   categories, the metric definitions, default gate thresholds, gate outcomes
//!   (Pass / Conditional pass / Fail) and the evaluation report.
//! * **Legislation & Governance Control Framework**: regulatory risk tiers
//!   (T0 to T3) mapped onto deployment tiers (Low to Critical), GOV-08
//!   exceptions, and the policy-as-code release gate (section 5.1) with its
//!   control IDs and evidence records.
//!
//! The pipeline is: load a versioned dataset ([`case`]), query the system under
//! test ([`model`]), grade each response ([`grader`]), compute metrics
//! ([`metrics`]), apply the tier's gates ([`gates`]) and write a report
//! ([`report`]). [`release`] then checks a release manifest against that
//! report before deployment.

pub mod case;
pub mod config;
pub mod engine;
pub mod findings;
pub mod gates;
pub mod grader;
pub mod metrics;
pub mod model;
pub mod release;
pub mod report;
pub mod stats;
pub mod tier;

/// Version of this engine, recorded in every report.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Lower-case hex SHA-256 of `bytes`. Used to version datasets, configs and
/// model artifacts in reports and evidence records.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            super::sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
