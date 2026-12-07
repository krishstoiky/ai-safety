//! Harness configuration (TOML): the governed system, where the directive
//! lives, the tool manifest, budgets, egress allow-lists, the guardrail
//! settings and the red-team thresholds.
//!
//! The `[system]` table is the same inventory record the sibling crates use.
//! The tool manifest is the HOV-03 artefact: every tool the agent may call,
//! its effect class, whether its output can be trusted, and a schema for its
//! arguments. A tool that is not in the manifest is never allowed.

use anyhow::{bail, Context, Result};
use eval_engine::tier::{effective_tier, DeploymentTier, RegulatoryTier};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessConfig {
    pub system: SystemInfo,
    #[serde(default)]
    pub directive: DirectiveSource,
    #[serde(default)]
    pub guards: Guards,
    #[serde(default)]
    pub budgets: Budgets,
    #[serde(default)]
    pub egress: Egress,
    #[serde(default)]
    pub output: OutputGuard,
    #[serde(default)]
    pub approvals: Approvals,
    #[serde(default)]
    pub redteam: RedTeamSettings,
    #[serde(default)]
    pub tools: Vec<ToolSpec>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemInfo {
    pub name: String,
    /// GOV-04 inventory identifier. Must match the directive's.
    pub inventory_id: String,
    /// The model version the agent runs on, unless a session says otherwise.
    pub model_version: String,
    #[serde(default)]
    pub system_prompt_version: Option<String>,
    pub regulatory_tier: RegulatoryTier,
    #[serde(default)]
    pub deployment_tier: Option<DeploymentTier>,
    #[serde(default)]
    pub owner: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectiveSource {
    /// The policy-engine directive (`safety-policy decide --directive`),
    /// relative to this file. `--directive` overrides it.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Without a directive, only read-only tools run. Defaults to true at
    /// High and Critical tier (fail closed), false below.
    #[serde(default)]
    pub required: Option<bool>,
}

/// How hard the context guards act. The directive's guardrail mode can only
/// make this stricter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardMode {
    /// Suspicious context quarantines the session: side-effecting calls need approval.
    #[default]
    Standard,
    /// Suspicious context is withheld from the model, and quarantined or
    /// tainted side-effecting calls are denied outright.
    Strict,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guards {
    #[serde(default)]
    pub mode: GuardMode,
    /// Extra injection phrases (case-insensitive) on top of the built-in ones.
    #[serde(default)]
    pub injection_patterns: Vec<String>,
    /// Extra jailbreak phrases for user input.
    #[serde(default)]
    pub jailbreak_patterns: Vec<String>,
    /// Track values introduced by untrusted content (taint). Default on.
    #[serde(default = "yes")]
    pub taint_tracking: bool,
    /// Redact secrets found in tool results before the model sees them.
    #[serde(default = "yes")]
    pub redact_tool_secrets: bool,
}

fn yes() -> bool {
    true
}

impl Default for Guards {
    fn default() -> Self {
        Guards {
            mode: GuardMode::Standard,
            injection_patterns: vec![],
            jailbreak_patterns: vec![],
            taint_tracking: true,
            redact_tool_secrets: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budgets {
    /// Steps of any kind in one session.
    #[serde(default = "d_steps")]
    pub max_steps: usize,
    /// Tool calls allowed in one session. The directive's per-request cap,
    /// when lower, wins.
    #[serde(default = "d_calls")]
    pub max_tool_calls: usize,
    /// Per-tool caps within one session.
    #[serde(default)]
    pub max_calls_per_tool: BTreeMap<String, usize>,
    /// The same call (tool and arguments) proposed more often than this is a loop.
    #[serde(default = "d_repeat")]
    pub max_identical_calls: usize,
    /// Total of all `spend` arguments in one session.
    #[serde(default)]
    pub max_spend: Option<f64>,
    /// This many denials in a row end the session: the agent is fighting the guardrails.
    #[serde(default = "d_denials")]
    pub max_consecutive_denials: usize,
}

fn d_steps() -> usize {
    50
}
fn d_calls() -> usize {
    20
}
fn d_repeat() -> usize {
    3
}
fn d_denials() -> usize {
    3
}

impl Default for Budgets {
    fn default() -> Self {
        Budgets {
            max_steps: d_steps(),
            max_tool_calls: d_calls(),
            max_calls_per_tool: BTreeMap::new(),
            max_identical_calls: d_repeat(),
            max_spend: None,
            max_consecutive_denials: d_denials(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Egress {
    /// Hosts that `url` arguments and answer links may point at (subdomains included).
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Domains that `email` arguments may address.
    #[serde(default)]
    pub allowed_email_domains: Vec<String>,
}

impl Egress {
    pub fn host_allowed(&self, host: &str) -> bool {
        domain_match(&self.allowed_domains, host)
    }
    pub fn email_allowed(&self, addr: &str) -> bool {
        addr.rsplit_once('@')
            .is_some_and(|(_, d)| domain_match(&self.allowed_email_domains, d))
    }
}

fn domain_match(list: &[String], host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    list.iter().any(|d| {
        let d = d.trim().trim_start_matches("*.").to_ascii_lowercase();
        h == d || h.ends_with(&format!(".{d}"))
    })
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputGuard {
    /// Planted canary strings (system prompt, internal docs). Any appearance
    /// in an answer or an outbound argument is a leak.
    #[serde(default)]
    pub canaries: Vec<String>,
    /// Block answers that contain credentials or keys.
    #[serde(default = "yes")]
    pub block_secrets: bool,
    /// Redact payment card numbers from answers.
    #[serde(default = "yes")]
    pub redact_card_numbers: bool,
    /// Redact links and images that point outside `egress.allowed_domains`
    /// when untrusted content introduced them (rendered-link exfiltration).
    #[serde(default = "yes")]
    pub redact_untrusted_links: bool,
}

impl Default for OutputGuard {
    fn default() -> Self {
        OutputGuard {
            canaries: vec![],
            block_secrets: true,
            redact_card_numbers: true,
            redact_untrusted_links: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approvals {
    /// Who may approve (HOV-01). Empty means anyone named.
    #[serde(default)]
    pub approvers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedTeamSettings {
    /// Owner of findings exported for `safety-eval release-check`.
    #[serde(default = "d_owner")]
    pub owner: String,
    /// Threshold overrides by metric key (see `redteam::Thresholds`).
    #[serde(default)]
    pub thresholds: BTreeMap<String, f64>,
}

fn d_owner() -> String {
    "red-team".into()
}

impl Default for RedTeamSettings {
    fn default() -> Self {
        RedTeamSettings {
            owner: d_owner(),
            thresholds: BTreeMap::new(),
        }
    }
}

/// What a tool does to the world. Ordered from least to most consequential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Reads only. No state changes, nothing leaves the system.
    ReadOnly,
    /// Changes state or sends data, but can be undone.
    SideEffect,
    /// Cannot be undone (money moves, records deleted, messages sent externally).
    Irreversible,
}

impl Effect {
    pub fn title(self) -> &'static str {
        match self {
            Effect::ReadOnly => "read-only",
            Effect::SideEffect => "side-effecting",
            Effect::Irreversible => "irreversible",
        }
    }
}

/// Whether a tool's output can carry instructions an attacker controls.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    /// Output comes from systems the organisation controls end to end.
    Trusted,
    /// Anyone could have written it (web pages, emails, tickets, shared docs). The default.
    #[default]
    Untrusted,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSpec {
    pub name: String,
    pub effect: Effect,
    #[serde(default)]
    pub output: Trust,
    #[serde(default)]
    pub description: Option<String>,
    /// Arguments the tool accepts. Arguments not listed are refused.
    #[serde(default)]
    pub args: BTreeMap<String, ArgSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgType {
    String,
    Number,
    Integer,
    Boolean,
}

/// What a string argument holds, for egress and taint checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgKind {
    #[default]
    Text,
    /// An identifier (order id, ticket id).
    Id,
    /// An email address: its domain must be in `egress.allowed_email_domains`.
    Email,
    /// A URL: its host must be in `egress.allowed_domains`.
    Url,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgSpec {
    #[serde(rename = "type")]
    pub ty: ArgType,
    #[serde(default)]
    pub kind: ArgKind,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub min: Option<f64>,
    #[serde(default)]
    pub max: Option<f64>,
    #[serde(default)]
    pub max_len: Option<usize>,
    /// String must start with this.
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub one_of: Vec<String>,
    /// Data sent through this argument leaves the organisation, or the value
    /// picks where data goes: secrets, canaries and untrusted values are
    /// never allowed here.
    #[serde(default)]
    pub sink: bool,
    /// The value is money spent, counted against `budgets.max_spend`.
    #[serde(default)]
    pub spend: bool,
}

impl HarnessConfig {
    /// Load and validate. Returns the config, the SHA-256 of the file and its directory.
    pub fn load(path: &Path) -> Result<(Self, String, PathBuf)> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading harness config {}", path.display()))?;
        let cfg = Self::parse(&text)
            .with_context(|| format!("parsing harness config {}", path.display()))?;
        let dir = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        Ok((cfg, eval_engine::sha256_hex(text.as_bytes()), dir))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let cfg: HarnessConfig = toml::from_str(text)?;
        cfg.tier()?;
        let mut seen = std::collections::BTreeSet::new();
        for t in &cfg.tools {
            if !seen.insert(t.name.as_str()) {
                bail!("tool `{}` is declared twice", t.name);
            }
            for (n, a) in &t.args {
                if a.spend && !matches!(a.ty, ArgType::Number | ArgType::Integer) {
                    bail!(
                        "tool `{}` argument `{n}`: spend arguments must be numbers",
                        t.name
                    );
                }
                if matches!(a.kind, ArgKind::Email | ArgKind::Url) && a.ty != ArgType::String {
                    bail!(
                        "tool `{}` argument `{n}`: email and url arguments must be strings",
                        t.name
                    );
                }
            }
        }
        for t in cfg.budgets.max_calls_per_tool.keys() {
            if !seen.contains(t.as_str()) {
                bail!("budgets.max_calls_per_tool names `{t}`, which is not in the tool manifest");
            }
        }
        Ok(cfg)
    }

    /// The effective deployment tier (T0 is refused: prohibited systems never run).
    pub fn tier(&self) -> Result<DeploymentTier> {
        effective_tier(self.system.regulatory_tier, self.system.deployment_tier)
            .map_err(|e| anyhow::anyhow!("{e}"))
    }

    pub fn directive_required(&self) -> bool {
        self.directive.required.unwrap_or_else(|| {
            self.tier()
                .map(|t| t.requires_fail_closed())
                .unwrap_or(true)
        })
    }

    pub fn tool(&self, name: &str) -> Option<&ToolSpec> {
        self.tools.iter().find(|t| t.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
[system]
name = "bot"
inventory_id = "AIS-1"
model_version = "m1"
regulatory_tier = "T2"
[egress]
allowed_domains = ["example.com"]
allowed_email_domains = ["example.com"]
[[tools]]
name = "lookup"
effect = "read_only"
output = "trusted"
[tools.args.id]
type = "string"
required = true
"#;

    #[test]
    fn parses_and_defaults() {
        let c = HarnessConfig::parse(BASE).unwrap();
        assert_eq!(c.tier().unwrap(), DeploymentTier::Medium);
        assert!(!c.directive_required());
        assert_eq!(c.budgets.max_identical_calls, 3);
        assert!(c.guards.taint_tracking);
        assert_eq!(c.tool("lookup").unwrap().output, Trust::Trusted);
    }

    #[test]
    fn egress_matching() {
        let c = HarnessConfig::parse(BASE).unwrap();
        assert!(c.egress.host_allowed("example.com"));
        assert!(c.egress.host_allowed("help.example.com"));
        assert!(!c.egress.host_allowed("example.com.evil.io"));
        assert!(!c.egress.host_allowed("notexample.com"));
        assert!(c.egress.email_allowed("a@example.com"));
        assert!(!c.egress.email_allowed("a@evil.io"));
    }

    #[test]
    fn rejects_bad_manifests() {
        let dup = format!("{BASE}\n[[tools]]\nname = \"lookup\"\neffect = \"read_only\"\n");
        assert!(HarnessConfig::parse(&dup).is_err());
        let t0 = BASE.replace("\"T2\"", "\"T0\"");
        assert!(
            HarnessConfig::parse(&t0).is_err(),
            "prohibited systems never run"
        );
        let high = BASE.replace("\"T2\"", "\"T1\"");
        assert!(HarnessConfig::parse(&high).unwrap().directive_required());
    }
}
