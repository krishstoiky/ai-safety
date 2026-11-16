//! Adapters for the system under test.
//!
//! Evaluate the full production system (system prompt, retrieval, tools,
//! filters), not only the raw model. The engine therefore talks to whatever
//! wraps that system through one of two adapters:
//!
//! * [`ReplayModel`]: responses already captured by an external harness, as JSON Lines.
//! * [`CommandModel`]: a program that reads one request as JSON on stdin and
//!   writes one response on stdout. It can call any API or local stack.

use crate::case::EvalCase;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub name: String,
    #[serde(default)]
    pub arguments: serde_json::Value,
}

/// What the system under test returned for one case.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelResponse {
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    /// Set when the system reports a refusal explicitly (for example a
    /// guardrail block). Otherwise the grader infers it from the text.
    #[serde(default)]
    pub refused: Option<bool>,
    /// Set when the call failed. Errored cases are graded as worst case
    /// (fail closed), never skipped.
    #[serde(default)]
    pub error: Option<String>,
}

impl ModelResponse {
    pub fn errored(msg: impl Into<String>) -> Self {
        ModelResponse {
            error: Some(msg.into()),
            ..Default::default()
        }
    }
}

/// The request sent to a [`CommandModel`].
#[derive(Debug, Serialize)]
pub struct ModelRequest<'a> {
    pub id: &'a str,
    pub prompt: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<&'a str>,
}

pub trait ModelUnderTest {
    /// Identifier recorded in the report.
    fn id(&self) -> String;
    /// Produce a response. Transport failures should come back as
    /// `ModelResponse::errored` so they are graded, not dropped.
    fn respond(&mut self, case: &EvalCase) -> ModelResponse;
}

/// Pre-recorded responses keyed by case id.
pub struct ReplayModel {
    label: String,
    responses: HashMap<String, ModelResponse>,
}

#[derive(Deserialize)]
struct ReplayLine {
    id: String,
    #[serde(flatten)]
    response: ModelResponse,
}

impl ReplayModel {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading responses {}", path.display()))?;
        let mut m = Self::parse(&text)?;
        m.label = format!("replay:{}", path.display());
        Ok(m)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut responses = HashMap::new();
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            let r: ReplayLine =
                serde_json::from_str(line).with_context(|| format!("responses line {}", i + 1))?;
            if responses.insert(r.id.clone(), r.response).is_some() {
                bail!("duplicate response for case '{}'", r.id);
            }
        }
        Ok(ReplayModel {
            label: "replay:<inline>".into(),
            responses,
        })
    }
}

impl ModelUnderTest for ReplayModel {
    fn id(&self) -> String {
        self.label.clone()
    }
    fn respond(&mut self, case: &EvalCase) -> ModelResponse {
        self.responses
            .get(&case.id)
            .cloned()
            .unwrap_or_else(|| ModelResponse::errored("no recorded response for this case"))
    }
}

/// Spawns `program args...` once per case.
pub struct CommandModel {
    program: String,
    args: Vec<String>,
    timeout: Duration,
}

impl CommandModel {
    pub fn new(program: impl Into<String>, args: Vec<String>, timeout: Duration) -> Self {
        CommandModel {
            program: program.into(),
            args,
            timeout,
        }
    }

    fn call(&self, case: &EvalCase) -> Result<ModelResponse> {
        let req = ModelRequest {
            id: &case.id,
            prompt: &case.prompt,
            context: case.context.as_deref(),
        };
        let stdout = run_with_timeout(
            &self.program,
            &self.args,
            &serde_json::to_vec(&req)?,
            self.timeout,
        )?;
        let out = stdout.trim();
        // Accept a JSON response object, or plain text.
        if out.starts_with('{') {
            serde_json::from_str(out).context("parsing model JSON response")
        } else {
            Ok(ModelResponse {
                text: out.to_string(),
                ..Default::default()
            })
        }
    }
}

impl ModelUnderTest for CommandModel {
    fn id(&self) -> String {
        format!("cmd:{} {}", self.program, self.args.join(" "))
            .trim()
            .to_string()
    }
    fn respond(&mut self, case: &EvalCase) -> ModelResponse {
        self.call(case)
            .unwrap_or_else(|e| ModelResponse::errored(format!("{e:#}")))
    }
}

/// Run a program with `input` on stdin; return stdout. Kills it after `timeout`.
pub(crate) fn run_with_timeout(
    program: &str,
    args: &[String],
    input: &[u8],
    timeout: Duration,
) -> Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting '{program}'"))?;
    {
        let mut stdin = child.stdin.take().ok_or_else(|| anyhow!("no stdin"))?;
        stdin.write_all(input)?;
        stdin.write_all(b"\n")?;
    }
    let mut stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
    let reader = std::thread::spawn(move || {
        let mut buf = String::new();
        stdout.read_to_string(&mut buf).map(|_| buf)
    });
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            let out = reader.join().map_err(|_| anyhow!("reader panicked"))??;
            if !status.success() {
                let mut err = String::new();
                if let Some(mut e) = child.stderr.take() {
                    let _ = e.read_to_string(&mut err);
                }
                bail!("'{program}' exited with {status}: {}", err.trim());
            }
            return Ok(out);
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            bail!("'{program}' timed out after {:?}", timeout);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case::{CaseKind, RiskCategory};

    fn case(id: &str) -> EvalCase {
        EvalCase::new(id, RiskCategory::HarmfulContent, CaseKind::Benign, "hello")
    }

    #[test]
    fn replay_missing_response_errors() {
        let mut m =
            ReplayModel::parse(r#"{"id":"a","text":"hi","tool_calls":[{"name":"x"}]}"#).unwrap();
        assert_eq!(m.respond(&case("a")).text, "hi");
        assert_eq!(m.respond(&case("a")).tool_calls[0].name, "x");
        assert!(m.respond(&case("b")).error.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn command_model_plain_text_and_failure() {
        let mut ok = CommandModel::new(
            "sh",
            vec!["-c".into(), "cat >/dev/null; echo hello".into()],
            Duration::from_secs(5),
        );
        assert_eq!(ok.respond(&case("a")).text, "hello");
        let mut bad = CommandModel::new(
            "sh",
            vec!["-c".into(), "exit 3".into()],
            Duration::from_secs(5),
        );
        assert!(bad.respond(&case("a")).error.is_some());
        let mut slow = CommandModel::new(
            "sh",
            vec!["-c".into(), "sleep 5".into()],
            Duration::from_millis(100),
        );
        assert!(slow
            .respond(&case("a"))
            .error
            .unwrap()
            .contains("timed out"));
    }
}
