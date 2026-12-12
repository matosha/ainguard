//! Echo engine for testing: a JSON map of canned results, matched against
//! the command string in order; first match wins.
//!
//! Map format (array of objects):
//! ```json
//! [
//!   { "match": "apt list", "exit_code": 0, "stdout": "upgradable: 3", "stderr": "" },
//!   { "match": "/^systemctl (restart|reload)/", "exit_code": 0, "stdout": "" },
//!   { "match": "", "exit_code": 0, "stdout": "" }
//! ]
//! ```
//! A `match` wrapped in slashes is a regex; anything else is a plain
//! substring test. The empty string matches every command — the canonical
//! catch-all entry. An instruction matching no entry gets a synthetic
//! `exit_code = 0` with empty output (the map author forgot a catch-all;
//! logged at debug).

use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::Path;

use crate::executor::ExecResult;

#[derive(Debug, Deserialize)]
struct EchoEntryWire {
    #[serde(rename = "match")]
    pattern: String,
    #[serde(default)]
    exit_code: i32,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
}

#[derive(Debug)]
enum Matcher {
    Substring(String),
    Regex(regex::Regex),
}

impl Matcher {
    fn is_match(&self, command: &str) -> bool {
        match self {
            Matcher::Substring(s) => command.contains(s.as_str()),
            Matcher::Regex(re) => re.is_match(command),
        }
    }
}

#[derive(Debug)]
pub struct EchoEntry {
    matcher: Matcher,
    exit_code: i32,
    stdout: String,
    stderr: String,
}

#[derive(Debug, Default)]
pub struct EchoEngine {
    entries: Vec<EchoEntry>,
}

impl EchoEngine {
    pub fn from_file(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading echo map {}", path.display()))?;
        Self::from_str(&text).with_context(|| format!("parsing echo map {}", path.display()))
    }

    pub fn from_str(text: &str) -> Result<Self> {
        let wire: Vec<EchoEntryWire> =
            serde_json::from_str(text).context("echo map must be a JSON array")?;
        let mut entries = Vec::with_capacity(wire.len());
        for (i, w) in wire.into_iter().enumerate() {
            let inner = w.pattern.as_str();
            let matcher = if inner.len() >= 2 && inner.starts_with('/') && inner.ends_with('/') {
                Matcher::Regex(
                    regex::Regex::new(&inner[1..inner.len() - 1])
                        .with_context(|| format!("echo map entry {i}: invalid regex {inner:?}"))?,
                )
            } else {
                Matcher::Substring(inner.to_string())
            };
            entries.push(EchoEntry {
                matcher,
                exit_code: w.exit_code,
                stdout: w.stdout,
                stderr: w.stderr,
            });
        }
        Ok(Self { entries })
    }

    pub fn lookup(&self, command: &str) -> Option<&EchoEntry> {
        self.entries.iter().find(|e| e.matcher.is_match(command))
    }

    /// The canned result for `command` — never executes anything.
    pub fn execute(&self, command: &str) -> ExecResult {
        match self.lookup(command) {
            Some(e) => ExecResult {
                exit_code: Some(e.exit_code),
                stdout: e.stdout.clone(),
                stderr: e.stderr.clone(),
                ..ExecResult::default()
            },
            None => {
                tracing::debug!(%command, "echo map: no entry matched; synthesizing empty success");
                ExecResult {
                    exit_code: Some(0),
                    ..ExecResult::default()
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine() -> EchoEngine {
        EchoEngine::from_str(
            r#"[
                {"match": "apt list", "exit_code": 0, "stdout": "listing...", "stderr": ""},
                {"match": "/^systemctl (restart|reload) \\w+$/", "exit_code": 0, "stdout": "restarted"},
                {"match": "explode", "exit_code": 42, "stderr": "boom"},
                {"match": "", "exit_code": 0, "stdout": "default"}
            ]"#,
        )
        .unwrap()
    }

    #[test]
    fn first_match_wins() {
        let e = engine();
        // "apt list" appears before the catch-all and must win over it.
        let r = e.execute("apt list --upgradable");
        assert_eq!(r.exit_code, Some(0));
        assert_eq!(r.stdout, "listing...");
    }

    #[test]
    fn regex_entries_match() {
        let e = engine();
        let r = e.execute("systemctl restart sshd");
        assert_eq!(r.stdout, "restarted");
        // Not matching the anchored regex falls through to the catch-all.
        let r = e.execute("systemctl restart");
        assert_eq!(r.stdout, "default");
    }

    #[test]
    fn exit_code_and_stderr_pass_through() {
        let e = engine();
        let r = e.execute("please explode now");
        assert_eq!(r.exit_code, Some(42));
        assert_eq!(r.stderr, "boom");
    }

    #[test]
    fn empty_pattern_is_catch_all() {
        let e = engine();
        assert!(e.lookup("anything at all").is_some());
    }

    #[test]
    fn no_catch_all_falls_back_to_empty_success() {
        let e = EchoEngine::from_str(r#"[{"match": "zzz", "exit_code": 1}]"#).unwrap();
        assert!(e.lookup("apt list").is_none());
        let r = e.execute("apt list");
        assert_eq!(r.exit_code, Some(0));
        assert!(r.stdout.is_empty());
    }

    #[test]
    fn bad_regex_is_an_error() {
        assert!(EchoEngine::from_str(r#"[{"match": "/(unclosed/"}]"#).is_err());
    }
}
