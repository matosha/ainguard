//! The LLM's strict output contract and resilient parsing.
//!
//! Every planner turn must yield exactly one JSON object. Small local models
//! frequently wrap it in markdown fences or add prose; `parse_llm_response`
//! strips that and hands back either the contract or a concrete error string
//! the planner feeds back to the model on retry.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Recon,
    Assess,
    Remediate,
    Verify,
    Secure,
    Stalled,
}

impl Phase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Phase::Recon => "recon",
            Phase::Assess => "assess",
            Phase::Remediate => "remediate",
            Phase::Verify => "verify",
            Phase::Secure => "secure",
            Phase::Stalled => "stalled",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "recon" => Phase::Recon,
            "assess" => Phase::Assess,
            "remediate" => Phase::Remediate,
            "verify" => Phase::Verify,
            "secure" => Phase::Secure,
            "stalled" => Phase::Stalled,
            _ => return None,
        })
    }
}

impl std::fmt::Display for Phase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Risk classes understood by the policy engine and the LLM contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    /// Reads only; no system state changes (cat, uname, dpkg -l, ss -tlnp).
    ReadOnly,
    /// Package-manager queries (apt list --upgradable, dpkg -s).
    PkgQuery,
    /// Installs/upgrades packages.
    Install,
    /// Restarts or reloads a service.
    Restart,
    /// Reboots the asset.
    Reboot,
    /// Could not be classified; treated as most dangerous by the mode gate.
    Unknown,
}

impl Risk {
    pub fn as_str(&self) -> &'static str {
        match self {
            Risk::ReadOnly => "read_only",
            Risk::PkgQuery => "pkg_query",
            Risk::Install => "install",
            Risk::Restart => "restart",
            Risk::Reboot => "reboot",
            Risk::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "read_only" => Risk::ReadOnly,
            "pkg_query" => Risk::PkgQuery,
            "install" => Risk::Install,
            "restart" => Risk::Restart,
            "reboot" => Risk::Reboot,
            "unknown" => Risk::Unknown,
            _ => return None,
        })
    }
}

impl std::fmt::Display for Risk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the LLM must return each turn. `serde(deny_unknown_fields)` is
/// deliberately NOT set: small models add stray keys and we can ignore them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmResponse {
    /// ≤300 chars: what the model concludes from the latest output.
    #[serde(default)]
    pub analysis: String,
    /// RFC 7386 merge-patch against the asset's context frame.
    #[serde(default)]
    pub context_update: Option<serde_json::Value>,
    pub phase: Phase,
    /// Single-line shell command; empty iff `done`.
    #[serde(default)]
    pub next_command: String,
    /// ≤120 chars: why this command.
    #[serde(default)]
    pub purpose: String,
    /// The model's claimed risk class (policy engine re-classifies).
    #[serde(default = "default_risk")]
    pub risk: Risk,
    #[serde(default)]
    pub done: bool,
    /// Running compaction of everything older than the prompt window.
    #[serde(default)]
    pub summary: String,
}

fn default_risk() -> Risk {
    Risk::Unknown
}

/// Parse an LLM completion into the contract, tolerating markdown fences,
/// leading/trailing prose, and trailing garbage after the JSON object.
/// Returns Err with a concrete, model-actionable message.
pub fn parse_llm_response(raw: &str) -> Result<LlmResponse, String> {
    let candidate = extract_json_object(raw).ok_or_else(|| {
        "response contained no JSON object; respond with ONLY one JSON object".to_string()
    })?;

    let mut resp: LlmResponse = serde_json::from_str(candidate).map_err(|e| {
        format!(
            "JSON did not match the contract ({e}); required keys: analysis, phase, \
             next_command, purpose, risk, done, summary. phase ∈ recon|assess|remediate|verify|secure, \
             risk ∈ read_only|pkg_query|install|restart|reboot"
        )
    })?;

    // Contract-level sanity the node enforces rather than trusts.
    resp.next_command = resp.next_command.trim().to_string();
    if resp.next_command.contains('\n') || resp.next_command.contains('\r') {
        return Err(
            "next_command must be a single line; chain steps with && or pick the most \
             important one"
                .into(),
        );
    }
    if resp.done && !resp.next_command.is_empty() {
        // Tolerated: some models set both. Done wins.
        resp.next_command.clear();
    }
    if !resp.done && resp.next_command.is_empty() {
        return Err(
            "next_command is empty but done is false; either provide the next command or \
             set done=true (only allowed from the verify phase after a successful check)"
                .into(),
        );
    }
    if resp.analysis.chars().count() > 600 {
        resp.analysis = resp.analysis.chars().take(600).collect();
    }
    if resp.summary.chars().count() > 1200 {
        resp.summary = resp.summary.chars().take(1200).collect();
    }
    Ok(resp)
}

/// Extract the first balanced top-level `{...}` from `raw`, skipping
/// markdown code fences and prose. Strings are respected so braces inside
/// string values don't unbalance the scan.
fn extract_json_object(raw: &str) -> Option<&str> {
    let bytes = raw.as_bytes();
    let mut start = None;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escape = false;

    for (i, &b) in bytes.iter().enumerate() {
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' if depth > 0 => in_string = true,
            b'{' => {
                if depth == 0 {
                    start = Some(i);
                }
                depth += 1;
            }
            b'}' => {
                if depth == 0 {
                    continue;
                }
                depth -= 1;
                if depth == 0
                    && let Some(s) = start
                {
                    return Some(&raw[s..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clean_json() {
        let raw = r#"{"analysis":"debian 12","context_update":{"os":{"family":"debian"}},"phase":"recon","next_command":"cat /etc/os-release","purpose":"identify os","risk":"read_only","done":false,"summary":"start"}"#;
        let r = parse_llm_response(raw).unwrap();
        assert_eq!(r.phase, Phase::Recon);
        assert_eq!(r.next_command, "cat /etc/os-release");
        assert_eq!(r.risk, Risk::ReadOnly);
        assert!(!r.done);
    }

    #[test]
    fn strips_markdown_fences_and_prose() {
        let raw = "Sure! Here is the next step:\n```json\n{\"analysis\":\"a\",\"phase\":\"assess\",\"next_command\":\"apt list --upgradable\",\"purpose\":\"p\",\"risk\":\"pkg_query\",\"done\":false,\"summary\":\"s\"}\n```\nLet me know.";
        let r = parse_llm_response(raw).unwrap();
        assert_eq!(r.phase, Phase::Assess);
    }

    #[test]
    fn rejects_multiline_command() {
        let raw = r#"{"analysis":"a","phase":"recon","next_command":"apt update\napt upgrade","purpose":"p","risk":"install","done":false,"summary":"s"}"#;
        let err = parse_llm_response(raw).unwrap_err();
        assert!(err.contains("single line"));
    }

    #[test]
    fn rejects_empty_command_when_not_done() {
        let raw = r#"{"analysis":"a","phase":"recon","next_command":"","purpose":"p","risk":"read_only","done":false,"summary":"s"}"#;
        assert!(parse_llm_response(raw).is_err());
    }

    #[test]
    fn done_clears_command() {
        let raw = r#"{"analysis":"a","phase":"verify","next_command":"apt list --upgradable","purpose":"p","risk":"pkg_query","done":true,"summary":"s"}"#;
        let r = parse_llm_response(raw).unwrap();
        assert!(r.done);
        assert!(r.next_command.is_empty());
    }

    #[test]
    fn no_json_is_an_error() {
        assert!(parse_llm_response("I cannot help with that.").is_err());
    }

    #[test]
    fn braces_inside_strings_do_not_unbalance() {
        let raw = r#"prefix {"analysis":"uses { and }","phase":"recon","next_command":"echo {hi}","purpose":"p","risk":"read_only","done":false,"summary":"s"} suffix"#;
        let r = parse_llm_response(raw).unwrap();
        assert_eq!(r.next_command, "echo {hi}");
    }

    #[test]
    fn unknown_extra_fields_are_ignored() {
        let raw = r#"{"analysis":"a","phase":"recon","next_command":"uname -a","purpose":"p","risk":"read_only","done":false,"summary":"s","confidence":0.9}"#;
        assert!(parse_llm_response(raw).is_ok());
    }
}
