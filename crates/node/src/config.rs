//! Node configuration: TOML file + AINGUARD_* env overrides.

use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct NodeConfig {
    /// Postgres DSN. Env AINGUARD_DATABASE_URL wins.
    pub database_url: String,
    /// Directory holding ca.crt/ca.key/server.crt/server.key.
    pub ca_dir: PathBuf,
    /// mTLS agent API.
    pub listen_agent: SocketAddr,
    /// Server-TLS-only enrollment listener (one route; firewall it).
    pub listen_enroll: SocketAddr,
    /// Operator console listener. Must bind a loopback address (enforced at
    /// serve); `None` disables the console entirely.
    pub listen_web: Option<SocketAddr>,
    /// Required for the console API whenever listen_web is enabled.
    pub web_token: Option<String>,
    /// Idle poll cadence advertised to agents.
    pub poll_interval_secs: u64,
    /// Continuous quiet observation window before suggesting a removal review.
    pub usage_dormancy_days: u32,
    pub intelligence_sources: std::collections::BTreeMap<String, String>,
    pub mitigation_catalog: std::collections::BTreeMap<String, crate::mitigation::Recipe>,
    /// Poll cadence while a session is mid-planning (burst loop).
    pub planning_poll_secs: u64,
    /// Re-assess cadence: a new session is started this many seconds after
    /// the last completed one. Zero disables automatic reassessment.
    pub session_interval_secs: u64,
    /// Optional on-disk override for the compiled-in policy ruleset.
    pub policy_path: Option<PathBuf>,
    /// Optional on-disk override for prompts/{system.md,correction.md}.
    pub prompts_dir: Option<PathBuf>,
    pub llm: LlmConfig,
    /// Additional operator-approved endpoints. Each has independent credentials.
    pub llm_profiles: std::collections::BTreeMap<String, LlmConfig>,
    /// Optional periodic "processes" probe fan-out.
    pub probe: ProbeConfig,
    /// Fleet-wide blast-radius controls.
    pub blast: crate::blast::BlastConfig,
    /// Dead-agent detection (an agent that stopped polling).
    pub silence: SilenceConfig,
    /// Certificate expiry warning lead time.
    pub certs: CertConfig,
    /// Command-output / audit pruning. Off by default.
    pub retention: RetentionConfig,
}

/// Silence detection: how long an agent may go unheard before the node calls
/// it dead. An agent reports on its own poll cadence, so "unheard" is only
/// meaningful relative to `poll_interval_secs` — an absolute timeout would
/// flag every host on a slow-polling install and detect nothing on a fast one.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SilenceConfig {
    /// Run the detector at all. False leaves the silence gauge at 0 and the
    /// audit log without `agent.silent` rows.
    pub enabled: bool,
    /// Flag an agent after this many missed advertised polls
    /// (`missed_polls` × `poll_interval_secs`). The default of 3 tolerates one
    /// dropped connection and one slow poll before crying wolf.
    pub missed_polls: u32,
    /// How often to sweep for newly-silent and recovered agents.
    pub check_interval_secs: u64,
}

impl Default for SilenceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            missed_polls: 3,
            check_interval_secs: 60,
        }
    }
}

/// Certificate expiry warnings. Agents renew themselves well before the leaf
/// expires (see crates/agent/src/run.rs), so a certificate inside the lead
/// window means renewal is *not* working — the failure a fleet-wide sweep is
/// meant to surface before the whole estate's mTLS dies at once.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CertConfig {
    /// Warn about certificates expiring within this many days. 0 disables.
    pub warn_within_days: i64,
}

impl Default for CertConfig {
    fn default() -> Self {
        Self {
            warn_within_days: 30,
        }
    }
}

/// Retention pruning. Disabled by default: pruning is destructive and an
/// existing install should opt in after deciding how much history it needs.
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(default)]
pub struct RetentionConfig {
    /// Run the daily pruning pass.
    pub enabled: bool,
    /// Delete instruction results (stdout/stderr — the fastest-growing table,
    /// up to 256 KiB each) older than this many days. 0 keeps forever.
    pub results_days: u32,
    /// Delete terminal instructions older than this many days. 0 keeps
    /// forever. In-flight instructions are never touched.
    pub instructions_days: u32,
    /// Delete audit_log rows older than this many days. **0 (the default)
    /// keeps them forever**, and that is the intended setting: `audit_log` is
    /// the compliance record of what the fleet was told to do, not command
    /// output, and it must not be swept away by the same policy as stdout.
    /// Set a non-zero value only when a regulator or a data-retention policy
    /// requires it.
    pub audit_days: u32,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        // `enabled: false` — pruning never runs until an operator asks for it.
        Self {
            enabled: false,
            results_days: 90,
            instructions_days: 180,
            audit_days: 0,
        }
    }
}

/// Scheduled probe fan-out. `interval_secs` 0 (the default) disables the
/// background task; `[probe]` is optional in TOML so existing configs parse.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct ProbeConfig {
    /// Fire a "processes" probe at all active agents this often. 0 disables.
    pub interval_secs: u64,
}

/// Which reasoning backend the planner drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LlmProvider {
    /// Local OpenAI-compatible server (llama.cpp). The default.
    #[default]
    Llama,
    /// The Claude CLI (`claude -p`), used as a tool-free reasoning oracle.
    Claude,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LlmConfig {
    /// Reasoning backend: `llama` (default) or `claude`.
    pub provider: LlmProvider,
    /// Explicit consent for non-loopback endpoints or the Claude CLI.
    pub allow_external_processing: bool,
    /// llama backend: OpenAI-compatible base URL. The client POSTs to
    /// `{base_url}/v1/chat/completions`, so include any path prefix the
    /// provider needs (e.g. `https://inference.hetzner.com/api`).
    pub base_url: String,
    /// llama backend: bearer token for hosted OpenAI-compatible endpoints.
    /// Sent as `Authorization: Bearer <key>`; `None` for an unauthenticated
    /// local server. Prefer the AINGUARD_LLM_API_KEY env var over the file.
    #[serde(default)]
    pub api_key: Option<String>,
    /// llama backend: disable a reasoning model's thinking preamble. Sets
    /// `chat_template_kwargs.enable_thinking = false` so the whole token
    /// budget goes to the JSON contract instead of reasoning tokens.
    #[serde(default)]
    pub disable_thinking: bool,
    /// llama backend: request prompt caching (llama.cpp extension). Strict
    /// OpenAI-compatible gateways reject unknown properties — set this to
    /// `false` for hosted endpoints that validate the payload.
    pub cache_prompt: bool,
    /// Model id. For `llama` the served model name; for `claude` the CLI
    /// `--model` (empty ⇒ the CLI's default model).
    pub model: String,
    /// llama backend: sampling temperature.
    pub temperature: f32,
    /// llama backend: response token cap.
    pub max_tokens: u32,
    /// Per-turn wall-clock budget for the backend call (both providers).
    pub timeout_secs: u64,
    pub max_prompt_chars: usize,
    /// Hard cap of planner turns per session before it stalls.
    pub max_turns: u32,
    /// Hard cap of policy/parse rejections per session before it stalls.
    pub max_rejections: u32,
    /// Rolling prompt window: newest turns rendered in full-ish.
    pub window_turns: usize,
    /// claude backend: path to (or name of) the `claude` executable.
    pub claude_bin: String,
}

impl LlmConfig {
    pub fn external_processing(&self) -> bool {
        if self.provider == LlmProvider::Claude {
            return true;
        }
        let Ok(url) = reqwest::Url::parse(&self.base_url) else {
            return true;
        };
        !url.host_str().is_some_and(|host| {
            host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|addr| addr.is_loopback())
        })
    }

    pub fn validate_processing(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.allow_external_processing || !self.external_processing(),
            "Review provider data handling and set [llm] allow_external_processing = true for Claude or non-loopback inference"
        );
        Ok(())
    }
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            provider: LlmProvider::Llama,
            allow_external_processing: false,
            base_url: "http://127.0.0.1:8080".into(),
            api_key: None,
            disable_thinking: false,
            cache_prompt: true,
            model: "local".into(),
            temperature: 0.2,
            max_tokens: 900,
            timeout_secs: 180,
            max_prompt_chars: 12_000,
            max_turns: 60,
            max_rejections: 3,
            window_turns: 12,
            claude_bin: "claude".into(),
        }
    }
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            database_url: String::new(),
            ca_dir: PathBuf::from("/etc/ainguard-node"),
            listen_agent: "0.0.0.0:8443".parse().unwrap(),
            listen_enroll: "0.0.0.0:8444".parse().unwrap(),
            listen_web: None,
            web_token: None,
            poll_interval_secs: 300,
            usage_dormancy_days: 30,
            intelligence_sources: Default::default(),
            mitigation_catalog: Default::default(),
            planning_poll_secs: 5,
            session_interval_secs: 0,
            policy_path: None,
            prompts_dir: None,
            llm: LlmConfig::default(),
            llm_profiles: Default::default(),
            probe: ProbeConfig::default(),
            blast: crate::blast::BlastConfig::default(),
            silence: SilenceConfig::default(),
            certs: CertConfig::default(),
            retention: RetentionConfig::default(),
        }
    }
}

impl NodeConfig {
    /// Load from `path` if given (or /etc/ainguard-node/node.toml if it
    /// exists), then apply env overrides.
    pub fn load(path: Option<PathBuf>) -> anyhow::Result<Self> {
        let path = path.or_else(|| {
            let p = PathBuf::from("/etc/ainguard-node/node.toml");
            p.exists().then_some(p)
        });
        let mut cfg = match path {
            Some(p) => {
                let text = std::fs::read_to_string(&p)
                    .map_err(|e| anyhow::anyhow!("reading {}: {e}", p.display()))?;
                toml::from_str::<NodeConfig>(&text)
                    .map_err(|e| anyhow::anyhow!("parsing {}: {e}", p.display()))?
            }
            None => NodeConfig::default(),
        };
        if let Ok(url) = std::env::var("AINGUARD_DATABASE_URL") {
            cfg.database_url = url;
        }
        if let Ok(dir) = std::env::var("AINGUARD_NODE_DIR") {
            cfg.ca_dir = PathBuf::from(dir);
        }
        if let Ok(url) = std::env::var("AINGUARD_LLM_URL") {
            cfg.llm.base_url = url;
        }
        if let Ok(key) = std::env::var("AINGUARD_LLM_API_KEY") {
            cfg.llm.api_key = (!key.is_empty()).then_some(key);
        }
        if let Ok(secs) = std::env::var("AINGUARD_PROBE_INTERVAL_SECS") {
            cfg.probe.interval_secs = secs.parse().map_err(|e| {
                anyhow::anyhow!("AINGUARD_PROBE_INTERVAL_SECS {secs:?} is not an integer: {e}")
            })?;
        }
        if let Ok(addr) = std::env::var("AINGUARD_WEB_ADDR") {
            cfg.listen_web = if addr.is_empty() {
                None
            } else {
                Some(addr.parse().map_err(|e| {
                    anyhow::anyhow!("AINGUARD_WEB_ADDR {addr:?} is not a socket address: {e}")
                })?)
            };
        }
        if let Ok(token) = std::env::var("AINGUARD_WEB_TOKEN") {
            cfg.web_token = Some(token);
        }
        Ok(cfg)
    }

    pub fn validate_service(&self) -> anyhow::Result<()> {
        for (name, r) in &self.mitigation_catalog {
            anyhow::ensure!(
                !name.is_empty() && name.len() <= 100 && r.valid(),
                "Invalid mitigation recipe: {name}"
            );
        }
        for (name, url) in &self.intelligence_sources {
            let endpoint = reqwest::Url::parse(url)
                .map_err(|_| anyhow::anyhow!("Invalid advisory source URL"))?;
            anyhow::ensure!(
                !name.trim().is_empty()
                    && !name.starts_with("manual:")
                    && !name.starts_with("archive:")
                    && crate::intelligence::feeds::valid_endpoint(name, url)
                    && name.len() <= 80
                    && endpoint.scheme() == "https"
                    && endpoint.username().is_empty()
                    && endpoint.password().is_none(),
                "Use named HTTPS intelligence sources without embedded credentials"
            );
        }
        if let Some(addr) = self.listen_web {
            anyhow::ensure!(addr.ip().is_loopback(), "listen_web must use loopback");
            let token = self.web_token.as_deref().unwrap_or_default();
            anyhow::ensure!(
                token.len() >= 32 && token.bytes().all(|b| b.is_ascii_graphic()),
                "Set web_token or AINGUARD_WEB_TOKEN to a random token of at least 32 printable ASCII characters without spaces, or disable listen_web"
            );
        }
        anyhow::ensure!(
            self.blast.max_concurrent_change >= 0,
            "max_concurrent_change cannot be negative"
        );
        self.llm.validate_processing()
    }

    pub fn load_prompt(&self, name: &str, default: &'static str) -> String {
        if let Some(dir) = &self.prompts_dir {
            let p = dir.join(name);
            if let Ok(text) = std::fs::read_to_string(&p) {
                return text;
            }
        }
        default.to_string()
    }
}

#[cfg(test)]
mod defaults_tests {
    use super::*;

    #[test]
    fn console_requires_an_explicit_token() {
        let mut cfg = NodeConfig::default();
        assert!(cfg.database_url.is_empty());
        assert!(cfg.validate_service().is_ok());
        cfg.listen_web = Some("127.0.0.1:8445".parse().unwrap());
        assert!(cfg.validate_service().is_err());
        for value in ["change-me", "", &" ".repeat(32)] {
            cfg.web_token = Some(value.into());
            assert!(cfg.validate_service().is_err());
        }
        cfg.web_token = Some("a".repeat(32));
        assert!(cfg.validate_service().is_ok());
        cfg.listen_web = Some("0.0.0.0:8445".parse().unwrap());
        assert!(cfg.validate_service().is_err());
    }

    #[test]
    fn example_requires_setup_and_limits_automation() {
        let cfg: NodeConfig =
            toml::from_str(include_str!("../../../config/node.example.toml")).unwrap();
        assert!(cfg.database_url.is_empty());
        assert!(cfg.validate_service().is_err());
        assert_eq!(cfg.session_interval_secs, 0);
        assert_eq!(cfg.probe.interval_secs, 0);
        assert_eq!(cfg.blast.max_concurrent_change, 1);
        assert!(!cfg.llm.allow_external_processing);
    }

    #[test]
    fn external_processing_requires_consent() {
        let mut llm = LlmConfig::default();
        for url in ["http://127.0.0.1:8080", "http://localhost", "http://[::1]"] {
            llm.base_url = url.into();
            assert!(llm.validate_processing().is_ok());
        }
        llm.base_url = "https://model.example".into();
        assert!(llm.validate_processing().is_err());
        llm.base_url = "http://localhost".into();
        llm.provider = LlmProvider::Claude;
        assert!(llm.validate_processing().is_err());
        llm.allow_external_processing = true;
        assert!(llm.validate_processing().is_ok());
    }
}
