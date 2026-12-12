//! Agent identity + configuration persisted under the state dir (default
//! `/etc/ainguard-agent`):
//!
//!   agent.key    0600  ECDSA P-256 private key (PKCS#8 PEM)
//!   agent.crt    0644  node-signed client certificate (PEM)
//!   ca.crt       0644  node CA certificate (PEM) — the mTLS trust anchor
//!   config.toml  0600  this file (contains the CA pin + node URLs)
//!   state.json   0600  runtime state (see state.rs)

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
// POSIX-only: unix file modes. On Windows, ownership is established by the
// account running the agent; nothing to do here.
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub const KEY_FILE: &str = "agent.key";
pub const CERT_FILE: &str = "agent.crt";
pub const CA_FILE: &str = "ca.crt";
pub const CONFIG_FILE: &str = "config.toml";
pub const STATE_FILE: &str = "state.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    /// Base URL of the node's mTLS agent API (no path), e.g.
    /// `https://node:8443`. Derived from the enroll URL at enrollment.
    pub node_url: String,
    /// The enrollment URL used (server-TLS listener, usually port 8444).
    /// Kept for diagnostics; enrollment never happens twice.
    pub enroll_url: String,
    /// Node-assigned identity; `None` until enrollment succeeds.
    pub agent_id: Option<Uuid>,
    /// Enforcement mode assigned at enrollment. The node is authoritative
    /// and may change it later; every checkin response carries the current
    /// value, so this is a diagnostic snapshot only.
    pub mode: Option<String>,
    pub poll_interval_secs: u64,
    /// Hash of the compiled-in policy ruleset at enrollment time
    /// (`PolicyEngine::hash`); `status` shows it next to the node-reported
    /// hash kept in state.json.
    pub policy_hash: String,
    /// `sha256:<hex>` pin of the node CA certificate — the enrollment-time
    /// trust anchor.
    pub ca_pin_sha256: String,
    /// Enrollment timestamp. v1 renewal heuristic: the agent crate has no
    /// x509 parser dependency, so instead of reading `not_after` out of
    /// agent.crt we renew when `now > enrolled_at + 300 days`. Node-issued
    /// certs carry 365-day validity (see node `ca.rs`), leaving ~65 days
    /// of margin.
    pub enrolled_at: Option<DateTime<Utc>>,
}

impl AgentConfig {
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(CONFIG_FILE);
        let text =
            fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self).context("serializing config")?;
        write_private(&dir.join(CONFIG_FILE), text.as_bytes())
    }
}

pub fn key_path(dir: &Path) -> PathBuf {
    dir.join(KEY_FILE)
}
pub fn cert_path(dir: &Path) -> PathBuf {
    dir.join(CERT_FILE)
}
pub fn ca_path(dir: &Path) -> PathBuf {
    dir.join(CA_FILE)
}

/// Write key material / config: owner-only.
pub fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    fs::write(path, contents).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Write certificates: world-readable is fine (public material).
pub fn write_public(path: &Path, contents: &[u8]) -> Result<()> {
    fs::write(path, contents).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    Ok(())
}

/// Create the state dir (private) if needed, and refuse to enroll over an
/// existing identity.
pub fn prepare_enroll_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    if key_path(dir).exists() || dir.join(CONFIG_FILE).exists() {
        bail!(
            "{} already contains an enrolled agent; refusing to overwrite \
             (delete the directory first if you really mean to re-enroll — \
             the old identity stays on the node)",
            dir.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("ainguard-agent-cfg-{}", Uuid::new_v4()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn config_roundtrip() {
        let dir = tmpdir();
        let cfg = AgentConfig {
            node_url: "https://node:8443".into(),
            enroll_url: "https://node:8444".into(),
            agent_id: Some(Uuid::new_v4()),
            mode: Some("passive".into()),
            poll_interval_secs: 300,
            policy_hash: "0123456789abcdef".into(),
            ca_pin_sha256: format!("sha256:{}", "ab".repeat(32)),
            enrolled_at: Some(Utc::now()),
        };
        cfg.save(&dir).unwrap();
        let loaded = AgentConfig::load(&dir).unwrap();
        assert_eq!(loaded.node_url, cfg.node_url);
        assert_eq!(loaded.agent_id, cfg.agent_id);
        assert_eq!(loaded.poll_interval_secs, 300);
        #[cfg(unix)]
        {
            let mode = fs::metadata(dir.join(CONFIG_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        fs::remove_dir_all(&dir).ok();
    }
}
