//! Helpers shared by the `ainguard-node` integration tests.
//!
//! These tests drive the real binary (`assert_cmd`) exactly the way an
//! operator does — no library API is reachable because `ainguard-node` is a
//! binary-only crate, which is the right shape for a test that is supposed to
//! prove the *operator surface* works.

#![allow(dead_code)]

use assert_cmd::Command;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// A DSN pointing at a port nothing listens on. Commands that need the
/// database fail fast and loudly instead of hanging on a connect timeout, so
/// tests that must not touch Postgres stay hermetic and quick.
pub const DEAD_DSN: &str = "postgres://ainguard:ainguard@127.0.0.1:1/ainguard";

/// Scratch directory, removed on drop.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "ainguard-node-it-{tag}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).expect("create scratch dir");
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("chmod scratch dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Write a `node.toml` for a scratch CA directory and return its path.
///
/// The database URL is deliberately a dead port: CA-only commands must not
/// need a database, and this makes it obvious if one starts to.
pub fn write_node_config(dir: &Path, ca_dir: &Path, extra: &str) -> PathBuf {
    write_node_config_with_dsn(dir, ca_dir, DEAD_DSN, extra)
}

/// As [`write_node_config`], but against a real database. Used by the gated
/// tests, which are handed their DSN by `AINGUARD_TEST_DATABASE_URL` and write
/// it into the config file so `serve` and the CLI agree on the target.
pub fn write_node_config_with_dsn(dir: &Path, ca_dir: &Path, dsn: &str, extra: &str) -> PathBuf {
    let path = dir.join("node.toml");
    let text = format!(
        "ca_dir = {:?}\ndatabase_url = {:?}\n{extra}",
        ca_dir.display().to_string(),
        dsn
    );
    std::fs::write(&path, text).expect("write node.toml");
    path
}

/// `ainguard-node` bound to `config`, with every ambient `AINGUARD_*` override
/// stripped so a developer's shell cannot change what the test observes.
pub fn node_cmd(config: &Path) -> Command {
    let mut cmd = Command::cargo_bin("ainguard-node").expect("ainguard-node binary is built");
    cmd.arg("--config").arg(config);
    for var in [
        "AINGUARD_NODE_DIR",
        "AINGUARD_DATABASE_URL",
        "AINGUARD_LLM_URL",
        "AINGUARD_LLM_API_KEY",
        "AINGUARD_WEB_ADDR",
        "AINGUARD_WEB_TOKEN",
        "AINGUARD_PROBE_INTERVAL_SECS",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

pub struct Run {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Run {
    /// Combined output: assertions that only care that a phrase was said
    /// somewhere do not have to guess which stream carried it.
    pub fn all(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

pub fn run(cmd: &mut Command) -> Run {
    let out = cmd.output().expect("spawn ainguard-node");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// File mode bits (e.g. 0o600) for a path.
#[cfg(unix)]
pub fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path)
        .unwrap_or_else(|e| panic!("stat {}: {e}", path.display()))
        .permissions()
        .mode()
        & 0o777
}

/// The `sha256:<64 hex>` pin printed by `ca init` / `ca fingerprint`.
pub fn parse_pin(text: &str) -> Option<String> {
    text.split_whitespace()
        .find(|t| {
            t.starts_with("sha256:")
                && t.len() == 7 + 64
                && t[7..].chars().all(|c| c.is_ascii_hexdigit())
        })
        .map(|t| t.to_string())
}

/// The DSN the gated integration tests should use, or `None` when the
/// environment has no test database. Callers print a skip notice and return
/// so a CI run without a Postgres service stays green.
pub fn test_dsn(test_name: &str) -> Option<String> {
    match std::env::var("AINGUARD_TEST_DATABASE_URL") {
        Ok(dsn) if !dsn.trim().is_empty() => Some(dsn),
        _ => {
            println!(
                "SKIP {test_name}: AINGUARD_TEST_DATABASE_URL is not set. \
                 Start a database and re-run, e.g.\n    \
                 export AINGUARD_TEST_DATABASE_URL=postgres://ainguard:ainguard@127.0.0.1:5432/ainguard"
            );
            None
        }
    }
}
