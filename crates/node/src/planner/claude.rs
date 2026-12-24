//! Claude CLI planner backend.
//!
//! The node shells out to `claude -p` and uses it **strictly as a reasoning
//! oracle**: it proposes ONE command per turn as the contract JSON, exactly
//! like the llama backend. That command is not run here — it still passes the
//! node policy gate, waits for operator approval where the mode requires it,
//! and is executed only by the managed agent under its own client-side policy.
//!
//! The CLI is given NO tools and NO shell, defence-in-depth in four layers:
//!   1. `--system-prompt` fully *replaces* Claude Code's default agent prompt,
//!      so there is no "you are a coding agent, use your tools" framing — the
//!      planner prompt is the entire system prompt.
//!   2. A node-appended boundary clause states plainly it has no tools.
//!   3. Every execution/mutation tool is passed to `--disallowed-tools`, and we
//!      never use `--dangerously-skip-permissions` or a bypass permission mode,
//!      so in non-interactive print mode any tool call is denied outright.
//!   4. The child runs in a dedicated empty scratch dir with no `--add-dir`, so
//!      it has nothing local to read even if a future change loosened policy.
//!
//! Only the final assistant text (the JSON contract) is consumed, via the
//! `--output-format json` envelope's `result` field.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, anyhow};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use super::backend::Breaker;

/// Tools the reasoning call must never touch. Belt-and-suspenders on top of the
/// full system-prompt override and the non-interactive denial of any tool that
/// is not explicitly allowed.
const DENIED_TOOLS: &[&str] = &[
    "Bash",
    "Edit",
    "Write",
    "MultiEdit",
    "NotebookEdit",
    "Read",
    "Glob",
    "Grep",
    "WebFetch",
    "WebSearch",
    "Task",
    "Agent",
];

pub struct ClaudeClient {
    bin: String,
    /// Empty string ⇒ let the CLI pick its default model.
    model: String,
    scratch_dir: PathBuf,
    timeout: Duration,
    pub(super) breaker: Breaker,
}

/// The subset of the `--output-format json` envelope we depend on. Missing or
/// extra fields are tolerated (`serde(default)`, no `deny_unknown_fields`) so a
/// CLI upgrade that adds envelope keys does not break planning.
#[derive(serde::Deserialize)]
struct ResultEnvelope {
    #[serde(default)]
    usage: serde_json::Value,
    #[serde(default)]
    result: String,
    #[serde(default)]
    is_error: bool,
    #[serde(default)]
    subtype: String,
    #[serde(default)]
    permission_denials: Vec<serde_json::Value>,
}

impl ClaudeClient {
    pub fn new(bin: &str, model: &str, timeout_secs: u64) -> anyhow::Result<Self> {
        let scratch_dir = std::env::temp_dir().join("ainguard-claude");
        std::fs::create_dir_all(&scratch_dir)
            .with_context(|| format!("creating claude scratch dir {}", scratch_dir.display()))?;
        Ok(Self {
            bin: bin.to_string(),
            model: model.to_string(),
            scratch_dir,
            timeout: Duration::from_secs(timeout_secs.max(1)),
            breaker: Breaker::new(),
        })
    }

    pub async fn chat(&self, system: &str, user: &str) -> anyhow::Result<String> {
        if let Err(secs) = self.breaker.check() {
            return Err(anyhow!("claude backend circuit open for {secs}s more"));
        }
        match self.invoke(system, user).await {
            Ok(text) => {
                self.breaker.record_success();
                Ok(text)
            }
            Err(e) => {
                self.breaker.record_failure();
                Err(e)
            }
        }
    }

    pub(super) async fn invoke(&self, system: &str, user: &str) -> anyhow::Result<String> {
        let guarded_system = format!(
            "{system}\n\n# Execution boundary (node-enforced)\n\
             You have NO tools and NO shell. Never attempt to run, read, write, or fetch \
             anything yourself. Your ONLY output is the single JSON object described above; \
             the node executes the command on the managed asset, not you."
        );

        let mut cmd = Command::new(&self.bin);
        cmd.arg("-p")
            .arg("--output-format")
            .arg("json")
            .arg("--system-prompt")
            .arg(&guarded_system)
            .arg("--exclude-dynamic-system-prompt-sections")
            .arg("--max-turns")
            .arg("2")
            .current_dir(&self.scratch_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if !self.model.trim().is_empty() {
            cmd.arg("--model").arg(&self.model);
        }
        // Variadic flag last so nothing after it is mistaken for a tool name.
        cmd.arg("--disallowed-tools");
        for t in DENIED_TOOLS {
            cmd.arg(t);
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawning {}", self.bin))?;

        // Feed the user turn on stdin (no arg-length or shell-quoting limits).
        // Write concurrently with draining output so a large prompt can never
        // deadlock against a child that starts emitting before reading stdin.
        let mut stdin = child.stdin.take().expect("stdin piped");
        let user_bytes = user.as_bytes().to_vec();
        let writer = tokio::spawn(async move {
            let _ = stdin.write_all(&user_bytes).await;
            let _ = stdin.shutdown().await;
        });

        let output = match tokio::time::timeout(self.timeout, child.wait_with_output()).await {
            Ok(o) => o.context("waiting on claude")?,
            Err(_) => {
                writer.abort();
                return Err(anyhow!(
                    "claude timed out after {}s",
                    self.timeout.as_secs()
                ));
            }
        };
        let _ = writer.await;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow!(
                "claude exited with {}: {}",
                output.status,
                tail(&stderr, 500)
            ));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let env: ResultEnvelope = serde_json::from_str(stdout.trim())
            .with_context(|| format!("parsing claude json envelope ({} bytes)", stdout.len()))?;

        crate::monitoring::tokens(&env.usage);
        if !env.permission_denials.is_empty() {
            // Should never happen given the sandbox; loud if it ever does.
            tracing::warn!(
                count = env.permission_denials.len(),
                "claude planner attempted a tool call; denied by sandbox"
            );
        }
        if env.is_error || (!env.subtype.is_empty() && env.subtype != "success") {
            return Err(anyhow!("claude reported error (subtype={})", env.subtype));
        }
        if env.result.trim().is_empty() {
            return Err(anyhow!("claude returned an empty result"));
        }
        Ok(env.result)
    }
}

/// Last `n` chars of `s`, trimmed — for surfacing a CLI error tail without
/// splitting a multi-byte char.
fn tail(s: &str, n: usize) -> String {
    let s = s.trim();
    let count = s.chars().count();
    if count <= n {
        return s.to_string();
    }
    s.chars().skip(count - n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_ENVELOPE: &str = r#"{"type":"result","subtype":"success","is_error":false,"permission_denials":[],"result":"{\"phase\":\"recon\",\"next_command\":\"cat /etc/os-release\",\"done\":false}","session_id":"abc","total_cost_usd":0.01}"#;

    #[test]
    fn extracts_result_from_envelope() {
        let env: ResultEnvelope = serde_json::from_str(SAMPLE_ENVELOPE).unwrap();
        assert!(!env.is_error);
        assert_eq!(env.subtype, "success");
        assert!(env.result.contains("cat /etc/os-release"));
    }

    #[test]
    fn tail_keeps_last_chars() {
        assert_eq!(tail("  hello world  ", 5), "world");
        assert_eq!(tail("short", 100), "short");
    }

    /// ETXTBSY, "Text file busy" — 26 on Linux and macOS.
    #[cfg(unix)]
    const ETXTBSY: i32 = 26;

    #[cfg(unix)]
    fn is_text_file_busy(err: &anyhow::Error) -> bool {
        err.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error)
                == Some(ETXTBSY)
        })
    }

    /// Run one `chat` against stub `bin`, retrying a spawn that failed with
    /// `ETXTBSY`.
    ///
    /// `Command::spawn` is fork+exec, and the write descriptor of the stub this
    /// test just wrote is closed in the child at *exec* (`CLOEXEC`), not at
    /// fork. So while any other test thread sits between its own fork and its
    /// exec, that child holds a copy of our descriptor — and our `execve` then
    /// sees a file that is still open for writing and fails with "Text file
    /// busy". The window is the microseconds between another thread's fork and
    /// exec, which is why this shows up as an intermittent failure under the
    /// parallel test runner and never with `--test-threads=1`.
    ///
    /// Retried rather than serialised: any concurrent spawn in this binary can
    /// cause it, including the `ask_translate` tests that shell out to `sh -n`,
    /// so a lock against one known rival would only narrow the window. Only
    /// `ETXTBSY` is retried — a blanket loop would turn a genuine failure (a
    /// missing interpreter, a bad shebang) into a slow one.
    ///
    /// Every attempt builds a **fresh** client, and that is load-bearing rather
    /// than tidiness. `chat` records the failed spawn in its circuit breaker,
    /// which opens for 120s on the first failure, so retrying on the same
    /// client would return "circuit open" instead of re-running the spawn and
    /// the retry would never take effect. Opening on an unreachable backend is
    /// the right production behaviour — in a real deployment the CLI is an
    /// installed binary we never write, so `ETXTBSY` cannot arise there; it is
    /// an artifact of a test that writes the program it is about to run. The
    /// breaker is per-client, so a new client is a new backend session and the
    /// transient failure is correctly forgotten.
    #[cfg(unix)]
    async fn chat_retrying_text_busy(
        bin: &str,
        system: &str,
        user: &str,
    ) -> anyhow::Result<String> {
        for _ in 0..100 {
            let client = ClaudeClient::new(bin, "", 30).expect("constructing stub client");
            match client.chat(system, user).await {
                Err(e) if is_text_file_busy(&e) => {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                other => return other,
            }
        }
        ClaudeClient::new(bin, "", 30)
            .expect("constructing stub client")
            .chat(system, user)
            .await
    }

    // End-to-end plumbing test against a stub standing in for the real CLI:
    // stdin drain, envelope parse, and the model/no-model arg paths, with no
    // network or auth. Unix-only (shebang script).
    #[cfg(unix)]
    #[tokio::test]
    async fn invokes_stub_binary_and_returns_result() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("ainguard-claude-stub-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let stub = dir.join("claude-stub.sh");
        {
            let mut f = std::fs::File::create(&stub).unwrap();
            // Drain stdin, then emit a fixed success envelope on stdout.
            f.write_all(
                b"#!/bin/sh\ncat >/dev/null\nprintf '%s' '{\"is_error\":false,\"subtype\":\"success\",\"result\":\"{\\\"phase\\\":\\\"recon\\\",\\\"next_command\\\":\\\"uname -a\\\",\\\"done\\\":false}\"}'\n",
            )
            .unwrap();
            f.set_permissions(std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }

        let out = chat_retrying_text_busy(stub.to_str().unwrap(), "system prompt", "user turn")
            .await
            .unwrap();
        assert!(out.contains("uname -a"), "got: {out}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn nonzero_exit_is_an_error() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("ainguard-claude-fail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let stub = dir.join("claude-fail.sh");
        {
            let mut f = std::fs::File::create(&stub).unwrap();
            f.write_all(b"#!/bin/sh\ncat >/dev/null\necho 'not logged in' >&2\nexit 1\n")
                .unwrap();
            f.set_permissions(std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }

        let err = chat_retrying_text_busy(stub.to_str().unwrap(), "s", "u")
            .await
            .unwrap_err();
        // `{:#}` walks the anyhow chain: `Display` alone prints only the
        // outermost context ("spawning …"), which hides the underlying errno
        // and makes a failure here impossible to diagnose from CI output.
        assert!(err.to_string().contains("not logged in"), "got: {err:#}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
