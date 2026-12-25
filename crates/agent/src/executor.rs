//! Command execution: POSIX sh or native Windows cmd with a hard timeout and capped,
//! concurrently-drained stdout/stderr.
//!
//! Output is capped at [`OUTPUT_CAP`] bytes per stream. Reading both streams
//! concurrently is not optional: a child that fills the stderr pipe while we
//! are still reading stdout (or vice versa) would deadlock.
//!
//! # Process groups
//!
//! The shell is spawned as the leader of its own process group
//! (`setpgid(0, 0)` in `pre_exec`), and the timeout path SIGKILLs the whole
//! group. Killing only the direct child was not enough: the commands this
//! agent runs as root are exactly the ones that fork — `apt-get`, `systemctl`,
//! a daemonizing helper — and a grandchild that outlives the timeout keeps
//! running as orphaned root with nobody holding its pipes. (That is also why
//! the drain tasks below need a grace period at all.) A side effect worth
//! knowing: the child no longer sits in the agent's group, so a stray signal
//! to the agent's group cannot take a command down mid-flight.

use anyhow::{Context, Result};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

/// Per-stream output cap (256 KiB).
pub const OUTPUT_CAP: u64 = 256 * 1024;

/// Grace period for the output-drain tasks after the child has been reaped.
/// Guards against grandchildren that inherited the pipe fds keeping them
/// open after the direct child died. With the group killed on timeout this
/// is a bound on a pathological case, not the normal path.
const DRAIN_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Default)]
pub struct ExecResult {
    /// None when the command timed out or was killed.
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub duration_ms: u64,
}

pub async fn run(command: &str, timeout_secs: u64) -> Result<ExecResult> {
    let start = Instant::now();
    #[cfg(not(windows))]
    let mut cmd = {
        let mut shell = Command::new("sh");
        shell.args(["-c", command]);
        shell
    };
    #[cfg(windows)]
    let mut cmd = {
        // Start PowerShell itself for the planner's canonical form. No cmd.exe
        // wrapper (or orphaned interpreter holding the output pipes on timeout).
        if let Some(script) = command
            .strip_prefix("powershell.exe -NoProfile -Command \"")
            .and_then(|s| s.strip_suffix('"'))
            .filter(|s| !s.contains('"'))
        {
            let mut ps = Command::new("powershell.exe");
            ps.args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ]);
            ps
        } else {
            let mut shell = Command::new("cmd.exe");
            shell
                .args(["/D", "/S", "/C"])
                .raw_arg(format!("\"{command}\""));
            shell
        }
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Backstop only — see the residual gap in the module docs. A drop
        // runs no code, so this cannot kill grandchildren; the timeout path
        // below is what actually reaps the group, and systemd's
        // KillMode=control-group (deploy/ainguard-agent.service) is the net
        // for the case where this process dies without reaching it.
        .kill_on_drop(true);
    // SAFETY: pre_exec runs in the forked child between fork and exec, where
    // the only async-signal-safe work permitted is a raw syscall. setpgid is
    // one, and it touches no allocator or lock state.
    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(|| {
            // Own process group: pgid == this child's pid, so the parent can
            // killpg(2) the whole tree it is about to create. Failure here
            // (e.g. a pid already taken as a pgid) leaves us with a child in
            // the agent's group — the kill path then degrades to signalling
            // the direct child, which is the pre-existing behaviour.
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .context("starting platform command interpreter")?;
    // Valid until the child is reaped: with setpgid above, the pid IS the
    // pgid. Taken now because `Child::id` reports None after `wait`.
    // Windows: no process groups — the timeout path can only signal the
    // direct child (see below).
    #[cfg(unix)]
    let pgid = child.id().map(|pid| pid as libc::pid_t);

    let stdout = child.stdout.take().expect("stdout is piped");
    let stderr = child.stderr.take().expect("stderr is piped");
    let mut out_task = tokio::spawn(read_capped(stdout));
    let mut err_task = tokio::spawn(read_capped(stderr));

    let (timed_out, exit_code) =
        match tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait()).await {
            Ok(status) => (false, status.context("waiting on child")?.code()),
            Err(_) => {
                // Hard timeout: SIGKILL the group, then reap the direct child.
                // Order matters — group first (while the leader is still a
                // zombie pinning the pgid, so the id cannot be recycled out
                // from under us), reap second.
                #[cfg(unix)]
                match pgid {
                    Some(pgid) => {
                        // SAFETY: pgid came from our own child, which is
                        // unreaped and therefore still a member of this group.
                        unsafe { libc::killpg(pgid, libc::SIGKILL) };
                    }
                    // Unreachable in practice (id is Some until wait), but
                    // fall back to signalling the child alone rather than
                    // leaking it entirely.
                    None => {
                        let _ = child.start_kill();
                    }
                }
                // Windows has no process groups: best effort on the direct
                // child (cmd.exe), grandchildren are not reachable.
                #[cfg(windows)]
                let _ = child.start_kill();
                let _ = child.wait().await;
                (true, None)
            }
        };

    // The pipes close once the child is dead; drain tasks should finish
    // immediately. Bound the wait anyway (see DRAIN_GRACE).
    let (out, err) = match tokio::time::timeout(DRAIN_GRACE, async {
        tokio::join!(&mut out_task, &mut err_task)
    })
    .await
    {
        Ok((out, err)) => (out.ok().and_then(Result::ok), err.ok().and_then(Result::ok)),
        Err(_) => {
            out_task.abort();
            err_task.abort();
            (None, None)
        }
    };

    let duration_ms = start.elapsed().as_millis() as u64;
    let (stdout, out_trunc) = out.unwrap_or_default();
    let (stderr, err_trunc) = err.unwrap_or_default();
    Ok(ExecResult {
        exit_code,
        timed_out,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        truncated: out_trunc || err_trunc,
        duration_ms,
    })
}

/// Read a stream to EOF, stopping at [`OUTPUT_CAP`] bytes. The boolean is
/// the truncation flag — approximated as "we hit the cap exactly", since a
/// stream shorter than the cap ends below it.
async fn read_capped<R: AsyncRead + Unpin>(reader: R) -> std::io::Result<(Vec<u8>, bool)> {
    let mut limited = reader.take(OUTPUT_CAP);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf).await?;
    let truncated = buf.len() as u64 == OUTPUT_CAP;
    Ok((buf, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[tokio::test]
    async fn native_windows_command() {
        let r = run(
            r#"powershell.exe -NoProfile -Command "Write-Output 'hello'""#,
            // Windows runners can take tens of seconds to cold-start PowerShell.
            90,
        )
        .await
        .unwrap();
        assert!(!r.timed_out, "PowerShell timed out: {r:?}");
        assert_eq!(r.exit_code, Some(0), "{r:?}");
        assert_eq!(r.stdout.trim(), "hello");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn native_cmd_builtin() {
        let r = run("echo hello", 15).await.unwrap();
        assert_eq!(r.exit_code, Some(0), "{r:?}");
        assert_eq!(r.stdout.trim(), "hello");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn captures_exit_code_and_streams() {
        let r = run("echo hello; echo oops >&2; exit 3", 10).await.unwrap();
        assert_eq!(r.exit_code, Some(3));
        assert_eq!(r.stdout.trim(), "hello");
        assert_eq!(r.stderr.trim(), "oops");
        assert!(!r.timed_out);
        assert!(!r.truncated);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_kills_and_reports() {
        let start = Instant::now();
        let r = run("sleep 5", 1).await.unwrap();
        assert!(r.timed_out);
        assert_eq!(r.exit_code, None);
        // 1s timeout + drain grace; must be well under the 5s sleep.
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn output_is_capped_and_flagged() {
        // 300 KB of 'x' — 44 KB over the 256 KiB cap.
        let r = run("head -c 300000 /dev/zero | tr '\\0' 'x'", 10)
            .await
            .unwrap();
        assert!(!r.timed_out);
        assert!(r.truncated);
        assert_eq!(r.stdout.len(), OUTPUT_CAP as usize);
        assert!(r.stdout.bytes().all(|b| b == b'x'));
    }

    /// The timeout must take the whole process group, not just the direct
    /// child: the backgrounded `sleep 300` is exactly the grandchild that
    /// used to survive the timeout as an orphaned root process.
    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_kills_the_whole_process_group() {
        // A shell-safe name: anything with spaces, parentheses or quotes would
        // be re-parsed by `sh` as syntax rather than as a redirect target.
        let stat_path =
            std::env::temp_dir().join(format!("ainguard-pgid-{}.stat", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_file(&stat_path);
        // `cat /proc/self/stat` records the pgid of the group it runs in —
        // which is the shell's new group, since cat inherits it. The
        // backgrounded sleep keeps a second member of that group alive.
        let cmd = format!(
            "cat /proc/self/stat > {} ; sleep 300 & sleep 300",
            stat_path.display()
        );
        let r = run(&cmd, 1).await.unwrap();
        assert!(r.timed_out);

        let stat = std::fs::read_to_string(&stat_path).expect("child recorded its /proc stat");
        let _ = std::fs::remove_file(&stat_path);
        let pgid = parse_pgrp(&stat).expect("pgrp field of /proc/self/stat");
        // Without the setpgid in `run`, the child would still sit in OUR
        // group, the probe below would find that group (alive, obviously),
        // and the test would be vacuous. Pin that down first.
        let own_pgid = unsafe { libc::getpgrp() };
        assert_ne!(
            pgid, own_pgid,
            "child did not get its own process group (pgid {pgid} == agent's {own_pgid})"
        );

        // A SIGKILLed grandchild lingers as a zombie until init reaps it, and
        // a zombie still counts as a member of its group, so probe with a
        // short deadline instead of asserting the instant run() returns.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            // Signal 0 delivers nothing; it only probes for the group.
            let gone = unsafe { libc::killpg(pgid, 0) } == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
            if gone {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "process group {pgid} outlived the 1s timeout — members survived the kill"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Field 5 (pgrp) of a `/proc/<pid>/stat` line. The comm field is
    /// parenthesised and may itself contain spaces or parens, so parse from
    /// the last ')' rather than by counting fields from the left.
    #[cfg(unix)]
    fn parse_pgrp(stat: &str) -> Option<i32> {
        let rest = stat.rsplit_once(')')?.1;
        let mut fields = rest.split_whitespace();
        fields.next()?; // state
        fields.next()?; // ppid
        fields.next()?.parse().ok() // pgrp
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stderr_flood_does_not_deadlock() {
        // More stderr than a pipe buffer, while stdout stays chatty too:
        // concurrent draining must let the child exit.
        // We write 200,000 bytes directly to stderr without buffering issues from pipeline forks.
        let r = run("head -c 200000 /dev/zero | tr '\\0' 'e' >&2; echo done", 10)
            .await
            .unwrap();
        assert_eq!(r.exit_code, Some(0));
        assert_eq!(r.stdout.trim(), "done");
        assert_eq!(r.stderr.len(), 200_000);
    }
}
