//! The check-in loop: ask the node for work, re-validate every command
//! through the local policy engine (defense in depth — the node triages
//! too, but the agent never trusts the wire), execute, POST the result,
//! and — because of burst chaining — check in again immediately until the
//! node says Idle or SessionComplete, then sleep with ±20% jitter.
//!
//! Transport errors back off exponentially from 5s, capped at the idle
//! poll interval.

use ainguard_common::contract::Risk;
use ainguard_common::policy::{Decision, EvalContext, PolicyEngine};
use ainguard_common::protocol::{
    CheckinCommon, CheckinRequest, CheckinResponse, InstructionPayload, PROTOCOL_VERSION,
    RenewRequest, ResultSubmission,
};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{debug, error, info, warn};

use crate::client::MtlsClient;
use crate::config::{AgentConfig, ca_path, cert_path, key_path, write_private, write_public};
use crate::echo::EchoEngine;
use crate::executor::{self, ExecResult};
use crate::state::AgentState;

/// Fallback renewal heuristic, for a node too old to report `cert_not_after`
/// (protocol < v2). The agent crate has no x509 parser, so against such a
/// node the only reference point is `enrolled_at`: those nodes issue
/// 365-day certs (node `ca.rs`), so renew 300 days after enrollment, leaving
/// ~65 days of margin. This is precisely the duplicated-constant mismatch
/// that `cert_not_after` removes — it survives only because a fleet
/// mid-upgrade still has agents talking to un-upgraded nodes, and for those a
/// conservative date beats no renewal at all.
const RENEW_AFTER_DAYS: i64 = 300;

/// Validity the pre-v2 nodes issue (node `ca.rs`). Used only to date log
/// lines for those nodes, which report no expiry of their own.
const LEGACY_VALIDITY_DAYS: i64 = 365;

/// The node backdates `not_before` by a day (assets may lack an RTC), so the
/// certificate on disk has been valid a day longer than we have been
/// enrolled — the lifetime baseline has to subtract it.
const CERT_BACKDATE: chrono::Duration = chrono::Duration::days(1);

/// Renew once the remaining lifetime falls below `lifetime / RENEW_DIVISOR`.
/// A third of the lifetime is the retry window for a failed renewal (node
/// outage, skew, a rejected CSR), and unlike the old hardcoded pair it scales
/// automatically if the node ever shortens its validity.
const RENEW_DIVISOR: i32 = 3;

/// A failed renewal is worth shouting about once the cert is this close to
/// expiry: below it an operator may not see another startup log before every
/// checkin starts failing TLS, and the asset goes dark on its own.
const EXPIRY_ALARM_WINDOW: chrono::Duration = chrono::Duration::days(30);

const INITIAL_BACKOFF: Duration = Duration::from_secs(5);

pub struct RunOptions {
    pub dir: PathBuf,
    pub echo: Option<PathBuf>,
    pub dry_run: bool,
    pub once: bool,
    pub poll_interval_override: Option<u64>,
}

/// Facts probed once at startup (hostname is also sent on every checkin).
struct Probes {
    inventory: Option<crate::inventory::Inventory>,
    software: Option<crate::software::Reporter>,
    started: std::time::Instant,
    hostname: String,
    boot_id: String,
    /// The agent's own OS type (`std::env::consts::OS` — `windows`, `linux`,
    /// `macos`, ...). Sent at enrollment and on every checkin; the node
    /// stores it as ground truth so the planner stops assuming a Linux host.
    os: String,
    policy_ctx: EvalContext,
}

/// Everything one checkin iteration needs that is built once at startup and
/// stays constant for the life of the process. The per-iteration state
/// (`AgentState`, the skew warning flag) is passed separately: those two are
/// borrowed mutably, so folding them in here would make the two halves of the
/// agent's state one borrow and break the loop.
struct RunCtx<'a> {
    client: &'a MtlsClient,
    policy: &'a PolicyEngine,
    echo: Option<&'a EchoEngine>,
    dry_run: bool,
    probes: &'a Probes,
    dir: &'a Path,
}

pub async fn run_cmd(opts: RunOptions) -> Result<()> {
    let mut config =
        AgentConfig::load(&opts.dir).context("loading config.toml — is the agent enrolled?")?;
    let agent_id = config
        .agent_id
        .context("config.toml has no agent_id — enroll first")?;

    let policy = PolicyEngine::from_default().context("compiling built-in policy")?;
    let mut state = AgentState::load_or_new(
        &opts.dir,
        agent_id,
        config.poll_interval_secs,
        config.policy_hash.clone(),
    )?;
    if let Some(override_secs) = opts.poll_interval_override {
        state.poll_interval_secs = override_secs;
    }

    let echo = opts
        .echo
        .as_deref()
        .map(EchoEngine::from_file)
        .transpose()?;
    if echo.is_some() {
        info!("echo mode: instructions are answered from the map, nothing is executed");
    }
    if opts.dry_run {
        info!("dry-run mode: commands are logged and reported as succeeded, nothing is executed");
    }

    let mut client = MtlsClient::new(&opts.dir, &config.node_url)?;

    let probes = Probes {
        software: opts
            .dir
            .join("software-inventory.enabled")
            .is_file()
            .then(|| {
                crate::software::Reporter::start(opts.dir.join("package-paths.enabled").is_file())
            }),
        inventory: opts
            .dir
            .join("system-profile.enabled")
            .is_file()
            .then(crate::inventory::Inventory::new),
        started: std::time::Instant::now(),
        hostname: detect_hostname(None),
        boot_id: read_boot_id(),
        os: std::env::consts::OS.to_string(),
        policy_ctx: EvalContext {
            container: detect_container(),
            pkg_manager: detect_pkg_manager(),
        },
    };
    debug!(
        container = probes.policy_ctx.container,
        pkg_manager = ?probes.policy_ctx.pkg_manager,
        os = %probes.os,
        "startup probes"
    );

    if let Err(e) = maybe_renew(&mut config, &mut state, &mut client, &opts.dir).await {
        report_renewal_failure(&config, &state, &e);
    }

    info!(
        agent_id = %agent_id,
        node = %config.node_url,
        poll_interval_secs = state.poll_interval_secs,
        "agent starting"
    );

    if opts.once {
        let ctx = RunCtx {
            client: &client,
            policy: &policy,
            echo: echo.as_ref(),
            dry_run: opts.dry_run,
            probes: &probes,
            dir: &opts.dir,
        };
        let mut warned_skew = false;
        iterate(&ctx, &mut state, &mut warned_skew).await?;
        state.save(&opts.dir)?;
        return Ok(());
    }

    let mut backoff = INITIAL_BACKOFF;
    let max_backoff = Duration::from_secs(state.poll_interval_secs.max(30));
    let mut warned_skew = false;
    loop {
        // Re-check the renewal schedule every iteration, not only at startup.
        //
        // Renewal is not merely late when it is skipped — it is unrecoverable.
        // `client.renew` authenticates over mTLS with the very certificate it
        // is replacing, so once that certificate expires the renewal call fails
        // the handshake too. The error arm below treats a failed checkin as
        // transient and backs off indefinitely, so the process never exits and
        // systemd's `Restart=always` never fires: an agent that outlives its
        // certificate stays dark until someone re-enrolls it by hand. Nothing
        // else in the running loop consults `cert_schedule`, so without this
        // the renewed-on-startup path covers only agents that happen to
        // restart inside their renewal window.
        //
        // Not yet due, this is a comparison against an in-memory schedule, so
        // it costs nothing on the iterations that matter most — the many
        // between enrollment and the window opening.
        if let Err(e) = maybe_renew(&mut config, &mut state, &mut client, &opts.dir).await {
            report_renewal_failure(&config, &state, &e);
        }
        // Built per-iteration rather than once above, because it borrows
        // `client` immutably and `maybe_renew` needs the same client mutably.
        let ctx = RunCtx {
            client: &client,
            policy: &policy,
            echo: echo.as_ref(),
            dry_run: opts.dry_run,
            probes: &probes,
            dir: &opts.dir,
        };
        match iterate(&ctx, &mut state, &mut warned_skew).await {
            Ok(Flow::Burst) => {
                backoff = INITIAL_BACKOFF;
                // Burst chaining: check in again immediately.
            }
            Ok(Flow::Sleep(d)) => {
                backoff = INITIAL_BACKOFF;
                if let Err(e) = state.save(&opts.dir) {
                    warn!(error = %format!("{e:#}"), "persisting state");
                }
                debug!(sleep_secs = d.as_secs(), "sleeping until next checkin");
                tokio::time::sleep(d).await;
            }
            Err(e) => {
                warn!(
                    error = %format!("{e:#}"),
                    backoff_secs = backoff.as_secs(),
                    "check-in failed; backing off"
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(max_backoff);
            }
        }
    }
}

/// What the loop should do after one iteration.
enum Flow {
    /// Node asked for an immediate follow-up checkin (burst chaining).
    Burst,
    /// Sleep this long before the next checkin.
    Sleep(Duration),
}

/// One checkin iteration: dispatch, optional execution, result POST.
async fn iterate(ctx: &RunCtx<'_>, state: &mut AgentState, warned_skew: &mut bool) -> Result<Flow> {
    let (software, refreshed) = match &ctx.probes.software {
        Some(reporter) => {
            let (report, id) = reporter.report();
            (Some(report), id)
        }
        None => (None, None),
    };
    let request = CheckinRequest {
        refreshed,
        software,
        system_profile: ctx
            .probes
            .inventory
            .as_ref()
            .map(|inventory| inventory.snapshot()),
        hostname: ctx.probes.hostname.clone(),
        boot_id: ctx.probes.boot_id.clone(),
        uptime_secs: read_uptime_secs(),
        agent_uptime_secs: Some(ctx.probes.started.elapsed().as_secs()),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        // Backfills `agents.os` for agents that enrolled before the column
        // existed; the node keeps the enrollment value when it is set.
        os: ctx.probes.os.clone(),
        pkg_manager: ctx.probes.policy_ctx.pkg_manager.clone(),
        container: Some(ctx.probes.policy_ctx.container),
        // Tells the node what this build can parse, so a future breaking
        // change gets refused with an "upgrade the agent" message instead of
        // a bare serde error from deep inside a payload.
        protocol_version: PROTOCOL_VERSION,
    };
    let response = ctx.client.checkin(&request).await?;
    if let (Some(reporter), Some(report)) = (&ctx.probes.software, &request.software) {
        reporter.ack(report);
        let refresh = match &response {
            CheckinResponse::Instruction(p) => p.common.refresh,
            CheckinResponse::Idle(p) => p.common.refresh,
            CheckinResponse::SessionComplete(p) => p.common.refresh,
        };
        if let Some(id) = refresh {
            reporter.refresh(id);
        }
    }
    state.last_checkin_at = Some(Utc::now());

    match response {
        CheckinResponse::Instruction(inst) => {
            resync_common(&inst.common, ctx.policy, state, warned_skew);
            let submission = match state.find(&inst.idempotency_key) {
                Some(stored) => {
                    // Redelivery: do NOT re-execute; re-post the stored result.
                    info!(
                        key = %inst.idempotency_key,
                        "redelivered instruction — re-posting stored result"
                    );
                    stored.clone()
                }
                None => {
                    let submission =
                        execute_instruction(&inst, ctx.policy, ctx.probes, ctx.echo, ctx.dry_run)
                            .await;
                    state.remember(inst.idempotency_key, submission.clone());
                    if let Err(e) = state.save(ctx.dir) {
                        warn!(error = %format!("{e:#}"), "persisting state");
                    }
                    submission
                }
            };
            let ack = ctx.client.submit_result(&submission).await?;
            if ack.duplicate {
                warn!(key = %inst.idempotency_key, "node already had this result recorded");
            }
            if ack.burst {
                Ok(Flow::Burst)
            } else {
                Ok(Flow::Sleep(jitter(state.poll_interval_secs)))
            }
        }
        CheckinResponse::Idle(idle) => {
            debug!(
                reason = ?idle.reason,
                poll_after_secs = idle.poll_after_secs,
                "idle"
            );
            resync_common(&idle.common, ctx.policy, state, warned_skew);
            Ok(Flow::Sleep(jitter(idle.poll_after_secs)))
        }
        CheckinResponse::SessionComplete(done) => {
            info!(
                session_id = %done.session_id,
                summary = %done.summary,
                "session complete"
            );
            resync_common(&done.common, ctx.policy, state, warned_skew);
            Ok(Flow::Sleep(jitter(done.poll_after_secs)))
        }
    }
}

/// Adopt node-reported resync fields; warn once on policy skew.
fn resync_common(
    common: &CheckinCommon,
    policy: &PolicyEngine,
    state: &mut AgentState,
    warned_skew: &mut bool,
) {
    state.policy_hash = common.policy_hash.clone();
    if common.policy_hash != policy.hash() && !*warned_skew {
        warn!(
            node_hash = %common.policy_hash,
            local_hash = %policy.hash(),
            "policy ruleset skew between node and agent — the local engine \
             re-validates with the compiled-in rules"
        );
        *warned_skew = true;
    }
    debug!(mode = %common.mode, server_time = %common.server_time, "checkin common");
}

/// Policy gate (defense in depth) + execution for one instruction.
async fn execute_instruction(
    inst: &InstructionPayload,
    policy: &PolicyEngine,
    probes: &Probes,
    echo: Option<&EchoEngine>,
    dry_run: bool,
) -> ResultSubmission {
    let base = |result: ExecResult, policy_rejected: Option<String>| ResultSubmission {
        instruction_id: inst.instruction_id,
        idempotency_key: inst.idempotency_key,
        exit_code: result.exit_code,
        timed_out: result.timed_out,
        stdout: result.stdout,
        stderr: result.stderr,
        truncated: result.truncated,
        duration_ms: result.duration_ms,
        reboot_initiated: false,
        agent_boot_id: probes.boot_id.clone(),
        policy_rejected,
    };

    match policy.evaluate(&inst.command, inst.common.mode, &probes.policy_ctx) {
        Decision::Deny { rule, reason } => {
            // Hard deny, any mode — the node should never have sent this.
            warn!(command = %inst.command, rule = %rule, "local policy DENY");
            base(
                ExecResult::default(),
                Some(format!("denied by agent-local policy ({rule}): {reason}")),
            )
        }
        Decision::RequiresApproval { risk, reason } => {
            // Approval-gated commands must not arrive at the agent (they sit
            // in awaiting_approval on the node). Refuse anyway — defense in
            // depth against a confused or malicious node.
            warn!(command = %inst.command, %risk, "local policy refuses approval-gated command");
            base(
                ExecResult::default(),
                Some(format!(
                    "refused by agent-local policy ({risk} needs approval): {reason}"
                )),
            )
        }
        Decision::Allow { risk } => {
            info!(command = %inst.command, %risk, "executing instruction");
            let result = if let Some(engine) = echo {
                engine.execute(&inst.command)
            } else if dry_run {
                info!(command = %inst.command, "dry-run: not executing");
                ExecResult {
                    exit_code: Some(0),
                    stdout: "DRY-RUN".to_string(),
                    ..ExecResult::default()
                }
            } else {
                match executor::run(&inst.command, inst.timeout_secs).await {
                    Ok(r) => r,
                    Err(e) => ExecResult {
                        exit_code: None,
                        stderr: format!("executor error: {e:#}"),
                        ..ExecResult::default()
                    },
                }
            };
            // Report a reboot BEFORE the box goes down; the node confirms
            // via the boot_id change on the next checkin.
            let reboot_initiated = risk == Risk::Reboot
                && result.exit_code == Some(0)
                && !result.timed_out
                && echo.is_none()
                && !dry_run;
            let mut submission = base(result, None);
            submission.reboot_initiated = reboot_initiated;
            submission
        }
    }
}

/// When the certificate currently on disk should be renewed.
struct CertSchedule {
    /// Renew at or after this instant.
    renew_at: DateTime<Utc>,
    /// Best-known expiry, for log lines. `None` when neither the node nor the
    /// local heuristic yields a date.
    expires_at: Option<DateTime<Utc>>,
}

/// Renewal schedule for the cert currently on disk, preferring the
/// node-reported real expiry over the legacy age heuristic.
///
/// `None` only when the agent has no `enrolled_at` (a hand-written
/// config.toml) — without a reference point neither computation is possible,
/// and the previous behaviour was to skip renewal too.
fn cert_schedule(config: &AgentConfig, state: &AgentState) -> Option<CertSchedule> {
    let enrolled_at = config.enrolled_at?;
    if let Some(not_after) = state.cert_not_after {
        // Protocol v2: the node told us when this cert actually expires, so
        // the lifetime is measured, not assumed. We cannot read `not_before`
        // back out of the PEM (no x509 parser in this crate), hence the
        // recorded enrollment timestamp minus the node's backdate.
        let not_before = enrolled_at - CERT_BACKDATE;
        // A not_after at or before not_before means the node's clock was
        // badly skewed: treat an empty lifetime as "renew now" rather than
        // computing a renewal date beyond the expiry itself.
        let lifetime = (not_after - not_before).max(chrono::Duration::zero());
        Some(CertSchedule {
            renew_at: not_after - lifetime / RENEW_DIVISOR,
            expires_at: Some(not_after),
        })
    } else {
        // Pre-v2 node: it never sent us an expiry, so fall back to age
        // against the validity such nodes issue. Cleared as soon as one
        // renewal against this node fills the field in.
        Some(CertSchedule {
            renew_at: enrolled_at + chrono::Duration::days(RENEW_AFTER_DAYS),
            expires_at: Some(enrolled_at + chrono::Duration::days(LEGACY_VALIDITY_DAYS)),
        })
    }
}

/// Log a failed renewal at the level its urgency deserves. A failure with
/// months of validity left is a warning; one inside the alarm window is a
/// countdown to the agent dropping off the fleet, and must be findable by an
/// operator scanning logs.
fn report_renewal_failure(config: &AgentConfig, state: &AgentState, err: &anyhow::Error) {
    let expires_at = cert_schedule(config, state).and_then(|s| s.expires_at);
    let imminent = expires_at.and_then(|exp| {
        let remaining = exp - Utc::now();
        (remaining <= EXPIRY_ALARM_WINDOW).then_some((exp, remaining))
    });
    match imminent {
        Some((exp, remaining)) => error!(
            error = %format!("{err:#}"),
            expires_at = %exp,
            hours_left = remaining.num_hours().max(0),
            "cert renewal FAILED and the current cert expires {} — every checkin \
             after that instant fails TLS and this asset goes dark. Restore the \
             node connection (or re-enroll) before then.",
            exp
        ),
        None => warn!(
            error = %format!("{err:#}"),
            "cert renewal failed; continuing with current cert"
        ),
    }
}

/// Renew the client cert when [`cert_schedule`] says it is due: generate a
/// fresh keypair + CSR, POST /v/renew over the still-valid current cert,
/// persist, and reload the mTLS client.
async fn maybe_renew(
    config: &mut AgentConfig,
    state: &mut AgentState,
    client: &mut MtlsClient,
    dir: &Path,
) -> Result<()> {
    let Some(schedule) = cert_schedule(config, state) else {
        return Ok(());
    };
    if Utc::now() < schedule.renew_at {
        return Ok(());
    }
    info!(
        renew_at = %schedule.renew_at,
        expires_at = %schedule
            .expires_at
            .map(|t| t.to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        "agent cert is inside its renewal window; renewing"
    );

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).context("generating renewal key")?;
    let params =
        rcgen::CertificateParams::new(vec![detect_hostname(None)]).context("renewal CSR params")?;
    let csr_pem = params
        .serialize_request(&key)
        .context("serializing renewal CSR")?
        .pem()
        .context("renewal CSR to PEM")?;

    let resp = client.renew(&RenewRequest { csr_pem }).await?;

    write_private(&key_path(dir), key.serialize_pem().as_bytes())?;
    write_public(&cert_path(dir), resp.agent_cert_pem.as_bytes())?;
    write_public(&ca_path(dir), resp.ca_cert_pem.as_bytes())?;
    // The two fields are one unit: `enrolled_at` is the baseline the next
    // lifetime is measured from, `cert_not_after` its end. `None` here means
    // the node is older than the field, so the next schedule falls back to
    // the age heuristic — correct, and consistent with where we started.
    config.enrolled_at = Some(Utc::now());
    state.cert_not_after = resp.cert_not_after;
    config.save(dir)?;
    state.save(dir)?;
    client.reload()?;
    info!(
        cert_not_after = %resp
            .cert_not_after
            .map(|t| t.to_string())
            .unwrap_or_else(|| "not reported by node".to_string()),
        "certificate renewed; mTLS client reloaded"
    );
    Ok(())
}

/// `ainguard-agent status` — enrollment + liveness summary.
pub fn status_cmd(dir: &Path) -> Result<()> {
    let config = AgentConfig::load(dir).context("loading config.toml — is the agent enrolled?")?;
    let state = AgentState::load(dir)?;

    println!(
        "agent_id:        {}",
        opt(config.agent_id.map(|u| u.to_string()))
    );
    println!("node (mTLS):     {}", config.node_url);
    println!("enrolled via:    {}", config.enroll_url);
    println!("mode (at enroll): {}", opt(config.mode));
    println!("poll interval:   {}s", config.poll_interval_secs);
    println!("CA pin:          {}", config.ca_pin_sha256);
    println!(
        "enrolled at:     {}",
        opt(config.enrolled_at.map(|t| t.to_string()))
    );
    println!("policy hash:     {} (local at enroll)", config.policy_hash);
    match &state {
        Some(s) => {
            println!("node policy hash: {}", s.policy_hash);
            println!(
                "last checkin:    {}",
                opt(s.last_checkin_at.map(|t| t.to_string()))
            );
            println!(
                "idempotency cache: {} result(s) stored (max {})",
                s.last_results.len(),
                crate::state::MAX_STORED_RESULTS
            );
        }
        None => println!("state:           none yet (agent has not run)"),
    }
    println!("state dir:       {}", dir.display());
    for (name, path) in [
        ("agent.key", key_path(dir)),
        ("agent.crt", cert_path(dir)),
        ("ca.crt", ca_path(dir)),
    ] {
        println!(
            "  {name:<12} {}",
            if path.exists() { "present" } else { "MISSING" }
        );
    }
    Ok(())
}

fn opt(o: Option<String>) -> String {
    o.unwrap_or_else(|| "-".to_string())
}

/// ±20% jitter on a poll interval.
fn jitter(secs: u64) -> Duration {
    use rand::RngExt;
    let factor: f64 = rand::rng().random_range(0.8..1.2);
    Duration::from_secs_f64((secs as f64 * factor).max(1.0))
}

// ------------------------------------------------------------ local probes

pub fn detect_hostname(override_hostname: Option<String>) -> String {
    if let Some(h) = override_hostname {
        return h;
    }
    if let Ok(h) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let h = h.trim();
        if !h.is_empty() {
            return h.to_string();
        }
    }
    std::process::Command::new("hostname")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn read_boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

#[cfg(windows)]
fn read_uptime_secs() -> u64 {
    // SAFETY: GetTickCount64 takes no arguments and returns milliseconds since boot.
    unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() / 1000 }
}

#[cfg(not(windows))]
fn read_uptime_secs() -> u64 {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(str::to_string))
        .and_then(|s| s.parse::<f64>().ok())
        .map(|f| f as u64)
        .unwrap_or(0)
}

fn detect_container() -> bool {
    if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
        return true;
    }
    std::process::Command::new("systemd-detect-virt")
        .arg("--container")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(windows)]
fn detect_pkg_manager() -> Option<String> {
    std::process::Command::new("where.exe")
        .arg("winget.exe")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|_| "winget".into())
}

#[cfg(not(windows))]
fn detect_pkg_manager() -> Option<String> {
    for pm in ["apt-get", "dnf", "yum", "zypper", "pacman", "apk"] {
        let found = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {pm} >/dev/null 2>&1"))
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if found {
            return Some(pm.to_string());
        }
    }
    None
}

// ------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn config(enrolled_at: DateTime<Utc>) -> AgentConfig {
        AgentConfig {
            node_url: "https://node:8443".into(),
            enroll_url: "https://node:8444".into(),
            agent_id: Some(Uuid::new_v4()),
            mode: Some("passive".into()),
            poll_interval_secs: 300,
            policy_hash: "hash".into(),
            ca_pin_sha256: format!("sha256:{}", "ab".repeat(32)),
            enrolled_at: Some(enrolled_at),
        }
    }

    fn state() -> AgentState {
        AgentState::new(Uuid::new_v4(), 300, "hash".into())
    }

    #[test]
    fn renews_at_two_thirds_of_the_reported_lifetime() {
        let enrolled = Utc::now();
        let mut st = state();
        // A 365-day cert as the node issues today. Backdated a day, so the
        // measured lifetime is 366 days and renewal opens 122 days before
        // expiry — roughly 243 days after enrollment.
        st.cert_not_after = Some(enrolled + chrono::Duration::days(365));

        let s = cert_schedule(&config(enrolled), &st).unwrap();
        assert_eq!(s.expires_at, st.cert_not_after);
        assert_eq!(
            s.renew_at,
            enrolled + chrono::Duration::days(365) - chrono::Duration::days(366) / RENEW_DIVISOR
        );
        assert!(s.renew_at > enrolled + chrono::Duration::days(240));
        assert!(s.renew_at < enrolled + chrono::Duration::days(250));
    }

    /// The bug this field exists to fix: with validity shortened on the node,
    /// the old 300-day age constant would have left the agent renewing after
    /// the cert had already expired.
    #[test]
    fn shortened_validity_still_renews_before_expiry() {
        let enrolled = Utc::now() - chrono::Duration::days(100);
        let mut st = state();
        // Node now issues 120-day certs: not_after is 20 days away, well
        // inside the old 300-day heuristic's blind spot.
        let not_after = enrolled + chrono::Duration::days(120);
        st.cert_not_after = Some(not_after);

        let s = cert_schedule(&config(enrolled), &st).unwrap();
        assert!(s.renew_at < Utc::now(), "renewal is already due");
        assert!(s.renew_at < not_after, "renews before the cert expires");
    }

    #[test]
    fn falls_back_to_the_age_heuristic_without_a_reported_expiry() {
        let enrolled = Utc::now();
        let s = cert_schedule(&config(enrolled), &state()).unwrap();
        assert_eq!(
            s.renew_at,
            enrolled + chrono::Duration::days(RENEW_AFTER_DAYS)
        );
        assert_eq!(
            s.expires_at,
            Some(enrolled + chrono::Duration::days(LEGACY_VALIDITY_DAYS))
        );
    }

    /// A not_after in the past (or behind not_before) must mean "renew now",
    /// never a renewal date computed beyond the expiry itself.
    #[test]
    fn expired_cert_renews_immediately() {
        let enrolled = Utc::now() - chrono::Duration::days(400);
        let mut st = state();
        st.cert_not_after = Some(Utc::now() - chrono::Duration::days(10));
        let s = cert_schedule(&config(enrolled), &st).unwrap();
        assert!(s.renew_at < Utc::now());
    }

    #[test]
    fn no_enrolled_at_means_no_schedule() {
        let mut cfg = config(Utc::now());
        cfg.enrolled_at = None;
        assert!(cert_schedule(&cfg, &state()).is_none());
    }
}
