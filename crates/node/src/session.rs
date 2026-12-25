//! Session lifecycle: start, advance (planner), abort, and the scheduler.

use crate::db::{SessionRow, audit};
use crate::state::{AppState, PlannerCtx};
use uuid::Uuid;

/// Start a session for an agent (one active session per agent enforced by
/// the partial unique index). Returns the (possibly existing) session id.
pub async fn start_session(
    ctx: &PlannerCtx,
    agent_id: Uuid,
    force_recon: bool,
    initiated_by: &str,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sessions (id, agent_id, phase, force_recon, initiated_by)
         VALUES ($1, $2, 'recon', $3, $4)
         ON CONFLICT (agent_id) WHERE completed_at IS NULL DO NOTHING",
    )
    .bind(id)
    .bind(agent_id)
    .bind(force_recon)
    .bind(initiated_by)
    .execute(&ctx.pool)
    .await?;

    let existing: Uuid =
        sqlx::query_scalar("SELECT id FROM sessions WHERE agent_id = $1 AND completed_at IS NULL")
            .bind(agent_id)
            .fetch_one(&ctx.pool)
            .await?;

    Ok(existing)
}

/// Insert one instruction into a session, computing the next seq. Used by the
/// CLI (`instructions enqueue`); the operator console's paths gate before they
/// enqueue and go through `ask_translate::enqueue_gated` instead.
/// Returns `(instruction_id, seq)`.
// A flat one-row INSERT: each argument is an independent column value, not a
// group that is ever assembled anywhere else. `ask_translate::enqueue_gated`
// is the same statement with the gate's risk/status, and is kept the same
// shape on purpose so the two stay recognisable as mirrors.
#[allow(clippy::too_many_arguments)]
pub async fn enqueue_instruction(
    pool: &crate::db::Pool,
    session_id: Uuid,
    agent_id: Uuid,
    cmd: &str,
    phase: &str,
    purpose: &str,
    timeout_secs: i32,
    ask_id: Option<Uuid>,
) -> Result<(Uuid, i32), sqlx::Error> {
    let seq: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM instructions WHERE session_id = $1",
    )
    .bind(session_id)
    .fetch_one(pool)
    .await?;

    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO instructions
            (id, session_id, agent_id, seq, phase, command, purpose, llm_risk, effective_risk,
             status, timeout_secs, ask_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,'unknown','unknown','pending',$8,$9)",
    )
    .bind(id)
    .bind(session_id)
    .bind(agent_id)
    .bind(seq)
    .bind(phase)
    .bind(cmd)
    .bind(purpose)
    .bind(timeout_secs)
    .bind(ask_id)
    .execute(pool)
    .await?;

    Ok((id, seq))
}

/// Start (or reuse) the agent's session for an operator ask.
///
/// A fresh session is marked `one_shot`: it exists only to run the ask's
/// single instruction and is closed when that resolves, never handed to the
/// LLM planner. If the agent already has an active session (busy remediating),
/// the ask reuses it and returns `fresh = false` — the ask runs in turn and
/// the session keeps its own mission.
pub async fn ensure_ask_session(
    pool: &crate::db::Pool,
    agent_id: Uuid,
) -> Result<(Uuid, bool), sqlx::Error> {
    let id = Uuid::new_v4();
    let created: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO sessions (id, agent_id, phase, force_recon, initiated_by, one_shot)
         VALUES ($1, $2, 'assess', false, 'ask', true)
         ON CONFLICT (agent_id) WHERE completed_at IS NULL DO NOTHING
         RETURNING id",
    )
    .bind(id)
    .bind(agent_id)
    .fetch_optional(pool)
    .await?;

    match created {
        Some(sid) => Ok((sid, true)),
        None => {
            let sid: Uuid = sqlx::query_scalar(
                "SELECT id FROM sessions WHERE agent_id = $1 AND completed_at IS NULL",
            )
            .bind(agent_id)
            .fetch_one(pool)
            .await?;
            Ok((sid, false))
        }
    }
}

/// Close a one-shot ask session: mark it completed so the scheduler and the
/// planner leave it alone. Called from the results path and from
/// `advance_locked` (the safety net for never-collected asks).
pub async fn close_one_shot(
    pool: &crate::db::Pool,
    session_id: Uuid,
    agent_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE sessions SET completed_at = now() WHERE id = $1 AND completed_at IS NULL")
        .bind(session_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        "node",
        Some(agent_id),
        Some(session_id),
        None,
        "session.completed",
        serde_json::json!({"via": "operator_ask"}),
    )
    .await;
    Ok(())
}

/// Abort the agent's active session: mark it stalled and supersede anything
/// in flight.
pub async fn abort_session(pool: &crate::db::Pool, agent_id: Uuid) -> Result<bool, sqlx::Error> {
    let session: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM sessions WHERE agent_id = $1 AND completed_at IS NULL")
            .bind(agent_id)
            .fetch_optional(pool)
            .await?;

    let Some((session_id,)) = session else {
        return Ok(false);
    };

    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE sessions SET phase = 'stalled', stall_reason = 'aborted by operator',
             completed_at = now() WHERE id = $1",
    )
    .bind(session_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE instructions SET status = 'superseded', completed_at = now()
         WHERE session_id = $1 AND status IN ('pending','approved','dispatched','awaiting_approval')",
    )
    .bind(session_id)
    .execute(&mut *tx)
    .await?;
    crate::db::audit_tx(
        &mut tx,
        "operator",
        Some(agent_id),
        Some(session_id),
        None,
        "session.aborted",
        serde_json::json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Move a session one step forward. Concurrency-safe via a Postgres advisory
/// lock; the LLM call happens while holding it (session-level lock, released
/// explicitly before the connection returns to the pool).
pub async fn advance_session(ctx: &PlannerCtx, session_id: Uuid) {
    let mut conn = match ctx.pool.acquire().await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "advance: pool acquire failed");
            return;
        }
    };

    let locked: Option<bool> =
        sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtext($1::text), 17)")
            .bind(session_id)
            .fetch_one(&mut *conn)
            .await
            .unwrap_or(Some(false));

    if locked != Some(true) {
        return; // someone else is advancing this session
    }

    let result = advance_locked(ctx, &mut conn, session_id).await;

    let _ = sqlx::query("SELECT pg_advisory_unlock(hashtext($1::text), 17)")
        .bind(session_id)
        .execute(&mut *conn)
        .await;

    if let Err(e) = result {
        tracing::error!(error = %e, %session_id, "advance_session failed");
    }
}

async fn advance_locked(
    ctx: &PlannerCtx,
    conn: &mut sqlx::PgConnection,
    session_id: Uuid,
) -> anyhow::Result<()> {
    let session: SessionRow = sqlx::query_as("SELECT * FROM sessions WHERE id = $1")
        .bind(session_id)
        .fetch_one(&mut *conn)
        .await?;

    if !session.is_active() {
        return Ok(());
    }

    crate::verification::verify_pending(ctx, conn, session.id).await?;

    if session.turn_count as u32 >= ctx.config.llm.max_turns {
        stall_session(&ctx.pool, session.id, session.agent_id, "turn cap reached").await?;
        return Ok(());
    }
    if session.llm_rejections as u32 >= ctx.config.llm.max_rejections {
        stall_session(
            &ctx.pool,
            session.id,
            session.agent_id,
            "policy/parse rejection cap reached",
        )
        .await?;
        return Ok(());
    }

    // Task verification is separate from the autonomous patch planner.
    // Do not close while another result is waiting for its verification.
    if session.one_shot {
        let open: Option<i64> = sqlx::query_scalar(
            "SELECT count(*) FROM instructions WHERE session_id = $1
             AND (status IN ('pending','approved','dispatched','awaiting_approval') OR verification='pending')",
        )
        .bind(session.id)
        .fetch_one(&mut *conn)
        .await?;
        if open.unwrap_or(0) == 0 {
            close_one_shot(&ctx.pool, session.id, session.agent_id).await?;
        }
        return Ok(());
    }

    crate::planner::plan_next(ctx, &session).await
}

pub async fn stall_session(
    pool: &crate::db::Pool,
    session_id: Uuid,
    agent_id: Uuid,
    reason: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE sessions SET phase = 'stalled', stall_reason = $2, completed_at = now()
         WHERE id = $1 AND completed_at IS NULL",
    )
    .bind(session_id)
    .bind(reason)
    .execute(pool)
    .await?;
    audit(
        pool,
        "node",
        Some(agent_id),
        Some(session_id),
        None,
        "session.stalled",
        serde_json::json!({"reason": reason}),
    )
    .await;
    Ok(())
}

/// Background scheduler, 60s tick:
///  - start a session for agents whose last session completed > interval ago
///  - kick active sessions with no open instructions (self-healing: covers
///    planner-crash recovery and LLM-was-down retries)
pub fn spawn_scheduler(state: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            scheduler_pass(&state.planner).await;
        }
    });
}

async fn scheduler_pass(ctx: &PlannerCtx) {
    // 0. Fleet pause ([blast].paused) stops NEW work. A pause is not an abort:
    // sessions already running keep running and step 2 below still advances
    // them, because an operator freezing the fleet still wants to watch it —
    // only *new* sessions are withheld, so the freeze never fans out further.
    // The check short-circuits before the count query when [blast] is
    // explicitly unlimited and unpaused, and a failing check refuses new work
    // rather than assuming the fleet is unpaused.
    let fleet_paused = if ctx.config.blast.unrestricted() {
        false
    } else {
        match crate::blast::admit_change(&ctx.config.blast, &ctx.pool).await {
            Ok(Some(crate::blast::Refusal::Paused)) => {
                tracing::debug!("scheduler: fleet paused, not starting new sessions");
                true
            }
            Ok(_) => false,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "scheduler: blast admission check failed; skipping new sessions this pass"
                );
                true
            }
        }
    };

    // 1. Start new sessions.
    let due: Vec<Uuid> = if fleet_paused || ctx.config.session_interval_secs == 0 {
        Vec::new()
    } else {
        match sqlx::query_scalar(
            "SELECT a.id FROM agents a
             WHERE a.status = 'active' AND a.mode <> 'monitor'
               AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.agent_id = a.id AND s.completed_at IS NULL)
               AND (
                   NOT EXISTS (SELECT 1 FROM sessions s WHERE s.agent_id = a.id)
                   OR (SELECT max(s.completed_at) FROM sessions s WHERE s.agent_id = a.id)
                      < now() - ($1 * interval '1 second')
               )",
        )
        .bind(ctx.config.session_interval_secs as f64)
        .fetch_all(&ctx.pool)
        .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "scheduler: due-agents query failed");
                return;
            }
        }
    };

    for agent_id in due {
        match start_session(ctx, agent_id, false, "scheduler").await {
            Ok(sid) => {
                audit(
                    &ctx.pool,
                    "node",
                    Some(agent_id),
                    Some(sid),
                    None,
                    "session.started",
                    serde_json::json!({"by": "scheduler"}),
                )
                .await;
                advance_session(ctx, sid).await;
            }
            Err(e) => tracing::warn!(error = %e, %agent_id, "scheduler: start_session failed"),
        }
    }

    // 2. Kick active sessions with no open instruction (planner owes us).
    let stuck: Vec<Uuid> = match sqlx::query_scalar(
        "SELECT s.id FROM sessions s
         WHERE s.completed_at IS NULL
           AND NOT EXISTS (
               SELECT 1 FROM instructions i
               WHERE i.session_id = s.id
                 AND i.status IN ('pending','approved','dispatched','awaiting_approval')
           )",
    )
    .fetch_all(&ctx.pool)
    .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "scheduler: stuck-sessions query failed");
            return;
        }
    };

    for sid in stuck {
        tracing::debug!(session_id = %sid, "scheduler: kicking session with no open work");
        advance_session(ctx, sid).await;
    }
}

/// Dead-agent watch, `[silence].check_interval_secs` tick (60s by default).
///
/// Until this existed the only sign of a dead agent was a grey dot on the
/// console that a human had to notice, so a host could stop reporting for
/// weeks and still look "active" to every other component. This task is also
/// what the certificate expiry sweep rides on — both are fleet-wide health
/// questions asked on the same slow cadence, and one timer means one place to
/// tune the load they put on the database.
pub fn spawn_silence(state: AppState) {
    let interval_secs = state.config.silence.check_interval_secs.max(1);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        // `warned` survives across ticks: a certificate is announced once per
        // crossing of the lead time, not once per sweep (see `cert_sweep`).
        let mut warned: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
        loop {
            tick.tick().await;
            if state.config.silence.enabled {
                silence_pass(&state).await;
            }
            if state.config.certs.warn_within_days > 0 {
                cert_sweep(&state, &mut warned).await;
            }
        }
    });
}

/// Flag agents that have stopped polling, and un-flag those that came back.
///
/// Threshold: `missed_polls` × the poll cadence the node advertises. Silence
/// is measured against `COALESCE(last_seen_at, created_at)` — the agent's last
/// evidence of life, which for an enrolled-but-never-heard-from agent is its
/// enrollment. That folds the never-seen agent into the silent bucket *on
/// purpose*: the test fleet contains one on a bridge network that can never
/// reach the node, and an agent that enrolled (proving possession of a binding
/// key) and then never reported is exactly as dead to the operator as one that
/// stopped reporting — the failure mode where every agent's first check-in is
/// broken must not read as a healthy fleet. It is reported distinctly, as
/// `"never_seen": true`, so the two cases stay tellable apart in the audit log.
///
/// Suspended and revoked agents are excluded: they are not expected to report,
/// so flagging them would be noise that buries a real outage.
async fn silence_pass(state: &AppState) {
    let cfg = &state.config;
    let threshold_secs =
        (cfg.silence.missed_polls.max(1) as u64).saturating_mul(cfg.poll_interval_secs);
    let rows: Vec<(
        Uuid,
        Option<chrono::DateTime<chrono::Utc>>,
        chrono::DateTime<chrono::Utc>,
    )> = match sqlx::query_as(
        "SELECT id, last_seen_at, created_at FROM agents
              WHERE status = 'active'
                AND COALESCE(last_seen_at, created_at) < now() - ($1 * interval '1 second')",
    )
    .bind(threshold_secs as f64)
    .fetch_all(&state.pool)
    .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "silence: sweep query failed");
            return;
        }
    };

    let now_silent: std::collections::HashSet<Uuid> = rows.iter().map(|r| r.0).collect();
    let evidence: std::collections::HashMap<
        Uuid,
        (
            Option<chrono::DateTime<chrono::Utc>>,
            chrono::DateTime<chrono::Utc>,
        ),
    > = rows.iter().map(|r| (r.0, (r.1, r.2))).collect();
    let (entered, recovered) = state.silence.reconcile(&now_silent);

    for agent_id in entered {
        let (last_seen, created_at) = evidence[&agent_id];
        tracing::warn!(
            %agent_id,
            last_seen_at = ?last_seen,
            "agent has gone silent"
        );
        crate::db::audit(
            &state.pool,
            "node",
            Some(agent_id),
            None,
            None,
            "agent.silent",
            serde_json::json!({
                "last_seen_at": last_seen.map(|t| t.to_rfc3339()),
                "created_at": created_at.to_rfc3339(),
                "never_seen": last_seen.is_none(),
                "threshold_secs": threshold_secs,
            }),
        )
        .await;
    }

    for agent_id in recovered {
        tracing::info!(%agent_id, "agent is reporting again");
        crate::db::audit(
            &state.pool,
            "node",
            Some(agent_id),
            None,
            None,
            "agent.recovered",
            serde_json::json!({}),
        )
        .await;
    }
}

/// Warn about certificates inside the lead time. One audit row per
/// certificate per crossing: a renewed certificate leaves the warning window,
/// drops out of `warned`, and re-arms the warning for its next expiry, so an
/// agent whose renewal is broken is announced again rather than once forever.
async fn cert_sweep(state: &AppState, warned: &mut std::collections::HashSet<Uuid>) {
    let days = state.config.certs.warn_within_days;
    let rows: Vec<(Uuid, String, chrono::DateTime<chrono::Utc>)> = match sqlx::query_as(
        // Revoked agents are excluded — their certificate is meant to die. An
        // already-expired certificate stays in the result (days_left negative)
        // and is the loudest case, not one to filter out.
        "SELECT id, hostname, cert_not_after FROM agents
          WHERE status <> 'revoked'
            AND cert_not_after < now() + ($1 * interval '1 day')",
    )
    .bind(days as f64)
    .fetch_all(&state.pool)
    .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "cert sweep: query failed");
            return;
        }
    };

    // Re-arm: only certificates still inside the window stay warned.
    let expiring: std::collections::HashSet<Uuid> = rows.iter().map(|r| r.0).collect();
    warned.retain(|id| expiring.contains(id));

    for (agent_id, hostname, not_after) in rows {
        if !warned.insert(agent_id) {
            continue; // already announced for this crossing
        }
        let days_left = (not_after - chrono::Utc::now()).num_days();
        tracing::warn!(
            %agent_id,
            hostname = %hostname,
            cert_not_after = %not_after,
            days_left,
            "certificate expires within the warning window — self-renewal is not working"
        );
        crate::db::audit(
            &state.pool,
            "node",
            Some(agent_id),
            None,
            None,
            "cert.expiring_soon",
            serde_json::json!({
                "hostname": hostname,
                "cert_not_after": not_after.to_rfc3339(),
                "days_left": days_left,
                "warn_within_days": days,
                "expired": days_left < 0,
            }),
        )
        .await;
    }
}

/// How many rows one prune transaction deletes. Kept modest because a single
/// `instruction_results` row can carry 256 KiB of stdout *and* 256 KiB of
/// stderr (see crates/agent/src/executor.rs OUTPUT_CAP) — a batch is a bounded
/// amount of I/O and lock time, not just a bounded row count.
const PRUNE_BATCH: i64 = 500;

/// Wall-clock budget for one table's drain per tick. A node with years of
/// backlog should not spend an hour inside one sweep; it prunes what it can
/// and picks up the rest on the next tick.
const PRUNE_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// Retention pruning, daily tick. Off unless `[retention].enabled`.
///
/// `instruction_results` is the table that motivated this: one row per
/// executed command, each up to half a megabyte of captured output, growing
/// forever. The policy is deliberately split by table because the tables are
/// not the same kind of data — command output is operational exhaust, while
/// `audit_log` is the compliance record of what the fleet was told to do.
/// `audit_days` therefore defaults to 0 (*keep forever*) and has its own
/// setting rather than sharing the results policy.
///
/// `agents`, `sessions` and `asset_context` are never pruned: they are live
/// state the console and the planner read, not history.
pub fn spawn_retention(state: AppState) {
    tokio::spawn(async move {
        // The first tick fires immediately, so a node that restarts more often
        // than daily still prunes; every batch is bounded, so the no-op case
        // is a handful of index lookups.
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(24 * 60 * 60));
        loop {
            tick.tick().await;
            retention_pass(&state).await;
        }
    });
}

async fn retention_pass(state: &AppState) {
    let cfg = &state.config.retention;

    // The result rows are the bulk of the bytes, so they go first: an old
    // instruction deleted below cascades into its result (ON DELETE CASCADE),
    // and draining results first keeps that cascade small.
    let results = if cfg.results_days > 0 {
        prune(
            &state.pool,
            "instruction_results",
            "DELETE FROM instruction_results WHERE instruction_id IN (
                 SELECT instruction_id FROM instruction_results
                  WHERE received_at < now() - ($1 * interval '1 day')
                  ORDER BY received_at LIMIT $2)",
            cfg.results_days,
        )
        .await
    } else {
        0
    };

    // Only terminal instructions are eligible. An old `pending`/`dispatched`
    // row is stuck, and deleting it would quietly erase the evidence that the
    // node owes someone a result — the same reasoning that keeps the expiry
    // sweeper's synthetic results around.
    let instructions = if cfg.instructions_days > 0 {
        prune(
            &state.pool,
            "instructions",
            "DELETE FROM instructions WHERE id IN (
                 SELECT id FROM instructions
                  WHERE created_at < now() - ($1 * interval '1 day')
                    AND status NOT IN ('pending','approved','dispatched','awaiting_approval')
                  ORDER BY created_at LIMIT $2)",
            cfg.instructions_days,
        )
        .await
    } else {
        0
    };

    // Never by default: see `RetentionConfig::audit_days`. This runs only when
    // an operator has explicitly named an audit retention period.
    let audit_rows = if cfg.audit_days > 0 {
        prune(
            &state.pool,
            "audit_log",
            "DELETE FROM audit_log WHERE id IN (
                 SELECT id FROM audit_log
                  WHERE ts < now() - ($1 * interval '1 day')
                  ORDER BY ts LIMIT $2)",
            cfg.audit_days,
        )
        .await
    } else {
        0
    };

    // Silence is the point of the exercise: an install pruning daily should
    // not grow the audit log by one row a day just to say "nothing to do".
    if results + instructions + audit_rows > 0 {
        crate::db::audit(
            &state.pool,
            "node",
            None,
            None,
            None,
            "retention.pruned",
            serde_json::json!({
                "instruction_results": results,
                "instructions": instructions,
                "audit_log": audit_rows,
                "results_days": cfg.results_days,
                "instructions_days": cfg.instructions_days,
                "audit_days": cfg.audit_days,
            }),
        )
        .await;
    }
}

/// Drain one table in bounded batches. Returns the number of rows deleted.
/// A failure is logged and ends the drain for this tick — partial progress is
/// kept, since each batch was its own committed transaction.
async fn prune(pool: &crate::db::Pool, table: &str, sql: &'static str, days: u32) -> u64 {
    let started = std::time::Instant::now();
    let mut total: u64 = 0;
    loop {
        match sqlx::query(sql)
            .bind(days as f64)
            .bind(PRUNE_BATCH)
            .execute(pool)
            .await
        {
            Ok(r) => {
                let n = r.rows_affected();
                total += n;
                if n < PRUNE_BATCH as u64 {
                    break;
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, table, "retention: prune batch failed");
                break;
            }
        }
        if started.elapsed() > PRUNE_BUDGET {
            tracing::info!(
                table,
                rows = total,
                "retention: budget reached, resuming next tick"
            );
            break;
        }
    }
    if total > 0 {
        tracing::info!(table, rows = total, "retention: pruned");
    }
    total
}

/// Optional periodic "processes" probe task: every `[probe].interval_secs`
/// fans an LLM-translated read-only probe out to all active agents. The gating
/// (skip while a probe ask is still open) lives in `api::web::run_scheduled_probe`
/// so the web handler and the scheduler share one probe fan-out. Not spawned
/// when interval_secs is 0 (the default).
pub fn spawn_probe_scheduler(state: AppState) {
    let interval_secs = state.config.probe.interval_secs.max(1);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        loop {
            tick.tick().await;
            crate::api::web::run_scheduled_probe(&state).await;
        }
    });
}

/// Standard-procedure scheduler, 15 s tick: fire every enabled procedure
/// whose cron expression matches the current minute.
///
/// Fifteen seconds (not one minute) keeps a cron hit from being lost when the
/// node is busy or the tick lands near a minute boundary; the minute-bound
/// guard in `run_due_procedures` makes the extra ticks no-ops.
pub fn spawn_procedure_scheduler(state: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(15));
        loop {
            tick.tick().await;
            crate::api::web::procedures_mod::run_due_procedures(&state).await;
        }
    });
}

/// Expiry sweeper, 30s tick: dispatched instructions past their leash get a
/// synthetic "expired" result so the planner sees uniform history.
pub fn spawn_expiry_sweeper(state: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            tick.tick().await;
            sweeper_pass(&state.planner).await;
        }
    });
}

async fn sweeper_pass(ctx: &PlannerCtx) {
    // `make_interval(secs => leash_secs)` fails parameter type resolution at
    // runtime (sqlx binds leash_secs as int8; Postgres wants float8), so the
    // same interval arithmetic used by the scheduler applies here.
    let expired: Vec<crate::db::InstructionRow> = match sqlx::query_as(
        "UPDATE instructions SET status = 'expired', completed_at = now()
         WHERE status = 'dispatched'
           AND dispatched_at < now() - ((leash_secs)::double precision * interval '1 second')
         RETURNING *",
    )
    .fetch_all(&ctx.pool)
    .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "sweeper: expiry query failed");
            return;
        }
    };

    for inst in expired {
        let _ = sqlx::query(
            "INSERT INTO instruction_results
                (instruction_id, exit_code, timed_out, stdout, stderr, truncated,
                 reboot_initiated, duration_ms, agent_boot_id)
             VALUES ($1, NULL, true, '', $2, false, false, 0, '')
             ON CONFLICT (instruction_id) DO NOTHING",
        )
        .bind(inst.id)
        .bind(format!(
            "node: no result received within the {}s expiry leash",
            inst.leash_secs
        ))
        .execute(&ctx.pool)
        .await;

        audit(
            &ctx.pool,
            "node",
            Some(inst.agent_id),
            Some(inst.session_id),
            Some(inst.id),
            "instruction.expired",
            serde_json::json!({"leash_secs": inst.leash_secs, "command": inst.command}),
        )
        .await;

        let ctx2 = ctx.clone();
        let sid = inst.session_id;
        tokio::spawn(async move {
            advance_session(&ctx2, sid).await;
        });
    }
}
