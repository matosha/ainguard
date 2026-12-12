//! Operator CLI: all subcommands except `serve` talk directly to Postgres —
//! no admin HTTP listener, one less auth surface to get wrong.

use crate::db::{AgentRow, Pool};
use crate::state::PlannerCtx;
use anyhow::{Context, Result, bail};
use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};
use uuid::Uuid;

// ------------------------------------------------------------- binding keys

/// Generate a one-time binding key: 256 bits of entropy rendered
/// `ainguard_<base32>`. Only the sha256 digest is stored; the key is shown once.
pub async fn key_create(pool: &Pool, mode: &str, label: &str, ttl_hours: i64) -> Result<()> {
    if ainguard_common::policy::Mode::parse(mode).is_none() {
        bail!("mode must be monitor|passive|moderate|aggressive");
    }
    let mut raw = [0u8; 32];
    use rand::Rng;
    rand::rng().fill_bytes(&mut raw);
    let key = format!("ainguard_{}", BASE32_NOPAD.encode(&raw).to_lowercase());
    let hash = Sha256::digest(key.as_bytes()).to_vec();

    sqlx::query(
        "INSERT INTO binding_keys (key_hash, mode, label, expires_at)
         VALUES ($1, $2, $3, now() + ($4 * interval '1 hour'))",
    )
    .bind(&hash)
    .bind(mode)
    .bind(label)
    .bind(ttl_hours as f64)
    .execute(pool)
    .await?;

    println!("binding key (shown once): {key}");
    println!("mode: {mode}   label: {label}   expires: {ttl_hours}h");
    println!(
        "\nenroll with: ainguard-agent enroll --node https://<node>:8444 --key {key} --ca-pin sha256:<ca-fingerprint>"
    );
    Ok(())
}

// ------------------------------------------------------------------- agents

pub async fn agents_list(pool: &Pool) -> Result<()> {
    let rows: Vec<AgentRow> = sqlx::query_as("SELECT * FROM agents ORDER BY created_at")
        .fetch_all(pool)
        .await?;
    if rows.is_empty() {
        println!("no agents enrolled");
        return Ok(());
    }
    println!(
        "{:<38} {:<20} {:<8} {:<10} {:<10} {:<22} {:<22}",
        "ID", "HOSTNAME", "OS", "MODE", "STATUS", "LAST SEEN", "CERT EXPIRES"
    );
    for a in rows {
        println!(
            "{:<38} {:<20} {:<8} {:<10} {:<10} {:<22} {:<22}",
            a.id,
            a.hostname,
            if a.os.is_empty() {
                "-".to_string()
            } else {
                a.os.clone()
            },
            a.mode,
            a.status,
            a.last_seen_at
                .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or_else(|| "never".into()),
            a.cert_not_after.format("%Y-%m-%d %H:%M:%S"),
        );
    }
    Ok(())
}

pub async fn agents_show(pool: &Pool, agent: &str) -> Result<()> {
    let a = find_agent(pool, agent).await?;
    println!("id:               {}", a.id);
    println!("hostname:         {}", a.hostname);
    println!(
        "os:               {}",
        if a.os.is_empty() {
            "? (not yet reported)".into()
        } else {
            a.os.clone()
        }
    );
    println!("agent_version:    {}", a.agent_version);
    println!("boot_id:          {}", a.boot_id);
    println!("mode:             {}", a.mode);
    println!("status:           {}", a.status);
    println!(
        "cert fingerprint: {}",
        crate::auth::sha256_hex(&a.cert_fingerprint)
    );
    println!("cert expires:     {}", a.cert_not_after);
    println!(
        "last seen:        {}",
        a.last_seen_at
            .map(|t| t.to_string())
            .unwrap_or_else(|| "never".into())
    );
    println!("enrolled:         {}", a.created_at);
    Ok(())
}

pub async fn agents_set_status(pool: &Pool, agent: &str, status: &str) -> Result<()> {
    let a = find_agent(pool, agent).await?;
    sqlx::query("UPDATE agents SET status = $2 WHERE id = $1")
        .bind(a.id)
        .bind(status)
        .execute(pool)
        .await?;
    crate::db::audit(
        pool,
        "operator",
        Some(a.id),
        None,
        None,
        &format!("agent.{status}"),
        serde_json::json!({}),
    )
    .await;
    println!("agent {} ({}) → {status}", a.hostname, a.id);
    Ok(())
}

pub async fn agents_set_mode(pool: &Pool, agent: &str, mode: &str) -> Result<()> {
    if ainguard_common::policy::Mode::parse(mode).is_none() {
        bail!("mode must be monitor|passive|moderate|aggressive");
    }
    let a = find_agent(pool, agent).await?;
    sqlx::query("UPDATE agents SET mode = $2 WHERE id = $1")
        .bind(a.id)
        .bind(mode)
        .execute(pool)
        .await?;
    crate::db::audit(
        pool,
        "operator",
        Some(a.id),
        None,
        None,
        "agent.mode_changed",
        serde_json::json!({"from": a.mode, "to": mode}),
    )
    .await;
    println!("agent {} ({}) mode {} → {mode}", a.hostname, a.id, a.mode);
    println!("note: the agent resyncs its local enforcement on its next check-in");
    Ok(())
}

pub async fn find_agent(pool: &Pool, agent: &str) -> Result<AgentRow> {
    if let Ok(id) = Uuid::parse_str(agent) {
        let row: Option<AgentRow> = sqlx::query_as("SELECT * FROM agents WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?;
        return row.context("no agent with that id");
    }
    let row: Option<AgentRow> = sqlx::query_as("SELECT * FROM agents WHERE hostname = $1")
        .bind(agent)
        .fetch_optional(pool)
        .await?;
    row.context("no agent with that hostname (or pass the uuid)")
}

// ---------------------------------------------------------------- approvals

/// One row of the approvals listing:
/// `(instruction id, hostname, seq, command, purpose, policy_rule, created_at)`.
type ApprovalRow = (
    Uuid,
    String,
    i32,
    String,
    String,
    String,
    chrono::DateTime<chrono::Utc>,
);

pub async fn approvals_list(pool: &Pool) -> Result<()> {
    let rows: Vec<ApprovalRow> = sqlx::query_as(
        "SELECT i.id, a.hostname, i.seq, i.command, i.purpose,
                COALESCE(i.policy_rule, ''), i.created_at
         FROM instructions i JOIN agents a ON a.id = i.agent_id
         WHERE i.status = 'awaiting_approval'
         ORDER BY i.created_at",
    )
    .fetch_all(pool)
    .await?;
    if rows.is_empty() {
        println!("nothing awaiting approval");
        return Ok(());
    }
    for (id, host, seq, cmd, purpose, rule, created) in rows {
        println!("{id}  {host}  t{seq}  {}", created.format("%Y-%m-%d %H:%M"));
        println!("  cmd:     {cmd}");
        println!("  purpose: {purpose}");
        if !rule.is_empty() {
            println!("  gate:    {rule}");
        }
        println!();
    }
    println!("approve: ainguard-node approve <id>   reject: ainguard-node reject <id> --note ...");
    Ok(())
}

/// Why an approve/reject could not be applied.
///
/// Typed rather than stringly so the console's HTTP layer can answer 404 for
/// "no such instruction" and 409 for "someone decided it first" while the CLI
/// keeps printing one line — one implementation, two presentations.
#[derive(Debug)]
pub enum DecisionError {
    /// No instruction with that id.
    NoSuchInstruction { id: Uuid },
    /// The instruction exists but is no longer held: the sweep expired it, the
    /// session was aborted, or an operator decided it first.
    NotAwaiting { id: Uuid, status: String },
    /// Storage failure while applying the decision.
    Db(sqlx::Error),
}

impl std::fmt::Display for DecisionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecisionError::NoSuchInstruction { id } => write!(f, "no instruction with id {id}"),
            DecisionError::NotAwaiting { id, status } => write!(
                f,
                "instruction {id} is not awaiting approval (its status is {status})"
            ),
            DecisionError::Db(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for DecisionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DecisionError::Db(e) => Some(e),
            _ => None,
        }
    }
}

/// Explain an UPDATE that matched nothing. `... WHERE status = 'awaiting_approval'`
/// reports the same zero rows for "gone" and "already decided", but the two
/// deserve different messages (and different HTTP statuses), so the caller
/// re-reads the row to find out which it was.
async fn undecided(pool: &Pool, id: Uuid) -> DecisionError {
    match sqlx::query_scalar::<_, String>("SELECT status FROM instructions WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
    {
        Ok(Some(status)) => DecisionError::NotAwaiting { id, status },
        Ok(None) => DecisionError::NoSuchInstruction { id },
        Err(e) => DecisionError::Db(e),
    }
}

/// Apply an approval: the state transition and its audit row, nothing else.
/// Shared verbatim by `ainguard-node approve` and
/// `POST /api/approvals/{id}/approve` so the two operator surfaces cannot
/// drift — a change held for approval must resolve identically however it is
/// released. `via` records which surface the decision came from.
pub async fn approve_instruction(
    pool: &Pool,
    id: Uuid,
    note: Option<&str>,
    via: &str,
) -> Result<(Uuid, Uuid), DecisionError> {
    let changed = sqlx::query(
        "UPDATE instructions SET status = 'approved', decided_by = 'operator', decided_at = now(),
                decision_note = $2
         WHERE id = $1 AND status = 'awaiting_approval'",
    )
    .bind(id)
    .bind(note)
    .execute(pool)
    .await
    .map_err(DecisionError::Db)?
    .rows_affected();
    if changed == 0 {
        return Err(undecided(pool, id).await);
    }
    let (agent_id, session_id): (Uuid, Uuid) =
        sqlx::query_as("SELECT agent_id, session_id FROM instructions WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .map_err(DecisionError::Db)?;
    crate::db::audit(
        pool,
        "operator",
        Some(agent_id),
        Some(session_id),
        Some(id),
        "instruction.approved",
        serde_json::json!({"note": note, "via": via}),
    )
    .await;
    Ok((agent_id, session_id))
}

/// Apply a rejection. The audit row is written in the same transaction as the
/// status change: a rejection that leaves no record is worse than one that
/// failed outright.
pub async fn reject_instruction(
    pool: &Pool,
    id: Uuid,
    note: &str,
    via: &str,
) -> Result<(Uuid, Uuid), DecisionError> {
    let mut tx = pool.begin().await.map_err(DecisionError::Db)?;
    let changed = sqlx::query(
        "UPDATE instructions SET status = 'rejected', decided_by = 'operator', decided_at = now(),
                decision_note = $2
         WHERE id = $1 AND status = 'awaiting_approval'",
    )
    .bind(id)
    .bind(note)
    .execute(&mut *tx)
    .await
    .map_err(DecisionError::Db)?
    .rows_affected();
    if changed == 0 {
        // Nothing to commit. Drop the (empty) transaction first so the lookup
        // reads committed state rather than this transaction's snapshot.
        drop(tx);
        return Err(undecided(pool, id).await);
    }
    let (agent_id, session_id): (Uuid, Uuid) =
        sqlx::query_as("SELECT agent_id, session_id FROM instructions WHERE id = $1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(DecisionError::Db)?;
    crate::db::audit_tx(
        &mut tx,
        "operator",
        Some(agent_id),
        Some(session_id),
        Some(id),
        "instruction.rejected",
        serde_json::json!({"note": note, "via": via}),
    )
    .await
    .map_err(DecisionError::Db)?;
    tx.commit().await.map_err(DecisionError::Db)?;
    Ok((agent_id, session_id))
}

/// Feed a rejection back to the planner. This is the point of a reject: the
/// note becomes the next plan's correction, so both surfaces must spawn it the
/// same way — and neither may wait on it, since the call is an LLM round trip
/// while the operator is owed an immediate answer.
pub fn spawn_replan(planner: &PlannerCtx, session_id: Uuid) {
    let p = planner.clone();
    tokio::spawn(async move {
        crate::session::advance_session(&p, session_id).await;
    });
}

pub async fn approve(pool: &Pool, id: Uuid, note: Option<String>) -> Result<()> {
    approve_instruction(pool, id, note.as_deref(), "cli").await?;
    println!("instruction {id} approved; the agent picks it up on its next check-in");
    Ok(())
}

pub async fn reject(pool: &Pool, planner: &PlannerCtx, id: Uuid, note: String) -> Result<()> {
    let (_, session_id) = reject_instruction(pool, id, &note, "cli").await?;
    println!("instruction {id} rejected; the planner replans with your note as feedback");
    spawn_replan(planner, session_id);
    Ok(())
}

// ----------------------------------------------------------------- sessions

pub async fn session_status(pool: &Pool, agent: &str) -> Result<()> {
    let a = find_agent(pool, agent).await?;
    let session: Option<crate::db::SessionRow> = sqlx::query_as(
        "SELECT * FROM sessions WHERE agent_id = $1 ORDER BY started_at DESC LIMIT 1",
    )
    .bind(a.id)
    .fetch_optional(pool)
    .await?;
    let Some(s) = session else {
        println!("no sessions yet for {}", a.hostname);
        return Ok(());
    };
    println!("session {}  agent {} ({})", s.id, a.hostname, a.id);
    println!("  phase:       {}", s.phase);
    println!(
        "  turns:       {} (rejections: {})",
        s.turn_count, s.llm_rejections
    );
    println!("  started:     {}", s.started_at);
    if let Some(c) = s.completed_at {
        println!("  completed:   {c}");
    }
    if let Some(r) = &s.stall_reason {
        println!("  stall:       {r}");
    }
    println!(
        "  context v{}  initiated by {}",
        s.context_version, s.initiated_by
    );
    println!(
        "  summary:     {}",
        if s.summary.is_empty() {
            "(none)"
        } else {
            &s.summary
        }
    );

    let turns: Vec<(i32, String, String, String, Option<i32>)> = sqlx::query_as(
        "SELECT i.seq, i.phase, i.status, i.command, r.exit_code
         FROM instructions i LEFT JOIN instruction_results r ON r.instruction_id = i.id
         WHERE i.session_id = $1 ORDER BY i.seq",
    )
    .bind(s.id)
    .fetch_all(pool)
    .await?;
    println!("  turns:");
    for (seq, phase, status, cmd, exit) in turns {
        let exit = exit
            .map(|c| format!("exit={c}"))
            .unwrap_or_else(|| "-".into());
        println!("    t{seq:<3} [{phase:<9}] {status:<18} {exit:<8} {cmd}");
    }
    Ok(())
}

pub async fn session_start(
    pool: &Pool,
    planner: &PlannerCtx,
    agent: &str,
    recon: bool,
) -> Result<()> {
    let a = find_agent(pool, agent).await?;
    anyhow::ensure!(
        a.mode != "monitor",
        "Monitor agents cannot start remote work"
    );
    let sid = crate::session::start_session(planner, a.id, recon, "operator").await?;
    crate::db::audit(
        pool,
        "operator",
        Some(a.id),
        Some(sid),
        None,
        "session.started",
        serde_json::json!({"by": "operator", "force_recon": recon}),
    )
    .await;
    println!(
        "session {sid} started for {} (force_recon={recon})",
        a.hostname
    );
    let p = planner.clone();
    tokio::spawn(async move {
        crate::session::advance_session(&p, sid).await;
    });
    // Give the planner a moment so the operator sees feedback in `session status`.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    Ok(())
}

pub async fn session_abort(pool: &Pool, agent: &str) -> Result<()> {
    let a = find_agent(pool, agent).await?;
    if crate::session::abort_session(pool, a.id).await? {
        println!("active session for {} aborted", a.hostname);
    } else {
        println!("no active session for {}", a.hostname);
    }
    Ok(())
}

// ------------------------------------------------------------------ context

pub async fn context_show(pool: &Pool, agent: &str) -> Result<()> {
    let a = find_agent(pool, agent).await?;
    let row: Option<(serde_json::Value, i32, chrono::DateTime<chrono::Utc>)> =
        sqlx::query_as("SELECT frame, version, updated_at FROM asset_context WHERE agent_id = $1")
            .bind(a.id)
            .fetch_optional(pool)
            .await?;
    match row {
        Some((frame, version, updated)) => {
            println!(
                "context frame v{version} for {} (updated {updated})",
                a.hostname
            );
            println!("{}", serde_json::to_string_pretty(&frame)?);
        }
        None => println!("no context frame for {}", a.hostname),
    }
    Ok(())
}

// --------------------------------------------------------------------- audit

pub async fn audit_show(pool: &Pool, agent: Option<&str>, limit: i64) -> Result<()> {
    let agent_id = match agent {
        Some(a) => Some(find_agent(pool, a).await?.id),
        None => None,
    };
    let rows: Vec<(
        chrono::DateTime<chrono::Utc>,
        String,
        String,
        serde_json::Value,
    )> = sqlx::query_as(
        "SELECT ts, actor, event, detail FROM audit_log
             WHERE ($1::uuid IS NULL OR agent_id = $1)
             ORDER BY ts DESC LIMIT $2",
    )
    .bind(agent_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    for (ts, actor, event, detail) in rows {
        let d = detail.to_string();
        let d = if d.len() > 120 {
            format!("{}…", &d[..120])
        } else {
            d
        };
        println!(
            "{}  {actor:<10} {event:<28} {d}",
            ts.format("%m-%d %H:%M:%S")
        );
    }
    Ok(())
}

// -------------------------------------------------------------- instructions

/// Manual one-shot instruction — the LLM-free way to exercise the whole loop.
pub async fn instructions_enqueue(
    pool: &Pool,
    planner: &PlannerCtx,
    agent: &str,
    cmd: &str,
    timeout_secs: i32,
) -> Result<()> {
    let a = find_agent(pool, agent).await?;
    anyhow::ensure!(
        a.mode != "monitor",
        "Monitor agents cannot receive remote instructions"
    );
    let sid = crate::session::start_session(planner, a.id, false, "operator").await?;
    let (id, seq) = crate::session::enqueue_instruction(
        pool,
        sid,
        a.id,
        cmd,
        "assess",
        "operator-enqueued",
        timeout_secs,
        None,
    )
    .await?;

    crate::db::audit(
        pool,
        "operator",
        Some(a.id),
        Some(sid),
        Some(id),
        "instruction.enqueued",
        serde_json::json!({"command": cmd}),
    )
    .await;
    println!(
        "instruction {id} enqueued for {} (session {sid}, t{seq})",
        a.hostname
    );
    Ok(())
}
