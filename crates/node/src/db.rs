//! Postgres access: pool setup, migrations, row types, small shared helpers.

use chrono::{DateTime, Utc};
use sqlx::FromRow;
use uuid::Uuid;

pub type Pool = sqlx::PgPool;

pub async fn connect(url: &str) -> Result<Pool, sqlx::Error> {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(16)
        .connect(url)
        .await
}

pub async fn migrate(pool: &Pool) -> Result<(), sqlx::migrate::MigrateError> {
    sqlx::migrate!("./migrations").run(pool).await
}

#[derive(Debug, Clone, FromRow)]
pub struct AgentRow {
    pub id: Uuid,
    pub hostname: String,
    /// OS type the agent reported at pairing ("windows", "linux", ...); ''
    /// for agents enrolled before 0008_agents_os. Fed to the planner prompt.
    pub os: String,
    pub agent_version: String,
    pub boot_id: String,
    pub cert_fingerprint: Vec<u8>,
    pub cert_not_after: DateTime<Utc>,
    pub mode: String,
    pub status: String,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow)]
pub struct SessionRow {
    pub id: Uuid,
    pub agent_id: Uuid,
    pub phase: String,
    pub summary: String,
    pub turn_count: i32,
    pub llm_rejections: i32,
    pub stall_reason: Option<String>,
    pub context_version: i32,
    pub force_recon: bool,
    pub initiated_by: String,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub notified_at: Option<DateTime<Utc>>,
    pub one_shot: bool,
}

impl SessionRow {
    pub fn is_active(&self) -> bool {
        self.completed_at.is_none()
    }
}

#[derive(Debug, Clone, FromRow)]
#[allow(dead_code)]
pub struct InstructionRow {
    pub id: Uuid,
    pub session_id: Uuid,
    pub agent_id: Uuid,
    pub seq: i32,
    pub phase: String,
    pub command: String,
    pub purpose: String,
    pub llm_risk: String,
    pub effective_risk: String,
    pub status: String,
    pub idempotency_key: Uuid,
    pub timeout_secs: i32,
    pub leash_secs: i32,
    pub expect_reboot: bool,
    pub policy_rule: Option<String>,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decision_note: Option<String>,
    pub created_at: DateTime<Utc>,
    pub dispatched_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub ask_id: Option<Uuid>,
}

#[derive(Debug, Clone, FromRow)]
#[allow(dead_code)]
pub struct ResultRow {
    pub instruction_id: Uuid,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub reboot_initiated: bool,
    pub policy_rejected: Option<String>,
    pub duration_ms: i64,
    pub agent_boot_id: String,
    pub received_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow)]
#[allow(dead_code)]
pub struct ContextRow {
    pub agent_id: Uuid,
    pub frame: serde_json::Value,
    pub version: i32,
}

/// Append an audit row. Best-effort by design of callers (they pass pools
/// inside transactions where it matters); standalone use is fine too.
pub async fn audit(
    pool: &Pool,
    actor: &str,
    agent_id: Option<Uuid>,
    session_id: Option<Uuid>,
    instruction_id: Option<Uuid>,
    event: &str,
    detail: serde_json::Value,
) {
    if let Err(e) = sqlx::query(
        "INSERT INTO audit_log (actor, agent_id, session_id, instruction_id, event, detail)
         VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(actor)
    .bind(agent_id)
    .bind(session_id)
    .bind(instruction_id)
    .bind(event)
    .bind(detail)
    .execute(pool)
    .await
    {
        tracing::warn!(error = %e, event, "audit insert failed");
    }
}

/// Variant that runs inside an existing transaction.
pub async fn audit_tx(
    tx: &mut sqlx::PgConnection,
    actor: &str,
    agent_id: Option<Uuid>,
    session_id: Option<Uuid>,
    instruction_id: Option<Uuid>,
    event: &str,
    detail: serde_json::Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO audit_log (actor, agent_id, session_id, instruction_id, event, detail)
         VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(actor)
    .bind(agent_id)
    .bind(session_id)
    .bind(instruction_id)
    .bind(event)
    .bind(detail)
    .execute(tx)
    .await?;
    Ok(())
}
