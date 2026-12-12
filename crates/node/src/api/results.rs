//! POST /v1/results — result submission, idempotent by instruction_id.

use super::ApiError;
use crate::auth::AgentIdentity;
use crate::db::{InstructionRow, audit_tx};
use crate::state::AppState;
use ainguard_common::protocol::{ResultAck, ResultSubmission};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;

/// Cap result text stored in the DB; the planner applies its own (smaller)
/// caps at prompt-assembly time.
const MAX_STORED_OUTPUT: usize = 64 * 1024;

pub async fn submit_result(
    State(state): State<AppState>,
    ident: AgentIdentity,
    Json(mut req): Json<ResultSubmission>,
) -> Result<Json<ResultAck>, ApiError> {
    let agent_id = ident.agent.id;

    let inst: InstructionRow = sqlx::query_as("SELECT * FROM instructions WHERE id = $1")
        .bind(req.instruction_id.0)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "no_such_instruction",
                "unknown instruction",
            )
        })?;

    if inst.agent_id != agent_id {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "wrong_agent",
            "instruction belongs to a different agent",
        ));
    }
    if inst.idempotency_key != req.idempotency_key {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "idempotency_mismatch",
            "idempotency key does not match the dispatched instruction",
        ));
    }

    truncate_utf8(&mut req.stdout, MAX_STORED_OUTPUT);
    truncate_utf8(&mut req.stderr, MAX_STORED_OUTPUT);

    let mut tx = state.pool.begin().await?;

    // Idempotent insert: one result per instruction.
    let inserted = sqlx::query(
        "INSERT INTO instruction_results
            (instruction_id, exit_code, timed_out, stdout, stderr, truncated,
             reboot_initiated, policy_rejected, duration_ms, agent_boot_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
         ON CONFLICT (instruction_id) DO NOTHING",
    )
    .bind(inst.id)
    .bind(req.exit_code)
    .bind(req.timed_out)
    .bind(&req.stdout)
    .bind(&req.stderr)
    .bind(req.truncated)
    .bind(req.reboot_initiated)
    .bind(&req.policy_rejected)
    .bind(req.duration_ms as i64)
    .bind(&req.agent_boot_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    if inserted == 0 {
        tx.commit().await?;
        return Ok(Json(ResultAck {
            ack: true,
            duplicate: true,
            burst: false,
        }));
    }

    // Transition the instruction (guard on current status for late results).
    let new_status = if req.policy_rejected.is_some() {
        "rejected"
    } else if req.reboot_initiated {
        "completed" // the box is going down; success confirmed via boot_id later
    } else if req.timed_out || req.exit_code != Some(0) {
        "failed"
    } else {
        "completed"
    };

    let transitioned = sqlx::query(
        "UPDATE instructions SET status = $2, completed_at = now()
         WHERE id = $1 AND status = 'dispatched'",
    )
    .bind(inst.id)
    .bind(new_status)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    let event = match new_status {
        "completed" => "instruction.completed",
        "rejected" => "policy.deny_agent_side",
        _ => "instruction.failed",
    };
    audit_tx(
        &mut tx,
        "node",
        Some(agent_id),
        Some(inst.session_id),
        Some(inst.id),
        event,
        serde_json::json!({
            "exit_code": req.exit_code,
            "timed_out": req.timed_out,
            "policy_rejected": req.policy_rejected,
            "reboot_initiated": req.reboot_initiated,
            "duration_ms": req.duration_ms,
        }),
    )
    .await?;

    // Commit any alternate with the result: a duplicate submission or a node
    // restart must never schedule it twice. advance_session checks for open
    // instructions before closing a shared one-shot session.
    if transitioned > 0 && new_status == "failed" && inst.ask_id.is_some() {
        queue_update_alternate(&state, &mut tx, &inst).await?;
    }
    tx.commit().await?;

    // Advance the session (planner runs async; the agent's burst checkin
    // will find the next instruction or a "planning" idle).
    if transitioned > 0 {
        let p = state.planner.clone();
        let sid = inst.session_id;
        tokio::spawn(async move {
            crate::session::advance_session(&p, sid).await;
        });
    }

    Ok(Json(ResultAck {
        ack: true,
        duplicate: false,
        burst: true,
    }))
}

async fn queue_update_alternate(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    inst: &InstructionRow,
) -> Result<(), sqlx::Error> {
    use crate::ask_translate::{SystemType, alternate_update_query, gate_command};
    use ainguard_common::contract::Risk;
    use ainguard_common::policy::{Decision, Mode};

    // One alternate per host and task. Never replay operator commands or
    // retry policy refusals, aborted sessions, or retired agents.
    let row: Option<(String, String, serde_json::Value)> = sqlx::query_as(
        "SELECT a.os, a.mode, COALESCE(c.frame, '{}'::jsonb)
         FROM sessions s JOIN agents a ON a.id = s.agent_id
         LEFT JOIN asset_context c ON c.agent_id = a.id
         WHERE s.id = $1 AND s.completed_at IS NULL AND a.status = 'active'
           AND EXISTS (SELECT 1 FROM asks WHERE id = $2 AND update_check)
           AND NOT EXISTS (SELECT 1 FROM instructions i WHERE i.ask_id = $2
                           AND i.agent_id = a.id AND i.id <> $3)
         FOR UPDATE OF s",
    )
    .bind(inst.session_id)
    .bind(inst.ask_id)
    .bind(inst.id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((os, mode, frame)) = row else {
        return Ok(());
    };
    let mut system = SystemType::from_frame(&frame);
    system.platform = os.trim().to_ascii_lowercase();
    let Some(command) = alternate_update_query(&system, &inst.command) else {
        return Ok(());
    };
    let mode = Mode::parse(&mode).unwrap_or(Mode::Monitor);
    if mode == Mode::Monitor {
        return Ok(());
    }
    let (status, risk) = match gate_command(&state.planner, command, mode, &frame) {
        Decision::Allow {
            risk: risk @ (Risk::ReadOnly | Risk::PkgQuery),
        } => ("pending", risk),
        Decision::RequiresApproval { risk, .. } => ("awaiting_approval", risk),
        _ => return Ok(()),
    };
    let id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO instructions (id, session_id, agent_id, seq, phase, command, purpose,
                                  llm_risk, effective_risk, status, timeout_secs, ask_id)
         SELECT $1,$2,$3,COALESCE(MAX(seq),0)+1,'assess',$4,'Alternate update query',
                'pkg_query',$5,$6,$7,$8 FROM instructions WHERE session_id = $2",
    )
    .bind(id)
    .bind(inst.session_id)
    .bind(inst.agent_id)
    .bind(command)
    .bind(risk.as_str())
    .bind(status)
    .bind(inst.timeout_secs)
    .bind(inst.ask_id)
    .execute(&mut *conn)
    .await?;
    audit_tx(
        conn,
        "node",
        Some(inst.agent_id),
        Some(inst.session_id),
        Some(id),
        "instruction.update_alternate",
        serde_json::json!({"previous": inst.id, "status": status}),
    )
    .await
}

fn truncate_utf8(s: &mut String, max: usize) {
    if s.len() > max {
        let mut end = max;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
}
