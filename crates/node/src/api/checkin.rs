//! POST /v1/checkin — the agent's work-dispatch endpoint.
//!
//! Resolution order for an agent with an active session:
//!   1. in-flight dispatched instruction: reboot detection, expiry, else "planning"
//!   2. next pending/approved instruction: atomic dispatch (burst chaining)
//!   3. awaiting_approval exists: "awaiting_approval"
//!   4. nothing dispatchable: "planning" (planner runs in the background)

use super::{ApiError, PeerAddrExt};
use crate::auth::AgentIdentity;
use crate::blast;
use crate::db::{AgentRow, InstructionRow, Pool, SessionRow, audit};
use crate::state::AppState;
use ainguard_common::contract::Risk;
use ainguard_common::protocol::{
    CheckinCommon, CheckinRequest, CheckinResponse, IdlePayload, IdleReason, InstructionPayload,
    MIN_SUPPORTED_PROTOCOL_VERSION, SessionCompletePayload, protocol_supported,
    unsupported_protocol_message,
};
use axum::Json;
use axum::extract::State;
use chrono::Utc;
use uuid::Uuid;

const DEFAULT_LEASH_FLOOR_SECS: i64 = 600;
const REBOOT_LEASH_SECS: i64 = 1800;

/// Advisory-lock key that serialises change admission across the fleet. Any
/// node running this code takes the same key, which is what makes the cap hold
/// fleet-wide. Keep this value stable across versions during rolling upgrades.
const BLAST_ADMISSION_LOCK_KEY: i64 = 0x7433_635f_626c_6173;

/// Taken before the in-flight count, released at commit.
const ADMISSION_LOCK_SQL: &str = "SELECT pg_advisory_xact_lock($1)";

/// Has this instruction already had a held row written? See `audit_held_once`.
const HELD_ALREADY_AUDITED_SQL: &str = "SELECT EXISTS (SELECT 1 FROM audit_log \
     WHERE instruction_id = $1 AND event = 'instruction.held')";

/// In-flight change instructions, grouped by risk so the caller can apply
/// `blast::is_change` — the one definition of "a change" — instead of keeping a
/// second risk list here in SQL that would drift from it.
///
/// Only `dispatched` counts: see `blast::IN_FLIGHT` for why counting the
/// queued statuses would deadlock a fleet-wide roll rather than stage it.
const IN_FLIGHT_SQL: &str = "SELECT effective_risk, count(*) FROM instructions \
                              WHERE status = 'dispatched' GROUP BY effective_risk";

pub async fn checkin(
    State(state): State<AppState>,
    ident: AgentIdentity,
    peer: PeerAddrExt,
    Json(req): Json<CheckinRequest>,
) -> Result<Json<CheckinResponse>, ApiError> {
    let agent = ident.agent;
    let agent_id = agent.id;

    // Protocol version gate, before the liveness update below. Refusing here
    // rather than after recording the check-in matters: an agent too old for
    // this node must not look healthy in the console while it is in fact
    // getting nothing done. `protocol_version` is `#[serde(default)]`, so a
    // build predating versioning arrives as 0 — the same as a deliberate 0,
    // and the same answer. Audited with the agent_version and hostname so a
    // fleet-wide rollout problem is visible from the node, not just in each
    // host's logs (426 is what the operator will see there).
    if !protocol_supported(req.protocol_version) {
        let message = unsupported_protocol_message(req.protocol_version);
        audit(
            &state.pool,
            "node",
            Some(agent_id),
            None,
            None,
            "checkin.protocol_rejected",
            serde_json::json!({
                "protocol_version": req.protocol_version,
                "required": MIN_SUPPORTED_PROTOCOL_VERSION,
                "agent_version": req.agent_version,
                "hostname": req.hostname,
            }),
        )
        .await;
        tracing::warn!(
            %agent_id,
            version = req.protocol_version,
            agent_version = %req.agent_version,
            "check-in refused: agent protocol too old"
        );
        return Err(ApiError::new(
            axum::http::StatusCode::UPGRADE_REQUIRED,
            "unsupported_protocol",
            message,
        ));
    }

    let boot_changed = !req.boot_id.is_empty() && req.boot_id != agent.boot_id;

    // Refresh liveness + identity fields, and the address the agent last
    // dialed from (the console shows it as last_ip).
    //
    // `os` is backfilled only when still empty: the enrollment value is the
    // canonical one, and this branch exists solely for agents enrolled before
    // the column existed. An agent that genuinely reports "" never blanks a
    // populated row.
    let os = req.os.trim().to_ascii_lowercase();
    use ainguard_common::software::Report;
    let (replace_inventory, snapshot) = match &req.software {
        Some(Report::Snapshot(snapshot)) if snapshot.valid() => {
            (true, Some(sqlx::types::Json(snapshot)))
        }
        Some(_) => (false, None),
        None => (true, None),
    };
    // A queued request survives offline periods and failed uploads. If software
    // is disabled the regular check-in already contains all permitted facts.
    let refresh = sqlx::query_scalar::<_, Option<Uuid>>(
        "UPDATE agents SET last_seen_at = now(), hostname = $2, agent_version = $3,
                boot_id = $4, last_ip = $5, agent_uptime_secs = $7,
                host_uptime_secs = $8, system_profile = $9,
                software_inventory = CASE WHEN $10 THEN $11 ELSE software_inventory END,
                context_refresh = CASE WHEN $10 AND ($11 IS NULL OR context_refresh=$12)
                                       THEN NULL ELSE context_refresh END,
                os = CASE WHEN agents.os = '' AND $6 <> '' THEN $6 ELSE agents.os END
         WHERE id = $1 RETURNING context_refresh",
    )
    .bind(agent_id)
    .bind(&req.hostname)
    .bind(&req.agent_version)
    .bind(&req.boot_id)
    .bind(peer.0.ip().to_string())
    .bind(&os)
    .bind(req.agent_uptime_secs.and_then(|v| i64::try_from(v).ok()))
    .bind(i64::try_from(req.uptime_secs).ok().filter(|n| *n > 0))
    .bind(
        req.system_profile
            .as_ref()
            .filter(|p| p.valid())
            .map(sqlx::types::Json),
    )
    .bind(replace_inventory)
    .bind(snapshot)
    .bind(req.refreshed)
    .fetch_one(&state.pool)
    .await?;

    // Seed missing context without overwriting planner context or touching
    // the version on every poll. Only accept known package manager tokens.
    let manager = req.pkg_manager.as_deref().filter(|name| {
        *name != ainguard_common::schema::UNKNOWN
            && ainguard_common::schema::PKG_MANAGERS.contains(name)
    });
    if manager.is_some() || req.container.is_some() {
        sqlx::query(
            "UPDATE asset_context
             SET frame = frame || jsonb_strip_nulls(jsonb_build_object(
                 'pkg_manager', CASE WHEN COALESCE(frame->>'pkg_manager','') IN ('','unknown')
                                     THEN $2::text END,
                 'container', CASE WHEN NOT (frame ? 'container') THEN $3::boolean END)),
                 version = version + 1, updated_at = now()
             WHERE agent_id = $1 AND (
                 ($2::text IS NOT NULL AND COALESCE(frame->>'pkg_manager','') IN ('','unknown')) OR
                 ($3::boolean IS NOT NULL AND NOT (frame ? 'container')))",
        )
        .bind(agent_id)
        .bind(manager)
        .bind(req.container)
        .execute(&state.pool)
        .await?;
    }

    let session: Option<SessionRow> = sqlx::query_as(
        "SELECT * FROM sessions WHERE agent_id = $1 ORDER BY started_at DESC LIMIT 1",
    )
    .bind(agent_id)
    .fetch_optional(&state.pool)
    .await?;

    let common = CheckinCommon {
        refresh,
        mode: ainguard_common::policy::Mode::parse(&agent.mode)
            .unwrap_or(ainguard_common::policy::Mode::Monitor),
        policy_hash: state.planner.policy.hash().to_string(),
        server_time: Utc::now(),
    };

    // Keep inventory and liveness, but never dispatch (or retry) work in Monitor.
    let Some(session) = session.filter(|_| common.mode != ainguard_common::policy::Mode::Monitor)
    else {
        return Ok(Json(CheckinResponse::Idle(IdlePayload {
            poll_after_secs: state.config.poll_interval_secs,
            reason: IdleReason::NoWork,
            common,
        })));
    };

    // ---- completed session: deliver SessionComplete exactly once ------------
    if !session.is_active() {
        if session.notified_at.is_none() {
            sqlx::query("UPDATE sessions SET notified_at = now() WHERE id = $1")
                .bind(session.id)
                .execute(&state.pool)
                .await?;
            return Ok(Json(CheckinResponse::SessionComplete(
                SessionCompletePayload {
                    session_id: session.id.into(),
                    summary: session.summary.clone(),
                    poll_after_secs: state.config.poll_interval_secs,
                    common,
                },
            )));
        }
        return Ok(Json(CheckinResponse::Idle(IdlePayload {
            poll_after_secs: state.config.poll_interval_secs,
            reason: if session.phase == "secure" {
                IdleReason::Secure
            } else {
                IdleReason::NoWork
            },
            common,
        })));
    }

    // ---- active session ------------------------------------------------------

    // In-flight instruction?
    let inflight: Option<InstructionRow> = sqlx::query_as(
        "SELECT * FROM instructions WHERE session_id = $1 AND status = 'dispatched'
         ORDER BY seq LIMIT 1",
    )
    .bind(session.id)
    .fetch_optional(&state.pool)
    .await?;

    if let Some(inst) = inflight {
        // Reboot detection: agent came back with a new boot_id.
        if boot_changed && inst.expect_reboot {
            complete_reboot_instruction(&state, &agent, &session, &inst).await?;
        } else {
            let dispatched_at = inst.dispatched_at.unwrap_or_else(Utc::now);
            let leash = chrono::Duration::seconds(inst.leash_secs as i64);
            if Utc::now() - dispatched_at > leash {
                // Leave the actual expiry to the sweeper; tell the agent to wait.
                return Ok(Json(CheckinResponse::Idle(IdlePayload {
                    poll_after_secs: state.config.planning_poll_secs,
                    reason: IdleReason::Planning,
                    common,
                })));
            }
            return Ok(Json(CheckinResponse::Idle(IdlePayload {
                poll_after_secs: state.config.planning_poll_secs,
                reason: IdleReason::Planning,
                common,
            })));
        }
    }

    // Next dispatchable instruction (re-evaluated: reboot completion may have
    // queued a fresh one via advance_session... which runs async, so also look
    // at what exists right now).
    let leash_secs = next_leash_secs(&state, session.id).await?;
    match dispatch_next(&state.config.blast, &state.pool, session.id, leash_secs).await? {
        Dispatch::Sent(inst) => {
            audit(
                &state.pool,
                "node",
                Some(agent_id),
                Some(session.id),
                Some(inst.id),
                "instruction.dispatched",
                serde_json::json!({"command": inst.command, "seq": inst.seq}),
            )
            .await;
            return Ok(Json(CheckinResponse::Instruction(InstructionPayload {
                instruction_id: inst.id.into(),
                idempotency_key: inst.idempotency_key,
                command: inst.command,
                timeout_secs: inst.timeout_secs as u64,
                risk: Risk::parse(&inst.effective_risk).unwrap_or(Risk::Unknown),
                common,
            })));
        }
        Dispatch::Held {
            instruction_id,
            refusal,
        } => {
            // Held, not rejected: the instruction stays `pending` and goes out
            // on a later check-in, once capacity frees or an operator resumes.
            // The audit row — one per instruction, however long it stays held
            // (see `audit_held_once`) — is the only durable trace: the agent
            // sees an ordinary Idle (see the reason below), so the console has
            // to read this event to explain a roll that has stopped moving.
            audit_held_once(&state.pool, agent_id, session.id, instruction_id, refusal).await;
            tracing::info!(
                %agent_id,
                session_id = %session.id,
                instruction_id = %instruction_id,
                code = refusal.code(),
                reason = %refusal,
                "change instruction held by the blast-radius gate"
            );
            return Ok(Json(CheckinResponse::Idle(IdlePayload {
                poll_after_secs: state.config.planning_poll_secs,
                // `Planning` retries briskly and needs no protocol change,
                // which matters because a new IdleReason variant is a wire
                // change that every deployed agent must parse. It is
                // indistinguishable from ordinary planning to the agent,
                // deliberately: the audit row above is what tells an operator
                // the difference.
                reason: IdleReason::Planning,
                common,
            })));
        }
        Dispatch::Empty => {}
    }

    let awaiting: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM instructions WHERE session_id = $1 AND status = 'awaiting_approval'
         LIMIT 1",
    )
    .bind(session.id)
    .fetch_optional(&state.pool)
    .await?;

    Ok(Json(CheckinResponse::Idle(IdlePayload {
        poll_after_secs: if awaiting.is_some() {
            state.config.poll_interval_secs
        } else {
            state.config.planning_poll_secs
        },
        reason: if awaiting.is_some() {
            IdleReason::AwaitingApproval
        } else {
            IdleReason::Planning
        },
        common,
    })))
}

/// What one dispatch attempt produced.
enum Dispatch {
    /// Handed to the agent.
    Sent(Box<InstructionRow>),
    /// Nothing pending or approved to dispatch.
    Empty,
    /// A change-risk instruction was refused by the blast-radius gate and left
    /// `pending`, where it stays inert until something admits it.
    Held {
        instruction_id: Uuid,
        refusal: blast::Refusal,
    },
}

/// Dispatch the session's next pending/approved instruction.
///
/// With the blast controls explicitly disabled this is exactly the single atomic
/// statement it has always been, and takes no lock. Once either control is
/// set, admission runs inside a transaction holding a fleet-wide advisory
/// lock, because a bare count-then-dispatch is a check-then-act race: two
/// agents polling on the same cadence read the same in-flight count and both
/// dispatch past a cap of 1. With a whole fleet on one poll interval that is
/// not a rounding error — the cap has to hold at exactly 1, or it is not a
/// canary.
async fn dispatch_next(
    cfg: &blast::BlastConfig,
    pool: &Pool,
    session_id: Uuid,
    leash_secs: i32,
) -> Result<Dispatch, ApiError> {
    if cfg.unrestricted() {
        let inst = take_next_instruction(pool, session_id, leash_secs).await?;
        return Ok(match inst {
            Some(inst) => Dispatch::Sent(Box::new(inst)),
            None => Dispatch::Empty,
        });
    }

    let mut tx = pool.begin().await?;
    // Transaction-scoped, so it is released by the commit below and a node
    // that dies mid-gate (or a connection that drops) cannot leave the fleet
    // wedged. The per-row `FOR UPDATE SKIP LOCKED` in the dispatch statement
    // solves a different problem — two check-ins from the *same* agent — and
    // stays where it is.
    sqlx::query(ADMISSION_LOCK_SQL)
        .bind(BLAST_ADMISSION_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    // Peek the next candidate's risk before dispatching it. Only change-risk
    // work is gated: read-only asks and probes keep flowing while the fleet is
    // frozen, which is what lets an operator watch an estate they have stopped
    // changing.
    let candidate: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT id, effective_risk FROM instructions
          WHERE session_id = $1 AND status IN ('pending','approved')
          ORDER BY seq LIMIT 1",
    )
    .bind(session_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((instruction_id, risk)) = candidate else {
        tx.commit().await?;
        return Ok(Dispatch::Empty);
    };
    let risk = Risk::parse(&risk).unwrap_or(Risk::Unknown);

    let refusal = if blast::is_change(risk) {
        admit_in_tx(cfg, &mut tx).await?
    } else {
        None
    };
    if let Some(refusal) = refusal {
        // The row is left untouched. Committing still matters: it releases
        // the advisory lock promptly rather than at connection return.
        tx.commit().await?;
        return Ok(Dispatch::Held {
            instruction_id,
            refusal,
        });
    }

    // By id, not by re-running the ordering: between the peek and this
    // statement another writer could retire the very row we admitted (a
    // sweeper cancelling it, say), and a re-ordered `LIMIT 1` would then hand
    // over the *next* row — possibly a change that never faced the gate.
    // Targeting the admitted id makes that failure mode a no-op instead.
    let inst = take_instruction_by_id(&mut tx, instruction_id, leash_secs).await?;
    tx.commit().await?;
    Ok(match inst {
        Some(inst) => Dispatch::Sent(Box::new(inst)),
        None => Dispatch::Empty,
    })
}

/// Admission decision with the in-flight count read inside the caller's
/// transaction — that is, under the advisory lock taken above.
///
/// Deliberately not `blast::admit_change`: that takes a `&Pool`, so its count
/// would run on a second connection *outside* this transaction and before this
/// transaction's dispatch commits. That is precisely the race the lock exists
/// to close, and it also risks pool exhaustion — a fleet polling at once can
/// hold every pooled connection in a gate transaction that then needs one more
/// connection for the count, and cannot proceed without it. The *decision* is
/// still `blast::admit`, so there is one implementation of the bound.
async fn admit_in_tx(
    cfg: &blast::BlastConfig,
    tx: &mut sqlx::PgConnection,
) -> Result<Option<blast::Refusal>, sqlx::Error> {
    // Both controls are answered without a count, so do not spend a query (or,
    // under a paused fleet, a round trip per check-in) finding that out. This
    // guard is about I/O only — the decision below is `blast::admit`'s.
    if cfg.paused || cfg.max_concurrent_change <= 0 {
        return Ok(blast::admit(cfg, 0));
    }

    let rows: Vec<(String, i64)> = sqlx::query_as(IN_FLIGHT_SQL).fetch_all(tx).await?;
    let in_flight: i64 = rows
        .iter()
        .filter(|(risk, _)| blast::is_change(Risk::parse(risk).unwrap_or(Risk::Unknown)))
        .map(|(_, count)| *count)
        .sum();

    Ok(blast::admit(cfg, in_flight))
}

/// Write the `instruction.held` audit row at most once per instruction.
///
/// The hold repeats on every poll — the agent retries at the planning cadence
/// for as long as the gate refuses — but `audit_log` is the compliance record
/// and is kept forever by default (`audit_days = 0`), so a row per poll is not
/// merely noise: it grows the permanent table without bound during exactly the
/// events this cap exists for (a 100-host capped roll writes on the order of
/// 288k rows over four hours; a long pause on the order of 1.7M a day) and
/// buries the entries an auditor is looking for. An operator needs "this
/// instruction is being held, and why" once, so the row is edge-triggered.
///
/// A failed existence check counts as "not audited yet": a duplicate row is a
/// far smaller harm than losing the only durable record that a roll stopped.
async fn audit_held_once(
    pool: &Pool,
    agent_id: Uuid,
    session_id: Uuid,
    instruction_id: Uuid,
    refusal: blast::Refusal,
) {
    let already: bool = sqlx::query_scalar(HELD_ALREADY_AUDITED_SQL)
        .bind(instruction_id)
        .fetch_one(pool)
        .await
        .unwrap_or(false);
    if already {
        return;
    }
    audit(
        pool,
        "node",
        Some(agent_id),
        Some(session_id),
        Some(instruction_id),
        "instruction.held",
        serde_json::json!({
            "code": refusal.code(),
            "reason": refusal.to_string(),
        }),
    )
    .await;
}

/// Claim the lowest-seq pending/approved instruction for this session.
/// `SKIP LOCKED` keeps two concurrent check-ins from the same agent off the
/// same row.
async fn take_next_instruction(
    pool: &Pool,
    session_id: Uuid,
    leash_secs: i32,
) -> Result<Option<InstructionRow>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE instructions SET status = 'dispatched', dispatched_at = now(), leash_secs = $2
         WHERE id = (
             SELECT id FROM instructions
             WHERE session_id = $1 AND status IN ('pending','approved')
             ORDER BY seq LIMIT 1
             FOR UPDATE SKIP LOCKED
         )
         RETURNING *",
    )
    .bind(session_id)
    .bind(leash_secs)
    .fetch_optional(pool)
    .await
}

/// Claim one specific instruction, for the gated path — see the call site for
/// why it is by id rather than by re-running the ordering.
async fn take_instruction_by_id(
    tx: &mut sqlx::PgConnection,
    id: Uuid,
    leash_secs: i32,
) -> Result<Option<InstructionRow>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE instructions SET status = 'dispatched', dispatched_at = now(), leash_secs = $2
         WHERE id = $1 AND status IN ('pending','approved')
         RETURNING *",
    )
    .bind(id)
    .bind(leash_secs)
    .fetch_optional(tx)
    .await
}

/// The agent rebooted mid-session: complete the reboot instruction with a
/// synthetic result and kick the planner forward.
async fn complete_reboot_instruction(
    state: &AppState,
    agent: &AgentRow,
    session: &SessionRow,
    inst: &InstructionRow,
) -> Result<(), ApiError> {
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO instruction_results
            (instruction_id, exit_code, timed_out, stdout, stderr, truncated,
             reboot_initiated, duration_ms, agent_boot_id)
         VALUES ($1, 0, false, $2, '', false, true, 0, $3)
         ON CONFLICT (instruction_id) DO NOTHING",
    )
    .bind(inst.id)
    .bind("reboot confirmed by boot_id change")
    .bind(&agent.boot_id)
    .execute(&mut *tx)
    .await?;

    let changed = sqlx::query(
        "UPDATE instructions SET status = 'completed', completed_at = now()
         WHERE id = $1 AND status = 'dispatched'",
    )
    .bind(inst.id)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    if changed > 0 {
        crate::db::audit_tx(
            &mut tx,
            "node",
            Some(agent.id),
            Some(session.id),
            Some(inst.id),
            "instruction.completed",
            serde_json::json!({"via": "boot_id_change"}),
        )
        .await?;
    }
    tx.commit().await?;

    if changed > 0 {
        let p = state.planner.clone();
        let sid = session.id;
        tokio::spawn(async move {
            crate::session::advance_session(&p, sid).await;
        });
    }
    Ok(())
}

/// Expiry leash for the next dispatched instruction: longer right after a
/// reboot so the box has time to come back.
async fn next_leash_secs(state: &AppState, session_id: Uuid) -> Result<i32, ApiError> {
    let last_rebooted: Option<bool> = sqlx::query_scalar(
        "SELECT r.reboot_initiated
         FROM instructions i JOIN instruction_results r ON r.instruction_id = i.id
         WHERE i.session_id = $1 AND i.status = 'completed'
         ORDER BY i.seq DESC LIMIT 1",
    )
    .bind(session_id)
    .fetch_optional(&state.pool)
    .await?;

    Ok(if last_rebooted == Some(true) {
        REBOOT_LEASH_SECS as i32
    } else {
        DEFAULT_LEASH_FLOOR_SECS as i32
    })
}

// ------------------------------------------------------------------- tests

/// The gate's decisions, exercised without a database. The decision itself
/// lives in `blast::admit` and is tested there; what is pinned here is the
/// shape of the SQL this endpoint builds around it.
#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn capped(max: i64) -> blast::BlastConfig {
        blast::BlastConfig {
            paused: false,
            max_concurrent_change: max,
        }
    }

    /// The deadlock this cap had to be built around: a fleet-wide ask enqueues
    /// one instruction per host, so if the queued rows counted as in flight,
    /// the cap would see the whole fan-out the moment it was created, refuse
    /// every dispatch, and never let the count fall — the roll would freeze
    /// rather than stage. The first change must go.
    #[test]
    fn a_queued_fan_out_rolls_instead_of_deadlocking() {
        let cfg = capped(1);
        let fan_out = 40; // instructions enqueued at once, none dispatched yet
        assert!(
            blast::admit(&cfg, 0).is_none(),
            "the first change of a queued fan-out must dispatch"
        );
        assert!(
            blast::admit(&cfg, fan_out).is_some(),
            "counting queued work would refuse even that first change — the deadlock"
        );

        // Step the roll: one lands, in flight rises to the cap, everything
        // else waits; it completes, capacity frees, the next one goes.
        let mut in_flight = 0;
        let mut sent = 0;
        for _ in 0..fan_out {
            if blast::admit(&cfg, in_flight).is_none() {
                sent += 1;
                in_flight += 1;
            }
        }
        assert_eq!(sent, 1, "a cap of 1 admits exactly one change at a time");
        in_flight -= 1; // the first instruction's result came back
        assert!(
            blast::admit(&cfg, in_flight).is_none(),
            "resolving an in-flight change must admit the next pending one"
        );
    }

    /// A tripwire rather than a re-test of Postgres. Each invariant here has
    /// been wrong before and none of them would fail any other test:
    ///
    ///  - the count must look at `dispatched` rows only; counting queued
    ///    statuses deadlocks a fan-out (see `blast::IN_FLIGHT`);
    ///  - admission must take the advisory lock, or the cap it computes is a
    ///    check-then-act race against every other agent's check-in;
    ///  - the held audit must be guarded by an existence check, or the one
    ///    table that is never pruned grows by a row per poll.
    #[test]
    fn the_count_stays_narrow_and_under_the_lock() {
        assert!(ADMISSION_LOCK_SQL.contains("pg_advisory_xact_lock"));
        assert!(IN_FLIGHT_SQL.contains("status = 'dispatched'"));
        for queued in ["'pending'", "'approved'", "'awaiting_approval'"] {
            assert!(
                !IN_FLIGHT_SQL.contains(queued),
                "{queued} must not count as in flight"
            );
        }
        assert!(HELD_ALREADY_AUDITED_SQL.contains("event = 'instruction.held'"));
    }
}

/// The gated dispatch path against a real Postgres, in a scratch schema that is
/// dropped afterwards.
///
/// Skipped with a notice when `AINGUARD_TEST_DATABASE_URL` is unset — the same
/// convention `tests/common` uses for its gated tests, so a CI run without a
/// database stays green. These run the real migration set into the scratch
/// schema (which exercises migration 0007 too) and drive `dispatch_next` and
/// `audit_held_once` themselves, not a copy of their logic.
#[cfg(test)]
mod db_tests {
    use super::tests::capped;
    use super::*;
    use sqlx::Connection;
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::str::FromStr;

    /// A migrated pool whose connections resolve unqualified names inside a
    /// fresh schema. `None` when no test database is configured.
    ///
    /// A schema of its own rather than `public`: the test database is someone
    /// else's scratch instance, and a test that inserted agents, sessions and
    /// instructions into `public` would leave them there for the next run.
    async fn scratch() -> Option<(String, Pool)> {
        let dsn = match std::env::var("AINGUARD_TEST_DATABASE_URL") {
            Ok(dsn) if !dsn.trim().is_empty() => dsn,
            _ => {
                println!(
                    "SKIP checkin db tests: AINGUARD_TEST_DATABASE_URL is not set — see \
                     tests/common/mod.rs for the expected value"
                );
                return None;
            }
        };
        let base = PgConnectOptions::from_str(&dsn).expect("parsing AINGUARD_TEST_DATABASE_URL");
        let schema = format!("checkin_gate_test_{}", Uuid::new_v4().simple());

        let mut setup = sqlx::PgConnection::connect_with(&base)
            .await
            .expect("connecting to the test database");
        // Schema identifiers are generated here from a fixed prefix and UUID hex only.
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&mut setup)
            .await
            .expect("creating the scratch schema");
        drop(setup);

        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(base.options([("search_path", schema.as_str())]))
            .await
            .expect("connecting with search_path set to the scratch schema");
        crate::db::migrate(&pool).await.expect("running migrations");
        Some((schema, pool))
    }

    async fn drop_schema(pool: &Pool, schema: &str) {
        assert!(
            schema.starts_with("checkin_gate_test_")
                && schema
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        );
        if let Err(e) = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA IF EXISTS {schema} CASCADE"
        )))
        .execute(pool)
        .await
        {
            // Never fail the test on cleanup; a leftover schema is inert and
            // recognisable by name.
            println!("WARN could not drop scratch schema {schema}: {e}");
        }
    }

    /// A fresh agent + session to hang instructions off.
    async fn seed(pool: &Pool, label: &str) -> (Uuid, Uuid) {
        let agent_id: Uuid = sqlx::query_scalar(
            "INSERT INTO agents (hostname, cert_fingerprint, cert_not_after, mode)
             VALUES ($1, $2, now() + interval '365 days', 'moderate')
             RETURNING id",
        )
        .bind(label)
        .bind(Uuid::new_v4().as_bytes().to_vec())
        .fetch_one(pool)
        .await
        .expect("seeding an agent");
        let session_id: Uuid = sqlx::query_scalar(
            "INSERT INTO sessions (agent_id, phase) VALUES ($1, 'remediate') RETURNING id",
        )
        .bind(agent_id)
        .fetch_one(pool)
        .await
        .expect("seeding a session");
        (agent_id, session_id)
    }

    async fn enqueue(pool: &Pool, agent_id: Uuid, session_id: Uuid, seq: i32, risk: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO instructions (session_id, agent_id, seq, phase, command, llm_risk, effective_risk)
             VALUES ($1, $2, $3, 'remediate', $4, $5, $5) RETURNING id",
        )
        .bind(session_id)
        .bind(agent_id)
        .bind(seq)
        .bind(format!("echo seq-{seq}"))
        .bind(risk)
        .fetch_one(pool)
        .await
        .expect("enqueuing an instruction")
    }

    async fn status_of(pool: &Pool, id: Uuid) -> String {
        sqlx::query_scalar("SELECT status FROM instructions WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("reading an instruction status")
    }

    /// A fleet-wide fan-out against a cap of 1: the first change goes, the rest
    /// are held and stay `pending`, and the hold is audited once however many
    /// times the agent polls. Resolving the in-flight change admits the next.
    #[tokio::test]
    async fn a_capped_roll_holds_the_fan_out_and_audits_each_hold_once() {
        let Some((schema, pool)) = scratch().await else {
            return;
        };
        let (agent_id, session_id) = seed(&pool, "gate-capped").await;
        let first = enqueue(&pool, agent_id, session_id, 1, "install").await;
        let second = enqueue(&pool, agent_id, session_id, 2, "install").await;
        let third = enqueue(&pool, agent_id, session_id, 3, "install").await;
        let cfg = capped(1);

        match dispatch_next(&cfg, &pool, session_id, 900).await.unwrap() {
            Dispatch::Sent(inst) => assert_eq!(inst.id, first, "the lowest seq goes first"),
            other => panic!(
                "expected the first change to dispatch, got {}",
                label(&other)
            ),
        }

        // The cap is full. Every further poll holds the fan-out at seq 2 —
        // and, crucially, does not deadlock it: the count includes only what
        // is actually in flight, never the queued rows.
        for _ in 0..10 {
            match dispatch_next(&cfg, &pool, session_id, 900).await.unwrap() {
                Dispatch::Held {
                    instruction_id,
                    refusal,
                } => {
                    assert_eq!(instruction_id, second);
                    assert_eq!(refusal.code(), "change_capacity");
                    // Exactly what the handler does on a hold.
                    audit_held_once(&pool, agent_id, session_id, instruction_id, refusal).await;
                }
                other => panic!(
                    "expected the fan-out to be held at the cap, got {}",
                    label(&other)
                ),
            }
        }
        assert_eq!(
            status_of(&pool, second).await,
            "pending",
            "a held change stays queued for a later check-in"
        );
        assert_eq!(status_of(&pool, third).await, "pending");

        let held_rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE instruction_id = $1 AND event = 'instruction.held'",
        )
        .bind(second)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            held_rows, 1,
            "ten polls, one audit row — the hold is edge-triggered"
        );

        // The first change resolves: capacity frees and the roll advances.
        sqlx::query(
            "UPDATE instructions SET status = 'completed', completed_at = now() WHERE id = $1",
        )
        .bind(first)
        .execute(&pool)
        .await
        .unwrap();
        match dispatch_next(&cfg, &pool, session_id, 900).await.unwrap() {
            Dispatch::Sent(inst) => assert_eq!(inst.id, second, "capacity freed, so seq 2 goes"),
            other => panic!(
                "expected seq 2 after the first resolved, got {}",
                label(&other)
            ),
        }
        assert_eq!(
            status_of(&pool, third).await,
            "pending",
            "and the cap is full again"
        );

        drop_schema(&pool, &schema).await;
    }

    /// A frozen fleet refuses changes and keeps read-only work moving, so an
    /// operator can still observe an estate they have stopped changing. Gating
    /// is per candidate, not per queue: a read-only instruction *is* the next
    /// candidate here. (Queued behind a held change it would wait, which is the
    /// shipped semantic — the gate looks at the head of the queue only.)
    #[tokio::test]
    async fn a_paused_fleet_dispatches_read_only_work_but_holds_changes() {
        let Some((schema, pool)) = scratch().await else {
            return;
        };
        let paused = blast::BlastConfig {
            paused: true,
            max_concurrent_change: 0,
        };

        let (agent_a, session_a) = seed(&pool, "gate-paused-change").await;
        let change = enqueue(&pool, agent_a, session_a, 1, "restart").await;
        match dispatch_next(&paused, &pool, session_a, 900).await.unwrap() {
            Dispatch::Held {
                instruction_id,
                refusal,
            } => {
                assert_eq!(instruction_id, change);
                assert_eq!(refusal.code(), "fleet_paused");
            }
            other => panic!("a paused fleet must not run a restart: {}", label(&other)),
        }
        assert_eq!(status_of(&pool, change).await, "pending");

        let (agent_b, session_b) = seed(&pool, "gate-paused-probe").await;
        let probe = enqueue(&pool, agent_b, session_b, 1, "read_only").await;
        match dispatch_next(&paused, &pool, session_b, 900).await.unwrap() {
            Dispatch::Sent(inst) => assert_eq!(inst.id, probe, "read-only work still flows"),
            other => panic!("a paused fleet must still probe: {}", label(&other)),
        }

        drop_schema(&pool, &schema).await;
    }

    /// A description for the panic messages above.
    fn label(d: &Dispatch) -> &'static str {
        match d {
            Dispatch::Sent(_) => "a dispatch",
            Dispatch::Empty => "nothing to dispatch",
            Dispatch::Held { .. } => "a hold",
        }
    }
}
