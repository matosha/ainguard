//! The planner: one LLM turn for one session, with contract parsing,
//! policy gating, and context-frame maintenance.

pub mod backend;
pub mod claude;
pub mod llama;
pub mod prompt;
pub mod providers;

use crate::blast;
use crate::db::{AgentRow, ContextRow, InstructionRow, ResultRow, SessionRow, audit};
use crate::session::stall_session;
use crate::state::PlannerCtx;
use ainguard_common::contract::{Phase, Risk, parse_llm_response};
use ainguard_common::mergepatch::{merge_patch, patch_changes};
use ainguard_common::policy::{Decision, EvalContext, Mode};
use prompt::{PromptParams, TurnView};
use uuid::Uuid;

/// Advance `session` by one planner turn. Errors are logged by the caller;
/// transient LLM outages leave the session untouched (the scheduler kicks it).
pub async fn plan_next(state: &PlannerCtx, session: &SessionRow) -> anyhow::Result<()> {
    let agent: AgentRow = sqlx::query_as("SELECT * FROM agents WHERE id = $1")
        .bind(session.agent_id)
        .fetch_one(&state.pool)
        .await?;

    let mode = Mode::parse(&agent.mode).unwrap_or(Mode::Monitor);
    if mode == Mode::Monitor {
        return Ok(());
    }

    let ctx_row: ContextRow = sqlx::query_as("SELECT * FROM asset_context WHERE agent_id = $1")
        .bind(agent.id)
        .fetch_one(&state.pool)
        .await?;

    let mut frame = ctx_row.frame.clone();
    let mut frame_version = ctx_row.version;
    let has_frame =
        frame.as_object().map(|o| !o.is_empty()).unwrap_or(false) && !session.force_recon;

    // Gather turn history.
    let instructions: Vec<InstructionRow> =
        sqlx::query_as("SELECT * FROM instructions WHERE session_id = $1 ORDER BY seq")
            .bind(session.id)
            .fetch_all(&state.pool)
            .await?;
    let mut turns: Vec<TurnView> = Vec::with_capacity(instructions.len());
    for inst in instructions {
        let result: Option<ResultRow> =
            sqlx::query_as("SELECT * FROM instruction_results WHERE instruction_id = $1")
                .bind(inst.id)
                .fetch_optional(&state.pool)
                .await?;
        turns.push(TurnView {
            instruction: inst,
            result,
        });
    }

    // Do not merge measured data into the model-writable frame or policy input.
    let measured = crate::software::context(&state.pool, agent.id, &session.summary).await?;
    let mut corrections: Vec<String> = Vec::new();
    let max_attempts = state.config.llm.max_rejections.max(1);

    for attempt in 0..max_attempts {
        let mut prompt_frame = frame.clone();
        if let Some(snapshot) = &measured {
            prompt_frame["measured_software"] = snapshot.clone();
        }
        let system =
            prompt::build_system(&state.system_prompt_template, mode, has_frame, &agent.os);
        let user = prompt::build_user(PromptParams {
            mode,
            phase: Phase::parse(&session.phase).unwrap_or(Phase::Recon),
            frame: &prompt_frame,
            frame_version,
            has_frame,
            host_os: &agent.os,
            summary: &session.summary,
            turns: &turns,
            window_turns: state.config.llm.window_turns,
            max_chars: state.config.llm.max_prompt_chars,
            attempt: attempt + 1,
            max_attempts,
            corrections: &corrections,
        });

        let raw = match state.llm.chat(&system, &user).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(session_id = %session.id, error = %e, "llm unavailable; session left for scheduler");
                return Ok(());
            }
        };

        let resp = match parse_llm_response(&raw) {
            Ok(r) => r,
            Err(err) => {
                tracing::info!(session_id = %session.id, attempt, error = %err, "llm contract violation");
                corrections.push(state.correction_prompt_template.replace("{{ERROR}}", &err));
                continue;
            }
        };

        if !resp.done && !crate::ask_translate::command_matches(&agent.os, &resp.next_command).await
        {
            corrections.push(format!(
                "Wrong platform or shell syntax. Use native commands for {}.",
                agent.os
            ));
            continue;
        }

        // Node-enforced done rules: done only from verify/secure, and only
        // after at least one completed verify-phase instruction.
        if resp.done {
            let verified = turns.iter().any(|t| {
                t.instruction.phase == "verify"
                    && t.instruction.status == "completed"
                    && t.result.as_ref().and_then(|r| r.exit_code) == Some(0)
            });
            let phase_ok = matches!(resp.phase, Phase::Verify | Phase::Secure);
            if !phase_ok || !verified {
                corrections.push(
                    "done=true is only allowed with phase=verify after at least one verify-phase \
                     command succeeded with exit=0. Run a verification command first."
                        .to_string(),
                );
                continue;
            }
        }

        // Apply the context-frame merge patch.
        //
        // The patch is applied to a scratch copy and schema-checked before the
        // live frame moves. A frame that fails the check is not stored at all:
        // the frame is not a description, it is an input to the planner prompt,
        // the policy EvalContext and the ask-path system fingerprint, so a frame
        // that contradicts itself is a wrong command waiting to happen — the
        // model stating `family` alongside `distro` has already described a
        // production Ubuntu host as the wrong lineage and invited commands for
        // the wrong release (`ainguard_common::schema` has the frames). The model
        // is handed the violations as a correction and gets another attempt
        // instead, on the same budget the policy gate uses; if it never
        // produces a clean frame the session stalls, which is the point.
        if let Some(patch) = &resp.context_update
            && patch_changes(&frame, patch)
        {
            let mut candidate = frame.clone();
            merge_patch(&mut candidate, patch);
            if let Some(fields) = candidate.as_object_mut() {
                fields.remove("measured_software");
            }
            // `normalize` repairs what is derivable and reports what is
            // not, so a frame with a contradictory `family` comes back
            // clean but rewritten. We persist `candidate` *after* that
            // rewrite — storing the raw patched value instead is how the
            // contradiction got into the frame in the first place.
            let violations = ainguard_common::schema::normalize(&mut candidate);
            if !violations.is_empty() {
                let listed: Vec<String> = violations.iter().map(|v| v.message()).collect();
                audit(
                    &state.pool,
                    "llm",
                    Some(agent.id),
                    Some(session.id),
                    None,
                    "context.rejected",
                    serde_json::json!({"violations": listed, "patch": patch}),
                )
                .await;
                tracing::info!(
                    session_id = %session.id,
                    attempt,
                    violations = ?listed,
                    "context_update rejected by the frame schema; not stored"
                );
                // Into the retry loop: the corrections vector is fed back
                // to the model on the next attempt and is bounded by
                // max_attempts, so a model that will not state the host
                // correctly exhausts the session rather than poisoning the
                // frame.
                corrections.push(ainguard_common::schema::correction(&violations));
                continue;
            }
            frame = candidate;
            frame_version += 1;
            sqlx::query(
                "UPDATE asset_context SET frame = $2, version = version + 1, updated_at = now()
                 WHERE agent_id = $1",
            )
            .bind(agent.id)
            .bind(&frame)
            .execute(&state.pool)
            .await?;
        }

        // Update session bookkeeping from this turn.
        let new_summary = if resp.summary.is_empty() {
            session.summary.clone()
        } else {
            resp.summary.clone()
        };
        sqlx::query(
            "UPDATE sessions SET phase = $2, summary = $3, turn_count = turn_count + 1
             WHERE id = $1",
        )
        .bind(session.id)
        .bind(resp.phase.as_str())
        .bind(&new_summary)
        .execute(&state.pool)
        .await?;

        if resp.done {
            complete_session(state, session, &resp.analysis).await?;
            return Ok(());
        }

        // Deterministic duplicate guard — model-thrash protection: a command
        // that already has a row in this session cannot produce new
        // information, and a model that re-proposes it is not reading its own
        // output. Reject it exactly like a policy Deny: record a row, feed a
        // correction back, count against the rejection cap, and let the loop
        // retry. (Within this same tick the policy gate catches exact repeats
        // of just-denied commands with the real rule name, so this guard
        // mostly bites across ticks.)
        let dup_cmd = resp.next_command.trim();
        if !dup_cmd.is_empty()
            && turns
                .iter()
                .any(|t| t.instruction.command.trim() == dup_cmd)
        {
            insert_rejected(state, session, &resp, "no-verbatim-repeat").await?;
            audit(
                &state.pool,
                "policy",
                Some(agent.id),
                Some(session.id),
                None,
                "instruction.duplicate_rejected",
                serde_json::json!({"command": dup_cmd}),
            )
            .await;
            corrections.push(
                "Your command was REJECTED (duplicate): this exact command is already in the \
                 session's turn history, so it cannot produce new information. Re-read the \
                 output of that turn and choose a different approach."
                    .to_owned(),
            );
            let rejections: i32 = sqlx::query_scalar(
                "UPDATE sessions SET llm_rejections = llm_rejections + 1 WHERE id = $1 RETURNING llm_rejections",
            )
            .bind(session.id)
            .fetch_one(&state.pool)
            .await?;
            if rejections as u32 >= state.config.llm.max_rejections {
                stall_session(
                    &state.pool,
                    session.id,
                    agent.id,
                    "repeat-command rejection cap",
                )
                .await?;
                return Ok(());
            }
            continue;
        }

        // Policy gate.
        let ctx = EvalContext::from_frame(&frame);
        match state.policy.evaluate(&resp.next_command, mode, &ctx) {
            Decision::Deny { rule, reason } => {
                insert_rejected(state, session, &resp, &rule).await?;
                audit(
                    &state.pool,
                    "policy",
                    Some(agent.id),
                    Some(session.id),
                    None,
                    "instruction.policy_rejected",
                    serde_json::json!({"command": resp.next_command, "rule": rule}),
                )
                .await;
                corrections.push(format!(
                    "Your command was REJECTED by the policy engine: {reason}. \
                     Choose a different approach."
                ));
                let rejections: i32 = sqlx::query_scalar(
                    "UPDATE sessions SET llm_rejections = llm_rejections + 1 WHERE id = $1 RETURNING llm_rejections",
                )
                .bind(session.id)
                .fetch_one(&state.pool)
                .await?;
                if rejections as u32 >= state.config.llm.max_rejections {
                    stall_session(&state.pool, session.id, agent.id, "policy rejection cap")
                        .await?;
                    return Ok(());
                }
                continue;
            }
            Decision::RequiresApproval { risk, reason } => {
                // A change that needs approval is gated on the same fleet-wide
                // admission as everything else: a paused fleet should not
                // accumulate *new* proposed changes, and a fleet already
                // running its cap's worth of change work should not stack
                // more behind it. This is a gate, not the bound itself —
                // `blast::IN_FLIGHT` counts `dispatched` alone, so the
                // instructions a fan-out queues never count against
                // themselves and the cap throttles a roll instead of
                // deadlocking it.
                if !change_admitted(state, session, risk).await {
                    return Ok(());
                }
                insert_instruction(
                    state,
                    session,
                    &resp,
                    "awaiting_approval",
                    risk,
                    Some(&reason),
                )
                .await?;
                audit(
                    &state.pool,
                    "policy",
                    Some(agent.id),
                    Some(session.id),
                    None,
                    "instruction.awaiting_approval",
                    serde_json::json!({"command": resp.next_command, "reason": reason, "mode": mode.as_str()}),
                )
                .await;
                return Ok(());
            }
            Decision::Allow { risk } => {
                // Refuse the enqueue outright rather than inserting a `pending`
                // instruction: `pending` is inert only until the agent's next
                // check-in, and the cap exists to bound what one change can
                // reach, not to make it wait a poll interval.
                if !change_admitted(state, session, risk).await {
                    return Ok(());
                }
                insert_instruction(state, session, &resp, "pending", risk, None).await?;
                return Ok(());
            }
        }
    }

    // Out of attempts.
    stall_session(
        &state.pool,
        session.id,
        agent.id,
        "llm failed to produce a valid instruction within the attempt budget",
    )
    .await?;
    Ok(())
}

/// Consult the fleet-wide blast-radius control before enqueuing a change.
///
/// Returns `true` when the change may be enqueued. A refusal leaves the session
/// **active with no instruction**, which is the deliberate outcome: the 60s
/// scheduler tick picks up any active session whose instructions are all
/// resolved and runs another planner turn, so a paused or at-capacity fleet is
/// retried rather than stalled or — worse — allowed through.
///
/// This is the *planner* half of the bound: it stops the node from proposing
/// more change work than the fleet may run. It is deliberately not the only
/// gate — `blast.rs` puts the enforcement that actually holds at dispatch,
/// where an instruction enqueued by an ask, one enqueued before the cap was
/// lowered, or a released approval is really handed to an agent. The two are
/// not redundant: the in-flight count can change between them, so a change
/// admitted here may still find the fleet at capacity when it is dispatched.
///
/// Only change-risk work is gated. Recon (`read_only`, `pkg_query`) must keep
/// flowing while the fleet is paused — the operator who froze it still needs to
/// observe it, and observation is what tells them it is safe to resume.
async fn change_admitted(state: &PlannerCtx, session: &SessionRow, risk: Risk) -> bool {
    if !blast::is_change(risk) {
        return true;
    }
    match blast::admit_change(&state.config.blast, &state.pool).await {
        Ok(None) => true,
        Ok(Some(refusal)) => {
            tracing::info!(
                session_id = %session.id,
                agent_id = %session.agent_id,
                risk = risk.as_str(),
                refusal = %refusal,
                "change not enqueued; session left active for the next scheduler tick"
            );
            false
        }
        Err(e) => {
            // Fail closed. A database blip must not read as "unlimited
            // change"; refusing merely defers the turn, since the session
            // stays active and the scheduler retries it.
            tracing::warn!(
                session_id = %session.id,
                error = %e,
                "blast-radius check failed; refusing to enqueue this change"
            );
            false
        }
    }
}

async fn next_seq(pool: &crate::db::Pool, session_id: Uuid) -> Result<i32, sqlx::Error> {
    sqlx::query_scalar("SELECT COALESCE(MAX(seq), 0) + 1 FROM instructions WHERE session_id = $1")
        .bind(session_id)
        .fetch_one(pool)
        .await
}

async fn insert_instruction(
    state: &PlannerCtx,
    session: &SessionRow,
    resp: &ainguard_common::contract::LlmResponse,
    status: &str,
    risk: ainguard_common::contract::Risk,
    policy_note: Option<&str>,
) -> anyhow::Result<Uuid> {
    let id = Uuid::new_v4();
    // Default; the contract carries no timeout field, so there is nothing to
    // clamp — the previous `.max(30).min(1800)` was a no-op on this constant.
    let timeout = 300i32;
    sqlx::query(
        "INSERT INTO instructions
            (id, session_id, agent_id, seq, phase, command, purpose, llm_risk, effective_risk,
             status, timeout_secs, expect_reboot, policy_rule)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(id)
    .bind(session.id)
    .bind(session.agent_id)
    .bind(next_seq(&state.pool, session.id).await?)
    .bind(resp.phase.as_str())
    .bind(&resp.next_command)
    .bind(&resp.purpose)
    .bind(resp.risk.as_str())
    .bind(risk.as_str())
    .bind(status)
    .bind(timeout)
    .bind(risk == ainguard_common::contract::Risk::Reboot)
    .bind(policy_note)
    .execute(&state.pool)
    .await?;
    Ok(id)
}

async fn insert_rejected(
    state: &PlannerCtx,
    session: &SessionRow,
    resp: &ainguard_common::contract::LlmResponse,
    rule: &str,
) -> anyhow::Result<()> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO instructions
            (id, session_id, agent_id, seq, phase, command, purpose, llm_risk, effective_risk,
             status, policy_rule, decided_by, decided_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'unknown','rejected',$9,'policy:node', now())",
    )
    .bind(id)
    .bind(session.id)
    .bind(session.agent_id)
    .bind(next_seq(&state.pool, session.id).await?)
    .bind(resp.phase.as_str())
    .bind(&resp.next_command)
    .bind(&resp.purpose)
    .bind(resp.risk.as_str())
    .bind(rule)
    .execute(&state.pool)
    .await?;
    Ok(())
}

async fn complete_session(
    state: &PlannerCtx,
    session: &SessionRow,
    analysis: &str,
) -> anyhow::Result<()> {
    let summary = if analysis.is_empty() {
        session.summary.clone()
    } else if session.summary.is_empty() {
        analysis.to_string()
    } else {
        format!("{}\n---\nfinal: {}", session.summary, analysis)
    };
    sqlx::query(
        "UPDATE sessions SET phase = 'secure', summary = $2, completed_at = now()
         WHERE id = $1",
    )
    .bind(session.id)
    .bind(&summary)
    .execute(&state.pool)
    .await?;
    audit(
        &state.pool,
        "llm",
        Some(session.agent_id),
        Some(session.id),
        None,
        "session.completed",
        serde_json::json!({"verdict": analysis}),
    )
    .await;
    Ok(())
}
