//! Operator console: loopback-only plain-HTTP listener serving the embedded
//! SPA plus a small JSON API over the same Postgres pool the CLI uses.
//!
//! This is the first operator-facing HTTP surface in the node. It is bound to
//! a loopback address (enforced in `serve::serve_web`) and guarded
//! by a bearer token; it deliberately sits outside the mTLS agent API.

use crate::api::ApiError;
use crate::state::AppState;
use ainguard_common::contract::Risk;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

mod advisory_task;
mod console;
mod fleet;
mod labels;
/// Procedures: CRUD + one-shot runs for user-defined recurring work, plus the
/// cron scheduler pass. Child module so it can reuse the private fan-out and
/// target-resolution helpers in this file.
pub mod procedures_mod;
mod providers;
mod research;
mod usage;

/// Embedded SPA assets (index.html, style.css, app.js).
#[derive(RustEmbed)]
#[folder = "web/"]
struct Assets;

/// Cap result text returned by the console; the raw 64 KiB lives in the DB.
const MAX_RESPONSE_OUTPUT: usize = 8192;

pub fn web_router(state: AppState) -> Router {
    let api = Router::new()
        .route("/agents", get(agents))
        .route("/fleet", get(fleet::hosts))
        .route("/fleet/groups", get(fleet::groups))
        .route("/fleet/resolve", post(fleet::resolve))
        .route("/agents/{id}/refresh", post(refresh_context))
        .route("/agents/{id}", get(agent_detail).delete(agent_delete))
        .route("/agents/{id}/impact", get(agent_impact))
        .route("/status", get(status))
        .route("/monitoring", get(crate::monitoring::report))
        .route("/provider", get(providers::get).put(providers::save))
        .route("/provider/models", post(providers::models))
        .route("/provider/test", post(providers::test))
        .route("/overview", get(console::overview))
        .route("/usage", get(usage::list))
        .route(
            "/feeds",
            get(crate::intelligence::feeds::list).put(crate::intelligence::feeds::set),
        )
        .route(
            "/mitigations",
            get(crate::mitigation::list).post(crate::mitigation::create),
        )
        .route(
            "/mitigations/{id}",
            get(crate::mitigation::evidence).post(crate::mitigation::act),
        )
        .route(
            "/mitigations/{id}/explain/{run}",
            post(crate::mitigation::explain),
        )
        .route(
            "/advisories",
            get(crate::intelligence::list).post(crate::intelligence::ingest),
        )
        .route(
            "/advisories/{id}",
            get(crate::intelligence::detail).put(crate::intelligence::map),
        )
        .route("/outcomes", get(console::outcomes))
        .route("/labels", get(labels::list))
        .route("/labels/{kind}/{id}", axum::routing::put(labels::save))
        .route("/advisories/{id}/review", post(research::review))
        .route(
            "/advisories/{id}/context",
            axum::routing::put(research::save),
        )
        .route("/advisories/{id}/research", post(research::research))
        .route(
            "/advisories/{id}/task-question",
            post(advisory_task::propose),
        )
        .route("/approvals", get(approvals))
        .route("/approvals/count", get(approval_count))
        .route("/approvals/{id}/approve", post(approval_approve))
        .route("/approvals/{id}/reject", post(approval_reject))
        .route("/history", get(history))
        .route("/ask", post(ask))
        .route("/probe", post(probe))
        .route("/asks", get(asks_list))
        .route(
            "/procedures",
            get(procedures_mod::list_procedures).post(procedures_mod::create_procedure),
        )
        .route(
            "/procedures/{id}",
            get(procedures_mod::get_procedure)
                .put(procedures_mod::update_procedure)
                .delete(procedures_mod::delete_procedure),
        )
        .route("/procedures/{id}/run", post(procedures_mod::run_procedure))
        .route("/asks/{id}", get(ask_detail))
        .layer(middleware::from_fn_with_state(state.clone(), require_token))
        .with_state(state);

    Router::new()
        .route("/", get(index))
        .route("/{*path}", get(static_file))
        .nest("/api", api)
}

// ------------------------------------------------------------- bearer token

async fn require_token(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let Some(token) = state.config.web_token.as_deref().filter(|t| !t.is_empty()) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    {
        let presented = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        if !token_eq(presented, token) {
            return Err(StatusCode::UNAUTHORIZED);
        }
    }
    Ok(next.run(req).await)
}

/// Constant-time byte comparison of the console bearer token.
///
/// This token authorises fleet-wide dispatch, and `!=` on `str` stops at the
/// first differing byte: the time a wrong guess takes would tell an attacker
/// how many leading bytes were right, which recovers the token one byte at a
/// time. This walks every byte whatever happens.
///
/// The length check is the usual fast path and does leak the token's *length*.
/// That is standard and accepted — `subtle::ConstantTimeEq` and
/// `ring::constant_time::verify_slices_are_equal` both return early on a length
/// mismatch — and it is what the ecosystem generally accepts: length is a much
/// smaller secret than content, and any legitimate caller already has to know
/// the whole token. `str` is compared as bytes, so nothing is re-encoded.
fn token_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

// ------------------------------------------------------------------ static

async fn index() -> Response {
    static_file(Path("index.html".to_string())).await
}

async fn static_file(Path(path): Path<String>) -> Response {
    let path = if path.is_empty() {
        "index.html".into()
    } else {
        path
    };
    if path == "ainguard_image.webp" {
        let logo: &'static [u8] = include_bytes!("../../../../ainguard_image.webp");
        return ([(header::CONTENT_TYPE, "image/webp")], logo).into_response();
    }
    let Some(file) = Assets::get(&path) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let mime = match path.rsplit('.').next() {
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "application/javascript; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        _ => "text/html; charset=utf-8",
    };
    ([(header::CONTENT_TYPE, mime)], file.data.into_owned()).into_response()
}

// -------------------------------------------------------------- GET agents

#[derive(FromRow)]
struct AgentRow {
    id: Uuid,
    hostname: String,
    /// OS type the agent reported at pairing; '' for legacy rows.
    os: String,
    agent_version: String,
    boot_id: String,
    mode: String,
    status: String,
    last_seen_at: Option<DateTime<Utc>>,
    cert_not_after: DateTime<Utc>,
    last_ip: Option<String>,
    context_frame: Option<serde_json::Value>,
    /// The most recent session (active or completed) with a non-empty summary.
    latest_findings: Option<String>,
    session_id: Option<Uuid>,
    session_phase: Option<String>,
    session_turn_count: Option<i32>,
    session_summary: Option<String>,
    session_started_at: Option<DateTime<Utc>>,
    session_one_shot: Option<bool>,
    context_version: Option<i32>,
}

#[derive(Serialize)]
struct SessionView {
    id: Uuid,
    phase: String,
    turn_count: i32,
    summary: String,
    started_at: DateTime<Utc>,
    one_shot: bool,
}

#[derive(Serialize)]
struct AgentView {
    id: Uuid,
    hostname: String,
    /// OS type the agent reported at pairing ("windows", "linux", ...; empty
    /// until a new-enough agent has checked in).
    os: String,
    agent_version: String,
    boot_id: String,
    mode: String,
    status: String,
    last_seen_at: Option<DateTime<Utc>>,
    cert_not_after: DateTime<Utc>,
    /// IP the agent last checked in from (persisted from the mTLS peer).
    last_ip: Option<String>,
    /// Human-readable one-liner derived from the context frame, e.g.
    /// "Debian 12 · kernel 6.1.0 · systemd · apt · bare metal".
    context_statement: String,
    /// The most recent session (active or completed) with a non-empty summary.
    latest_findings: Option<String>,
    /// Seen within ~2× the advertised idle poll interval.
    connected: bool,
    context_version: Option<i32>,
    session: Option<SessionView>,
    /// The raw context frame as the agent last reported it. The console's
    /// asset-detail modal renders this; the one-liner above is its preview.
    #[serde(skip_serializing_if = "Option::is_none")]
    context_frame: Option<serde_json::Value>,
}

async fn agents(State(state): State<AppState>) -> Result<axum::Json<Vec<AgentView>>, ApiError> {
    let rows: Vec<AgentRow> = sqlx::query_as(
        "SELECT a.id, a.hostname, a.os, a.agent_version, a.boot_id, a.mode, a.status,
                a.last_seen_at, a.cert_not_after, a.last_ip,
                c.frame AS context_frame, c.version AS context_version,
                s.id AS session_id, s.phase AS session_phase,
                s.turn_count AS session_turn_count, s.summary AS session_summary,
                s.started_at AS session_started_at, s.one_shot AS session_one_shot,
                lf.summary AS latest_findings
         FROM agents a
         LEFT JOIN sessions s ON s.agent_id = a.id AND s.completed_at IS NULL
         LEFT JOIN asset_context c ON c.agent_id = a.id
         LEFT JOIN LATERAL (
             SELECT summary FROM sessions
             WHERE agent_id = a.id AND summary <> ''
             ORDER BY started_at DESC
             LIMIT 1
         ) lf ON true
         ORDER BY a.hostname LIMIT 101",
    )
    .fetch_all(&state.pool)
    .await?;
    if rows.len() > 100 {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "fleet_too_large",
            "Use the paged /api/fleet endpoint for more than 100 agents.",
        ));
    }

    let window = chrono::Duration::seconds(2 * state.config.poll_interval_secs as i64);
    let now = Utc::now();
    let views = rows
        .into_iter()
        .map(|r| AgentView {
            connected: r.last_seen_at.map(|t| now - t < window).unwrap_or(false),
            session: r.session_id.map(|id| SessionView {
                id,
                phase: r.session_phase.clone().unwrap_or_default(),
                turn_count: r.session_turn_count.unwrap_or(0),
                summary: r.session_summary.clone().unwrap_or_default(),
                started_at: r.session_started_at.unwrap_or_else(Utc::now),
                one_shot: r.session_one_shot.unwrap_or(false),
            }),
            id: r.id,
            hostname: r.hostname,
            os: r.os,
            agent_version: r.agent_version,
            boot_id: r.boot_id,
            mode: r.mode,
            status: r.status,
            last_seen_at: r.last_seen_at,
            cert_not_after: r.cert_not_after,
            last_ip: r.last_ip,
            context_statement: context_statement(
                r.context_frame.as_ref().unwrap_or(&serde_json::json!({})),
            ),
            latest_findings: r.latest_findings,
            context_version: r.context_version,
            context_frame: r.context_frame,
        })
        .collect();
    Ok(axum::Json(views))
}

/// Render an asset's context frame as a compact one-liner for the console.
/// Unknown/empty parts are dropped; an empty frame yields "".
fn context_statement(frame: &serde_json::Value) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(os) = frame.get("os").and_then(|o| o.as_object()) {
        let field = |k: &str| {
            os.get(k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "unknown")
        };
        // `distro` names the actual distribution; `family` only says which
        // lineage it belongs to. Preferring family renders Ubuntu 22.04 as the
        // nonsensical "Debian 22.04". Fall back to family when distro is
        // absent, and to `name` for non-Linux frames (windows/macos).
        let name = field("distro")
            .or_else(|| field("family"))
            .or_else(|| field("name"));
        let version = field("version");
        let codename = field("codename");
        if let Some(name) = name {
            let mut name = name.to_string();
            if let Some(first) = name.chars().next() {
                let upper: String = first.to_uppercase().collect();
                name.replace_range(0..first.len_utf8(), &upper);
            }
            parts.push(match (version, codename) {
                (Some(v), _) => format!("{name} {v}"),
                // No version: the codename is the only identity left ("jammy").
                (None, Some(c)) => format!("{name} ({c})"),
                (None, None) => name,
            });
        }
    }
    for (key, prefix) in [("kernel", "kernel "), ("init", ""), ("pkg_manager", "")] {
        if let Some(v) = frame
            .get(key)
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "unknown")
        {
            parts.push(format!("{prefix}{v}"));
        }
    }
    match frame.get("container").and_then(|v| v.as_bool()) {
        Some(true) => parts.push("container".into()),
        Some(false) => parts.push("bare metal".into()),
        None => {}
    }
    parts.join(" · ")
}

// -------------------------------------------------------------- GET history

#[derive(Deserialize)]
struct HistoryQuery {
    agent: Option<String>,
    #[serde(default = "default_limit")]
    limit: i64,
    #[serde(default)]
    offset: i64,
}

fn default_limit() -> i64 {
    50
}

#[derive(FromRow, Serialize)]
struct HistoryRow {
    id: Uuid,
    origin: Option<String>,
    created_by: Option<String>,
    decision_note: Option<String>,
    truncated: Option<bool>,
    session_id: Uuid,
    agent_id: Uuid,
    seq: i32,
    phase: String,
    command: String,
    purpose: String,
    status: String,
    ask_id: Option<Uuid>,
    created_at: DateTime<Utc>,
    dispatched_at: Option<DateTime<Utc>>,
    completed_at: Option<DateTime<Utc>>,
    hostname: String,
    exit_code: Option<i32>,
    duration_ms: Option<i64>,
    timed_out: Option<bool>,
    policy_rejected: Option<String>,
    stdout: Option<String>,
    stderr: Option<String>,
}

async fn history(
    State(state): State<AppState>,
    Query(q): Query<HistoryQuery>,
) -> Result<axum::Json<Vec<HistoryRow>>, ApiError> {
    let agent_id = match &q.agent {
        Some(a) => Some(
            crate::cli::find_agent(&state.pool, a)
                .await
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::NOT_FOUND,
                        "no_such_agent",
                        format!("unknown agent {a:?}"),
                    )
                })?
                .id,
        ),
        None => None,
    };
    let limit = q.limit.clamp(1, 500);
    let offset = q.offset.max(0);

    let mut rows: Vec<HistoryRow> = sqlx::query_as(
        "SELECT i.id, i.session_id, i.agent_id, i.seq, i.phase, i.command, i.purpose,
                i.status, i.ask_id, i.created_at, i.dispatched_at, i.completed_at,
                a.hostname, q.question AS origin, q.created_by, i.decision_note, r.truncated,
                r.exit_code, r.duration_ms, r.timed_out, r.policy_rejected,
                r.stdout, r.stderr
         FROM instructions i
         JOIN agents a ON a.id = i.agent_id
         LEFT JOIN instruction_results r ON r.instruction_id = i.id
         LEFT JOIN asks q ON q.id = i.ask_id
         WHERE ($1::uuid IS NULL OR i.agent_id = $1)
         ORDER BY i.created_at DESC
         LIMIT $2 OFFSET $3",
    )
    .bind(agent_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await?;

    for r in &mut rows {
        r.stdout = truncate_output(&r.stdout);
        r.stderr = truncate_output(&r.stderr);
    }
    Ok(axum::Json(rows))
}

// ------------------------------------------------------------------- ask

#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum AskTargets {
    All(String),
    Selected(Vec<String>),
}

#[derive(Deserialize)]
struct AskRequest {
    /// The operator's natural-language question. The LLM translates it into
    /// per-agent shell commands; it is never fanned out verbatim.
    question: String,
    #[serde(default)]
    targets: Option<AskTargets>,
    #[serde(default)]
    advisory_id: Option<String>,
    #[serde(default)]
    update_check: bool,
    #[serde(default = "default_timeout")]
    timeout_secs: i32,
}

fn default_timeout() -> i32 {
    300
}

#[derive(Serialize)]
struct AskTargetView {
    agent_id: Uuid,
    hostname: String,
    session_id: Uuid,
    instruction_id: Uuid,
    seq: i32,
    /// True when a fresh one-shot session was created for this ask (the
    /// console labels these "running"); false when the agent was busy and the
    /// ask was queued behind its existing session.
    fresh_session: bool,
}

/// A target the fan-out deliberately left out, and why. Enqueuing nothing for a
/// host is a decision the operator has to be able to see: an ask that reached
/// four of five hosts must never look like one that reached all five.
#[derive(Serialize)]
struct AskSkippedView {
    agent_id: Uuid,
    hostname: String,
    /// The system type translation assigned this host — which is why its
    /// command may differ from the rest of the fleet's.
    system: String,
    /// The risk that command classified as, in wire form.
    risk: String,
    /// Why it was held back, in the same words the whole-ask refusal uses.
    reason: String,
}

#[derive(Serialize)]
pub(crate) struct AskResponse {
    ask_id: Uuid,
    question: String,
    target: String,
    created_at: DateTime<Utc>,
    targets: Vec<AskTargetView>,
    /// Always present, so a caller can tell "nothing was held back" from "this
    /// node reports no such field".
    skipped: Vec<AskSkippedView>,
}

/// Fan an operator's natural-language question out to all active agents or a
/// selected set. The question is pushed to the LLM, which translates it into
/// one shell command per agent using its reported OS and context. Each
/// translated command is gated through the node policy engine before being
/// enqueued per agent; dispatch still happens on the agent's next check-in
/// (pull model).
async fn ask(
    State(state): State<AppState>,
    axum::Json(req): axum::Json<AskRequest>,
) -> Result<axum::Json<AskResponse>, ApiError> {
    let question = req.question.trim().to_string();
    if question.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "empty_question",
            "question must not be empty",
        ));
    }
    if question.len() > 4096 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "question_too_long",
            "question exceeds 4096 characters",
        ));
    }
    let mode = if let Some(id) = req.advisory_id.as_deref() {
        if req.update_check
            || !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM advisory_cases WHERE id=$1)",
            )
            .bind(id)
            .fetch_one(&state.pool)
            .await?
        {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "advisory_task",
                "Choose an existing advisory and turn off update-only review.",
            ));
        }
        TaskMode::Advisory(id)
    } else {
        TaskMode::ask(req.update_check)
    };
    let timeout_secs = req.timeout_secs.clamp(1, 3600);
    let (target_kind, targets) = resolve_targets(&state, req.targets).await?;
    fan_out_ask(
        &state,
        &question,
        mode,
        "operator",
        &target_kind,
        targets,
        timeout_secs,
    )
    .await
}

fn check_scope(size: usize) -> Result<(), ApiError> {
    if size > 100 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "scope_limit",
            "Choose at most 100 explicit targets. No partial batch was submitted.",
        ));
    }
    Ok(())
}

/// Resolve an explicit ask/probe target selector: "all" → every eligible
/// agent; a list → each id/hostname, resolved via the same lookup the CLI
/// uses. Returns `(kind, targets)` where kind is "all" or "selected".
async fn resolve_targets(
    state: &AppState,
    targets: Option<AskTargets>,
) -> Result<(String, Vec<(Uuid, String)>), ApiError> {
    const ALL_ACTIVE: &str =
        "SELECT id, hostname FROM agents WHERE status = 'active' AND mode <> 'monitor' LIMIT 101";
    match targets {
        None => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "missing_targets",
            "Select targets explicitly",
        )),
        Some(AskTargets::All(s)) if s == "all" => {
            let rows = sqlx::query_as(ALL_ACTIVE).fetch_all(&state.pool).await?;
            check_scope(rows.len())?;
            Ok(("all".into(), rows))
        }
        Some(AskTargets::All(s)) => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_targets",
            format!("targets must be \"all\" or a list of agent ids/hostnames, got {s:?}"),
        )),
        Some(AskTargets::Selected(ids)) => {
            check_scope(ids.len())?;
            if ids.is_empty() {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "empty_targets",
                    "select at least one active agent",
                ));
            }
            let mut seen = std::collections::HashSet::new();
            let mut out = Vec::with_capacity(ids.len());
            for id in ids {
                let a = crate::cli::find_agent(&state.pool, &id)
                    .await
                    .map_err(|_| {
                        ApiError::new(
                            StatusCode::NOT_FOUND,
                            "no_such_agent",
                            format!("unknown agent {id:?}"),
                        )
                    })?;
                // A retired (or suspended/revoked) agent is refused at the mTLS
                // layer, so it will never poll again: an instruction enqueued
                // for it would sit `pending` forever — open work for nobody,
                // holding fleet-wide change capacity. `"all"` already excludes
                // these; naming one explicitly must not sneak past that.
                if a.mode == "monitor" {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        "monitor_only",
                        "Monitor agents cannot run tasks",
                    ));
                }
                if a.status != "active" {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        "agent_not_active",
                        format!(
                            "agent {} ({}) is {}, not active; it cannot take new work",
                            a.hostname, a.id, a.status
                        ),
                    ));
                }
                if seen.insert(a.id) {
                    out.push((a.id, a.hostname));
                }
            }
            Ok(("selected".into(), out))
        }
    }
}

/// One target's translated command, classified but not yet written.
///
/// Classification has to finish for the whole fan-out before any of it is
/// written: the fleet-wide admission decision is only knowable once each
/// command's risk is known, and a refusal must not leave a half-fanned-out ask
/// — or an `asks` row with no instructions behind it — behind.
struct PlannedTarget {
    agent_id: Uuid,
    hostname: String,
    /// `SystemType::describe()` of the translate-time fingerprint; carried for
    /// the audit and skip records, where a bare agent id says nothing.
    system: String,
    command: String,
    purpose: String,
    status: &'static str,
    risk: Risk,
    /// `Some(reason)` when this target must not be enqueued. The reason is the
    /// same text the whole-ask refusal carries, so the two never diverge.
    held: Option<String>,
}

/// The fleet-wide admission decision for one already-classified command:
/// `Some(reason)` when a paused fleet must hold it back, `None` when it may go
/// out.
///
/// The decision turns on the *risk*, not on the pause alone. "Probe" and "ask"
/// describe how the fan-out was started, not what it turned out to be — a probe
/// marker can translate into an `install` on some system type — so nothing here
/// may assume a probe is observational. Read-only and package-query work stays
/// admissible, which is what lets an operator observe a fleet they have frozen.
fn pause_holding(paused: bool, risk: Risk) -> Option<String> {
    (paused && crate::blast::is_change(risk)).then(|| crate::blast::Refusal::Paused.to_string())
}

#[derive(Clone, Copy, PartialEq)]
enum TaskMode<'a> {
    Advisory(&'a str),
    Single,
    UpdateCheck,
    Probe,
}

impl TaskMode<'_> {
    fn ask(update_check: bool) -> Self {
        if update_check {
            Self::UpdateCheck
        } else {
            Self::Single
        }
    }
}

/// Shared fan-out for an operator ask and a periodic probe: translate the
/// `question`/marker with the given prompt template, classify every target's
/// translated command, then record an `asks` row of `kind` and per admitted
/// agent ensure/reuse the one-shot session, enqueue the gated instruction, and
/// audit. `targets` is already resolved; an empty set is the caller's concern
/// (ask keeps its historical translate-bail behaviour, probe rejects empty up
/// front).
///
/// There is no fleet-wide admission check before the translation, and there
/// cannot be an honest one: whether this fan-out is change work depends on what
/// the LLM turns the question into, which is precisely what the translation
/// produces. A check up here could only answer "the fleet is paused", not "this
/// ask is change work" — and refusing a probe or a read-only ask because the
/// fleet is frozen would blind the operator at the moment they most want to
/// look. So admission is decided per target, once `gate_command` has classified
/// it: while `[blast].paused` is set, change work is held back and read-only and
/// package-query work still goes out. That also means a probe cannot sneak
/// through on the assumption that probes are observational — the gate looks at
/// what this host's marker actually translated into.
///
/// `[blast].max_concurrent_change` is deliberately *not* applied here. It is
/// enforced where an instruction is dispatched, because a fleet-wide ask
/// enqueues one inert `pending` instruction per host and the cap is what lets
/// them roll out a few at a time; refusing the enqueue would turn a canary into
/// a hard stop and give one bound two implementations that could drift.
///
/// 503 for a whole-ask refusal, not 403: nothing about the request is wrong. The
/// fleet is in a state the operator changes, and the identical request succeeds
/// once they do.
async fn fan_out_ask(
    state: &AppState,
    question: &str,
    mode: TaskMode<'_>,
    actor: &str,
    target_kind: &str,
    targets: Vec<(Uuid, String)>,
    timeout_secs: i32,
) -> Result<axum::Json<AskResponse>, ApiError> {
    if targets.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "no_targets",
            "No eligible agents selected",
        ));
    }
    let (kind, prompt_template) = match mode {
        TaskMode::Probe => ("probe", &state.planner.probe_prompt_template),
        _ => ("ask", &state.planner.ask_prompt_template),
    };
    let update_check = mode == TaskMode::UpdateCheck;
    let advisory_id = match mode {
        TaskMode::Advisory(id) => Some(id),
        _ => None,
    };
    // Translate independently for every selected asset.
    let translation = crate::ask_translate::translate_with_template(
        &state.planner,
        prompt_template,
        question,
        &targets,
        update_check,
        advisory_id.is_some(),
    )
    .await
    .map_err(|e| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "ask_translation_failed",
            format!("LLM could not translate the question: {e}"),
        )
    })?;

    let via = if kind == "probe" {
        "web_probe"
    } else {
        "web_ask"
    };

    // Classify every target before writing anything. A `Deny` aborts here,
    // before the `asks` row exists — a policy rejection on one host's translated
    // command must not leave the rest of the fan-out half-created.
    let mut plan = Vec::with_capacity(targets.len());
    for (agent_id, hostname) in targets {
        let tc = translation.get(&agent_id).ok_or_else(|| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "no_translation",
                "no translated command for this agent's system type",
            )
        })?;

        // Re-read the frame now for policy gating: the gate should see the
        // agent's current frame, not the translate-time snapshot.
        let frame: serde_json::Value =
            sqlx::query_scalar("SELECT frame FROM asset_context WHERE agent_id = $1")
                .bind(agent_id)
                .fetch_optional(&state.pool)
                .await?
                .unwrap_or_else(|| serde_json::json!({}));

        // Gate through the node policy for this agent's mode + frame.
        let mode = ainguard_common::policy::Mode::parse(
            &sqlx::query_scalar::<_, String>("SELECT mode FROM agents WHERE id = $1")
                .bind(agent_id)
                .fetch_one(&state.pool)
                .await?,
        )
        .unwrap_or(ainguard_common::policy::Mode::Monitor);
        let decision =
            crate::ask_translate::gate_command(&state.planner, &tc.command, mode, &frame);
        let (status, effective_risk) = match decision {
            ainguard_common::policy::Decision::Allow { risk } => ("pending", risk),
            ainguard_common::policy::Decision::RequiresApproval { risk, .. } => {
                ("awaiting_approval", risk)
            }
            ainguard_common::policy::Decision::Deny { rule, reason } => {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "policy_denied",
                    format!("translated command rejected by policy rule `{rule}`: {reason}"),
                ));
            }
        };

        if advisory_id.is_some() && (status != "pending" || crate::blast::is_change(effective_risk))
        {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "advisory_query_only",
                format!(
                    "{hostname}: policy does not allow the built-in inventory query for this asset. Check the node policy and agent mode. Nothing was queued."
                ),
            ));
        }

        // Fleet-wide admission, now that there is a risk to admit on. Held
        // rather than refused outright, so one install-risk translation among
        // read-only ones does not take the operator's visibility away with it.
        let held = pause_holding(state.config.blast.paused, effective_risk);
        plan.push(PlannedTarget {
            agent_id,
            hostname,
            system: tc.system.describe(),
            command: tc.command.clone(),
            purpose: tc.purpose.clone(),
            status,
            risk: effective_risk,
            held,
        });
    }

    // Nothing would go out: refuse the ask before the `asks` row is created,
    // rather than leave a run with no instructions behind it for the console to
    // render as an empty, permanently "0 host" ask.
    if !plan.is_empty() && plan.iter().all(|p| p.held.is_some()) {
        let refusal = crate::blast::Refusal::Paused;
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            refusal.code(),
            format!(
                "{refusal}; all {} target(s) of this {kind} translate to change work",
                plan.len()
            ),
        ));
    }

    let ask_id: Uuid = sqlx::query_scalar(
        "INSERT INTO asks (question, target, kind, update_check, created_by, advisory_id) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(question)
    .bind(target_kind)
    .bind(kind)
    .bind(update_check)
    .bind(actor)
    .bind(advisory_id)
    .fetch_one(&state.pool)
    .await?;

    let mut views = Vec::with_capacity(plan.len());
    let mut skipped = Vec::new();
    for p in plan {
        if let Some(reason) = p.held {
            // The response is the operator's immediate report; the audit row is
            // the durable one, since `/api/asks/{id}` can only list what was
            // actually enqueued and so cannot show what was held back.
            crate::db::audit(
                &state.pool,
                actor,
                Some(p.agent_id),
                None,
                None,
                "instruction.skipped",
                serde_json::json!({
                    "ask_id": ask_id,
                    "question": question,
                    "command": p.command,
                    "system": p.system,
                    "risk": p.risk.as_str(),
                    "reason": reason,
                    "via": via,
                }),
            )
            .await;
            skipped.push(AskSkippedView {
                agent_id: p.agent_id,
                hostname: p.hostname,
                system: p.system,
                risk: p.risk.as_str().to_string(),
                reason,
            });
            continue;
        }

        let (session_id, fresh) =
            crate::session::ensure_ask_session(&state.pool, p.agent_id).await?;
        let (instruction_id, seq) = crate::ask_translate::enqueue_gated(
            &state.pool,
            session_id,
            p.agent_id,
            &p.command,
            &p.purpose,
            p.status,
            p.risk,
            timeout_secs,
            Some(ask_id),
        )
        .await?;
        crate::db::audit(
            &state.pool,
            actor,
            Some(p.agent_id),
            Some(session_id),
            Some(instruction_id),
            "instruction.enqueued",
            serde_json::json!({
                "question": question,
                "command": p.command,
                "system": p.system,
                "via": via,
            }),
        )
        .await;
        views.push(AskTargetView {
            agent_id: p.agent_id,
            hostname: p.hostname,
            session_id,
            instruction_id,
            seq,
            fresh_session: fresh,
        });
    }

    Ok(axum::Json(AskResponse {
        ask_id,
        question: question.to_string(),
        target: target_kind.to_string(),
        created_at: Utc::now(),
        targets: views,
        skipped,
    }))
}

// ----------------------------------------------------------------- probe

/// The probe marker recorded as the ask's question; also the string sent to
/// the LLM translation step. Kept literal so the console can recognize a
/// probe that was fanned out.
const PROBE_MARKER: &str = "check: running processes needing updates";
/// Probes are read-only; the default ask leash is fine for them.
const PROBE_TIMEOUT_SECS: i32 = 300;

#[derive(Deserialize)]
struct ProbeRequest {
    /// "all" or a list of agent ids/hostnames — same shape as /api/ask.
    targets: Option<AskTargets>,
    /// The probe kind. Only "processes" exists today.
    kind: String,
}

/// Fan a "processes" probe out to all active agents or a selected set. Same
/// fan-out machinery as /api/ask but with the marker question and probe
/// prompt template, and a non-empty target set enforced up front.
async fn probe(
    State(state): State<AppState>,
    axum::Json(req): axum::Json<ProbeRequest>,
) -> Result<axum::Json<AskResponse>, ApiError> {
    if req.kind != "processes" {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_probe_kind",
            format!("probe kind must be \"processes\", got {:?}", req.kind),
        ));
    }
    let (target_kind, targets) = resolve_targets(&state, req.targets).await?;
    if targets.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "no_targets",
            "probe matched no agents",
        ));
    }
    fan_out_ask(
        &state,
        PROBE_MARKER,
        TaskMode::Probe,
        "operator",
        &target_kind,
        targets,
        PROBE_TIMEOUT_SECS,
    )
    .await
}

/// Scheduled-probe entry point (called by `session::spawn_probe_scheduler`).
/// Skips while a probe ask is still open so the fleet doesn't stack identical
/// probes every tick; errors are logged, never fatal.
pub async fn run_scheduled_probe(state: &AppState) {
    let open: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM instructions i
             JOIN asks a ON a.id = i.ask_id
             WHERE a.kind = 'probe'
               AND i.status IN ('pending','approved','dispatched','awaiting_approval')
         )",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap_or(false);
    if open {
        tracing::info!("scheduled probe skipped: a probe ask is still open");
        return;
    }
    let targets: Vec<(Uuid, String)> = match sqlx::query_as(
        "SELECT id, hostname FROM agents WHERE status = 'active' AND mode <> 'monitor' LIMIT 101",
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "scheduled probe: active-agents query failed");
            return;
        }
    };
    if targets.is_empty() {
        tracing::info!("scheduled probe skipped: no active agents");
        return;
    }
    if check_scope(targets.len()).is_err() {
        tracing::warn!("scheduled probe skipped: exceeds 100 targets");
        return;
    }
    tracing::info!(count = targets.len(), "scheduled probe firing");
    if let Err(e) = fan_out_ask(
        state,
        PROBE_MARKER,
        TaskMode::Probe,
        "scheduler",
        "all",
        targets,
        PROBE_TIMEOUT_SECS,
    )
    .await
    {
        tracing::warn!(error = ?e, "scheduled probe failed");
    }
}

// ------------------------------------------------------------ GET asks list

#[derive(Deserialize)]
struct AskListQuery {
    #[serde(default = "default_ask_kind")]
    kind: String,
}

/// /api/asks defaults to operator asks; probes opt in via `?kind=probe`.
fn default_ask_kind() -> String {
    "ask".into()
}

#[derive(FromRow)]
struct AskListRow {
    created_by: String,
    id: Uuid,
    question: String,
    target: String,
    kind: String,
    created_at: DateTime<Utc>,
    failed: bool,
    had_failure: bool,
    open_count: i64,
    total_count: i64,
}

#[derive(Serialize)]
struct AskListView {
    created_by: String,
    id: Uuid,
    question: String,
    target: String,
    kind: String,
    created_at: DateTime<Utc>,
    status: String,
    total: i64,
}

// A successful alternate recovers only its own host. Keep its failed attempt
// in history rather than silently presenting a clean first-pass success.
fn run_status(open: bool, failed: bool, had_failure: bool) -> &'static str {
    if open {
        "open"
    } else if failed {
        "failed"
    } else if had_failure {
        "recovered"
    } else {
        "done"
    }
}

async fn asks_list(
    State(state): State<AppState>,
    Query(q): Query<AskListQuery>,
) -> Result<axum::Json<Vec<AskListView>>, ApiError> {
    if !matches!(q.kind.as_str(), "ask" | "probe" | "all") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_ask_kind",
            format!("kind must be ask|probe|all, got {:?}", q.kind),
        ));
    }
    let rows: Vec<AskListRow> = sqlx::query_as(
        "SELECT a.id, a.question, a.target, a.kind, a.created_by, a.created_at,
                (SELECT count(*) FROM instructions i WHERE i.ask_id = a.id
                   AND (i.status IN ('pending','approved','dispatched','awaiting_approval') OR i.verification = 'pending')) AS open_count,
                EXISTS (SELECT 1 FROM instructions i WHERE i.ask_id = a.id
                        AND COALESCE(i.verification NOT IN ('passed','expected'), i.status <> 'completed') AND NOT EXISTS (
                            SELECT 1 FROM instructions next WHERE next.ask_id = i.ask_id
                            AND next.agent_id = i.agent_id AND next.seq > i.seq)) AS failed,
                EXISTS (SELECT 1 FROM instructions i WHERE i.ask_id = a.id AND (i.verification = 'failed' OR (i.verification IS NULL AND i.status = 'failed'))) AS had_failure,
                (SELECT count(DISTINCT i.agent_id) FROM instructions i WHERE i.ask_id = a.id) AS total_count
         FROM asks a
         WHERE $1 = 'all' OR a.kind = $1
         ORDER BY a.created_at DESC
         LIMIT 50",
    )
    .bind(&q.kind)
    .fetch_all(&state.pool)
    .await?;

    let views = rows
        .into_iter()
        .map(|r| AskListView {
            status: run_status(r.open_count > 0, r.failed, r.had_failure).into(),
            total: r.total_count,
            created_by: r.created_by,
            id: r.id,
            question: r.question,
            target: r.target,
            kind: r.kind,
            created_at: r.created_at,
        })
        .collect();
    Ok(axum::Json(views))
}

// ----------------------------------------------------------- GET ask detail

#[derive(FromRow, Serialize)]
struct AskDetailTarget {
    instruction_id: Uuid,
    session_id: Uuid,
    agent_id: Uuid,
    hostname: String,
    seq: i32,
    /// The LLM-translated command that runs on this host (differs per system
    /// type). Shown in the console so the operator sees exactly what runs.
    command: String,
    status: String,
    fresh_session: bool,
    verification: Option<String>,
    verification_note: Option<String>,
    decision_note: Option<String>,
    truncated: Option<bool>,
    created_at: DateTime<Utc>,
    dispatched_at: Option<DateTime<Utc>>,
    completed_at: Option<DateTime<Utc>>,
    exit_code: Option<i32>,
    duration_ms: Option<i64>,
    timed_out: Option<bool>,
    policy_rejected: Option<String>,
    stdout: Option<String>,
    stderr: Option<String>,
}

#[derive(Serialize)]
struct AskDetailView {
    id: Uuid,
    advisory_id: Option<String>,
    question: String,
    target: String,
    kind: String,
    created_at: DateTime<Utc>,
    status: String,
    targets: Vec<AskDetailTarget>,
}

async fn ask_detail(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<axum::Json<AskDetailView>, ApiError> {
    type Meta = (String, String, String, DateTime<Utc>, Option<String>);
    let meta: Option<Meta> = sqlx::query_as(
        "SELECT question, target, kind, created_at, advisory_id FROM asks WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((question, target, kind, created_at, advisory_id)) = meta else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no_such_ask",
            "no ask with that id",
        ));
    };

    let mut targets: Vec<AskDetailTarget> = sqlx::query_as(
        "SELECT i.id AS instruction_id, i.session_id, i.agent_id, a.hostname,
                i.seq, i.command, i.status, s.one_shot AS fresh_session, i.decision_note, r.truncated,
                i.verification, i.verification_note,
                i.created_at, i.dispatched_at, i.completed_at,
                r.exit_code, r.duration_ms, r.timed_out, r.policy_rejected,
                r.stdout, r.stderr
         FROM instructions i
         JOIN agents a ON a.id = i.agent_id
         JOIN sessions s ON s.id = i.session_id
         LEFT JOIN instruction_results r ON r.instruction_id = i.id
         WHERE i.ask_id = $1
         ORDER BY a.hostname, i.agent_id, i.seq",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;

    for t in &mut targets {
        t.stdout = truncate_output(&t.stdout);
        t.stderr = truncate_output(&t.stderr);
    }

    let open = targets.iter().any(|t| {
        t.verification.as_deref() == Some("pending")
            || matches!(
                t.status.as_str(),
                "pending" | "approved" | "dispatched" | "awaiting_approval"
            )
    });

    // Ordered by host, agent and sequence: the last step determines the
    // outcome for each agent, while every attempt stays visible below.
    let failed = targets
        .chunk_by(|a, b| a.agent_id == b.agent_id)
        .any(|steps| {
            steps
                .last()
                .is_some_and(|t| match t.verification.as_deref() {
                    Some("passed" | "expected") => false,
                    Some(_) => true,
                    None => t.status != "completed",
                })
        });
    let had_failure = targets.iter().any(|t| {
        t.verification.as_deref() == Some("failed")
            || (t.verification.is_none() && t.status == "failed")
    });

    Ok(axum::Json(AskDetailView {
        id,
        advisory_id,
        question,
        target,
        kind,
        created_at,
        status: run_status(open, failed, had_failure).into(),
        targets,
    }))
}

// ------------------------------------------------- PUT/DELETE agent lifecycle

/// Instruction statuses that are still "live" for an agent: in flight, or
/// held. The same set `session::abort_session` supersedes and `blast` counts
/// against the fleet's change capacity.
const OPEN_STATUSES: &[&str] = &["pending", "approved", "dispatched", "awaiting_approval"];

/// What an agent is holding, for the delete flow. The console fetches this
/// before offering to destroy anything so the operator is shown the concrete
/// cost — counts, not adjectives — of the irreversible choice.
#[derive(FromRow, Serialize)]
struct AgentImpact {
    hostname: String,
    status: String,
    sessions: i64,
    instructions: i64,
    results: i64,
    /// Work still open: what retirement closes and a purge destroys outright.
    open_instructions: i64,
    /// Whether a context frame (the LLM's durable profile of the asset) exists.
    has_context: bool,
}

async fn agent_impact_row(
    pool: &crate::db::Pool,
    id: Uuid,
) -> Result<Option<AgentImpact>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.hostname, a.status,
                (SELECT count(*) FROM sessions s WHERE s.agent_id = a.id) AS sessions,
                (SELECT count(*) FROM instructions i WHERE i.agent_id = a.id) AS instructions,
                (SELECT count(*) FROM instruction_results r
                   JOIN instructions i ON i.id = r.instruction_id
                  WHERE i.agent_id = a.id) AS results,
                (SELECT count(*) FROM instructions i
                  WHERE i.agent_id = a.id AND i.status = ANY($2)) AS open_instructions,
                EXISTS (SELECT 1 FROM asset_context c WHERE c.agent_id = a.id) AS has_context
         FROM agents a
         WHERE a.id = $1",
    )
    .bind(id)
    .bind(OPEN_STATUSES)
    .fetch_optional(pool)
    .await
}

/// `GET /api/agents/{id}/impact` — the counts behind the console's retire and
/// purge confirmations.
async fn agent_impact(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<axum::Json<AgentImpact>, ApiError> {
    agent_impact_row(&state.pool, id)
        .await?
        .map(axum::Json)
        .ok_or_else(no_such_agent)
}

// ----------------------------------------------------------------- single agent view

#[derive(Serialize, FromRow)]
struct ProfileFacts {
    labels: Vec<String>,
    refreshing: bool,
    enrolled_at: DateTime<Utc>,
    agent_uptime_secs: Option<i64>,
    host_uptime_secs: Option<i64>,
    system_profile: Option<serde_json::Value>,
    software_inventory: Option<serde_json::Value>,
    completed: i64,
    failed: i64,
    awaiting_approval: i64,
}

#[derive(Serialize, FromRow)]
struct AssetEvent {
    ts: DateTime<Utc>,
    event: String,
    fields: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct AgentDetail {
    #[serde(flatten)]
    agent: AgentView,
    facts: ProfileFacts,
    traffic: Option<crate::traffic::Reading>,
    activity: Vec<AssetEvent>,
}

async fn refresh_context(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "UPDATE agents SET context_refresh=gen_random_uuid()
        WHERE id=$1 AND status='active' AND context_refresh IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    if row.rows_affected() == 0 {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "refresh",
            "Refresh already pending or asset inactive.",
        ));
    }
    crate::db::audit_tx(
        &mut tx,
        "operator",
        Some(id),
        None,
        None,
        "context.requested",
        serde_json::json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn agent_detail(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<axum::Json<AgentDetail>, ApiError> {
    let row: Option<AgentRow> = sqlx::query_as(
        "SELECT a.id, a.hostname, a.os, a.agent_version, a.boot_id, a.mode, a.status,
                a.last_seen_at, a.cert_not_after, a.last_ip,
                c.frame AS context_frame, c.version AS context_version,
                s.id AS session_id, s.phase AS session_phase,
                s.turn_count AS session_turn_count, s.summary AS session_summary,
                s.started_at AS session_started_at, s.one_shot AS session_one_shot,
                lf.summary AS latest_findings
         FROM agents a
         LEFT JOIN sessions s ON s.agent_id = a.id AND s.completed_at IS NULL
         LEFT JOIN asset_context c ON c.agent_id = a.id
         LEFT JOIN LATERAL (
             SELECT summary FROM sessions
             WHERE agent_id = a.id AND summary <> ''
             ORDER BY started_at DESC
             LIMIT 1
         ) lf ON true
         WHERE a.id = $1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    let r = row.ok_or_else(no_such_agent)?;
    let window = chrono::Duration::seconds(2 * state.config.poll_interval_secs as i64);
    let now = chrono::Utc::now();
    let view = AgentView {
        connected: r.last_seen_at.map(|t| now - t < window).unwrap_or(false),
        session: r.session_id.map(|sid| SessionView {
            id: sid,
            phase: r.session_phase.clone().unwrap_or_default(),
            turn_count: r.session_turn_count.unwrap_or(0),
            summary: r.session_summary.clone().unwrap_or_default(),
            started_at: r.session_started_at.unwrap_or_else(chrono::Utc::now),
            one_shot: r.session_one_shot.unwrap_or(false),
        }),
        id: r.id,
        hostname: r.hostname,
        os: r.os,
        agent_version: r.agent_version,
        boot_id: r.boot_id,
        mode: r.mode,
        status: r.status,
        last_seen_at: r.last_seen_at,
        cert_not_after: r.cert_not_after,
        last_ip: r.last_ip,
        context_statement: context_statement(
            r.context_frame.as_ref().unwrap_or(&serde_json::json!({})),
        ),
        latest_findings: r.latest_findings,
        context_version: r.context_version,
        context_frame: r.context_frame,
    };
    // Do not send detailed hardware or activity for the entire fleet on each poll.
    let facts = sqlx::query_as::<_,ProfileFacts>(
        "SELECT a.labels,a.context_refresh IS NOT NULL AS refreshing,a.created_at AS enrolled_at,a.agent_uptime_secs,a.host_uptime_secs,a.system_profile,a.software_inventory,
                totals.completed,totals.failed,totals.awaiting_approval
         FROM agents a CROSS JOIN LATERAL (
            SELECT count(*) FILTER(WHERE status='completed') AS completed,
                   count(*) FILTER(WHERE status='failed') AS failed,
                   count(*) FILTER(WHERE status='awaiting_approval') AS awaiting_approval
            FROM instructions WHERE agent_id=a.id
         ) totals WHERE a.id=$1")
        .bind(id).fetch_optional(&state.pool).await?.ok_or_else(no_such_agent)?;
    let activity = sqlx::query_as::<_, AssetEvent>(
        "SELECT ts,event,CASE WHEN event='inventory.changed' THEN detail->'fields' END AS fields
         FROM audit_log WHERE agent_id=$1 ORDER BY ts DESC,id DESC LIMIT 25",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    Ok(axum::Json(AgentDetail {
        agent: view,
        facts,
        traffic: crate::traffic::agent(id),
        activity,
    }))
}

#[derive(Deserialize)]
struct DeleteAgentQuery {
    /// `?purge=true` opts into the hard delete. Everything else retires: the
    /// forensic record is the value of this system, so destroying it has to be
    /// asked for explicitly, never defaulted into.
    #[serde(default)]
    purge: bool,
}

fn no_such_agent() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "no_such_agent",
        "no agent with that id",
    )
}

/// Unlink an agent.
///
/// Retire by default (see `retire_agent`); `?purge=true` hard-deletes and
/// cascades, exactly as this endpoint always did, for the case where the
/// operator really does want the record gone.
async fn agent_delete(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<DeleteAgentQuery>,
) -> Result<StatusCode, ApiError> {
    let row: Option<(String, Vec<u8>, String)> =
        sqlx::query_as("SELECT hostname, cert_fingerprint, status FROM agents WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.pool)
            .await?;
    let Some((hostname, cert_fingerprint, status)) = row else {
        return Err(no_such_agent());
    };
    let fingerprint = crate::auth::sha256_hex(&cert_fingerprint);
    if q.purge {
        purge_agent(&state, id, &hostname, &fingerprint).await
    } else {
        retire_agent(&state, id, &hostname, &fingerprint, &status).await
    }
}

/// Retire: the agent stops authenticating and drops out of the fleet, while
/// everything it did stays on the record.
///
/// No auth change is needed to make that stick — `auth::AgentIdentity::lookup`
/// already refuses any agent whose status is not `active`, and the same
/// `status = 'active'` filter excludes it from the ask/probe fan-out, the
/// scheduler's due list and the CLI's activity — so retirement is enforced by
/// the one field the rest of the node already trusts.
///
/// Its open work is closed in the same transaction. A retired agent never
/// polls again, so leaving an instruction `pending` would show ghost work as
/// open forever, while leaving its session open would have the scheduler
/// re-planning indefinitely for a host that can no longer run anything. (The
/// fleet-wide change cap is not the reason: `blast::in_flight_change` counts
/// `dispatched` alone, precisely so queued work cannot deadlock a fleet roll.)
/// Nothing is deleted here — the rows keep their history and only their status
/// changes, which is what `session::abort_session` does too.
async fn retire_agent(
    state: &AppState,
    id: Uuid,
    hostname: &str,
    fingerprint: &str,
    from_status: &str,
) -> Result<StatusCode, ApiError> {
    if from_status == "retired" {
        // Idempotent: re-retiring changes nothing, so it must not write an
        // audit row claiming it did.
        return Ok(StatusCode::NO_CONTENT);
    }
    let mut tx = state.pool.begin().await?;
    let superseded = sqlx::query(
        "UPDATE instructions SET status = 'superseded', completed_at = now()
         WHERE agent_id = $1 AND status = ANY($2)",
    )
    .bind(id)
    .bind(OPEN_STATUSES)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let sessions_closed = sqlx::query(
        "UPDATE sessions SET phase = 'stalled', stall_reason = 'agent retired',
                completed_at = now()
         WHERE agent_id = $1 AND completed_at IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query("UPDATE agents SET status = 'retired' WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    crate::db::audit_tx(
        &mut tx,
        "operator",
        Some(id),
        None,
        None,
        "agent.retired",
        serde_json::json!({
            "hostname": hostname,
            "cert_fingerprint": fingerprint,
            "from_status": from_status,
            "open_instructions_superseded": superseded,
            "sessions_closed": sessions_closed,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Purge: the old hard delete, now an explicit opt-in. Children cascade, so
/// the audit row is written *before* the DELETE — `audit_log` has no foreign
/// keys — and it carries the counts, because after the delete there is nothing
/// left to count. That row is the only remaining evidence of what was here.
async fn purge_agent(
    state: &AppState,
    id: Uuid,
    hostname: &str,
    fingerprint: &str,
) -> Result<StatusCode, ApiError> {
    let destroyed = match agent_impact_row(&state.pool, id).await? {
        Some(i) => serde_json::json!({
            "sessions": i.sessions,
            "instructions": i.instructions,
            "results": i.results,
            "context_frame": i.has_context,
        }),
        None => serde_json::json!({}),
    };
    crate::db::audit(
        &state.pool,
        "operator",
        Some(id),
        None,
        None,
        "agent.purged",
        serde_json::json!({
            "hostname": hostname,
            "cert_fingerprint": fingerprint,
            "destroyed": destroyed,
        }),
    )
    .await;
    sqlx::query("DELETE FROM agents WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------- status & approvals

#[derive(Serialize)]
struct StatusView {
    /// `[blast].paused`: change work is frozen fleet-wide. The console shows
    /// this as a banner so an operator cannot be puzzled by a fleet that
    /// silently refuses to act.
    blast_paused: bool,
    planner: &'static str,
    provider_settings: bool,
    monitoring: bool,
    traffic: Option<crate::traffic::Traffic>,
    diagnostics: crate::planner::providers::Diagnostics,
    external_processing: bool,
    max_concurrent_change: i64,
    retention: crate::config::RetentionConfig,
}

async fn status(State(state): State<AppState>) -> Result<axum::Json<StatusView>, ApiError> {
    let (planner, external_processing, diagnostics) = state.planner.llm.status().await;
    Ok(axum::Json(StatusView {
        planner,
        provider_settings: true,
        monitoring: true,
        traffic: crate::traffic::snapshot(),
        diagnostics,
        external_processing,
        max_concurrent_change: state.config.blast.max_concurrent_change,
        retention: state.config.retention.clone(),
        blast_paused: state.config.blast.paused,
    }))
}

/// A held instruction, as the console needs it to make the decision: what will
/// run, where, why it was held, and how long it has been waiting.
#[derive(FromRow, Serialize)]
struct ApprovalView {
    id: Uuid,
    agent_id: Uuid,
    hostname: String,
    session_id: Uuid,
    seq: i32,
    command: String,
    purpose: String,
    /// The gate's effective risk classification — why this one is held.
    risk: String,
    /// The policy rule that forced the hold, when the gate named one.
    policy_rule: Option<String>,
    requested_at: DateTime<Utc>,
}

async fn approval_count(State(state): State<AppState>) -> Result<axum::Json<i64>, ApiError> {
    Ok(axum::Json(
        sqlx::query_scalar("SELECT count(*) FROM instructions WHERE status='awaiting_approval'")
            .fetch_one(&state.pool)
            .await?,
    ))
}
async fn approvals(
    State(state): State<AppState>,
) -> Result<axum::Json<Vec<ApprovalView>>, ApiError> {
    let rows: Vec<ApprovalView> = sqlx::query_as(
        "SELECT i.id, i.agent_id, a.hostname, i.session_id, i.seq, i.command, i.purpose,
                i.effective_risk AS risk, i.policy_rule, i.created_at AS requested_at
         FROM instructions i
         JOIN agents a ON a.id = i.agent_id
         WHERE i.status = 'awaiting_approval'
         ORDER BY i.created_at,i.id LIMIT 100",
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(axum::Json(rows))
}

#[derive(Deserialize)]
struct DecisionRequest {
    /// Optional on an approve; mandatory on a reject, where it is the
    /// planner's only description of what was wrong.
    #[serde(default)]
    note: Option<String>,
}

async fn approval_approve(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    axum::Json(req): axum::Json<DecisionRequest>,
) -> Result<StatusCode, ApiError> {
    let note = req.note.as_deref().map(str::trim).filter(|n| !n.is_empty());
    decide(&state, id, note, true).await
}

async fn approval_reject(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    axum::Json(req): axum::Json<DecisionRequest>,
) -> Result<StatusCode, ApiError> {
    let note = req.note.as_deref().map(str::trim).filter(|n| !n.is_empty());
    decide(&state, id, note, false).await
}

/// Both decisions run through the CLI's single implementation, so a change
/// released from the console takes exactly the path one released from the
/// command line takes — same transition, same guard, same audit event. What
/// the console adds is the HTTP mapping of the typed error and the replan.
async fn decide(
    state: &AppState,
    id: Uuid,
    note: Option<&str>,
    approve: bool,
) -> Result<StatusCode, ApiError> {
    if approve {
        crate::cli::approve_instruction(&state.pool, id, note, "console")
            .await
            .map_err(decide_error)?;
    } else {
        let note = note.ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "note_required",
                "a rejection must carry a note: it is the only feedback the planner gets",
            )
        })?;
        let (_, session_id) = crate::cli::reject_instruction(&state.pool, id, note, "console")
            .await
            .map_err(decide_error)?;
        // The replan is an LLM round trip. Hand it to the background so the
        // operator's click answers immediately, exactly as the CLI does.
        crate::cli::spawn_replan(&state.planner, session_id);
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The CLI's decision error, as HTTP. A missing instruction is a 404; one that
/// is no longer held is a 409 — the agent, the sweeper or another operator
/// moved on first, and re-approving it would be wrong rather than impossible.
fn decide_error(e: crate::cli::DecisionError) -> ApiError {
    let message = e.to_string();
    let (status, code) = match &e {
        crate::cli::DecisionError::NoSuchInstruction { .. } => {
            (StatusCode::NOT_FOUND, "no_such_instruction")
        }
        crate::cli::DecisionError::NotAwaiting { .. } => {
            (StatusCode::CONFLICT, "not_awaiting_approval")
        }
        crate::cli::DecisionError::Db(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    };
    ApiError::new(status, code, message)
}

// ------------------------------------------------------------------ helpers

fn truncate_output(s: &Option<String>) -> Option<String> {
    let Some(s) = s else { return None };
    if s.len() <= MAX_RESPONSE_OUTPUT {
        return Some(s.clone());
    }
    let mut end = MAX_RESPONSE_OUTPUT;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = s[..end].to_string();
    out.push_str("\n… [truncated in console]");
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{context_statement, pause_holding, token_eq};
    use ainguard_common::contract::Risk;

    #[test]
    fn check_status_distinguishes_failures_from_recovery() {
        assert_eq!(super::run_status(true, true, true), "open");
        assert_eq!(super::run_status(false, true, false), "failed");
        assert_eq!(super::run_status(false, true, true), "failed");
        assert_eq!(super::run_status(false, false, true), "recovered");
        assert_eq!(super::run_status(false, false, false), "done");
    }

    #[test]
    fn pause_holds_back_change_work_only() {
        // The point of [blast].paused: change work stops, observation does not.
        // A marker that translated into an install is change work whatever kind
        // of run asked for it.
        assert!(pause_holding(true, Risk::Install).is_some());
        assert!(pause_holding(true, Risk::Restart).is_some());
        assert!(pause_holding(true, Risk::Reboot).is_some());
        assert!(pause_holding(true, Risk::Unknown).is_some());
        assert!(pause_holding(true, Risk::ReadOnly).is_none());
        assert!(pause_holding(true, Risk::PkgQuery).is_none());
        // Running fleet: nothing is held, whatever the command's risk.
        for risk in [
            Risk::ReadOnly,
            Risk::PkgQuery,
            Risk::Install,
            Risk::Restart,
            Risk::Reboot,
            Risk::Unknown,
        ] {
            assert!(pause_holding(false, risk).is_none());
        }
    }

    #[test]
    fn token_compare_accepts_only_the_exact_token() {
        assert!(token_eq("ainguard_secret", "ainguard_secret"));
        assert!(token_eq("", ""));
        assert!(!token_eq("ainguard_secret", "ainguard_secrez"));
        assert!(!token_eq("ainguard_secret", "ainguard_secret "));
        assert!(!token_eq("", "ainguard_secret"));
        // A shared prefix must not be enough, and the compare must not panic on
        // the length mismatch that would let an index walk off the end.
        assert!(!token_eq("ainguard", "ainguard_secret"));
        assert!(!token_eq("ainguard_secret", "ainguard"));
    }

    #[test]
    fn token_compare_reads_bytes_not_chars() {
        // Multi-byte scalars compare bytewise; equal strings still match and a
        // one-byte difference still fails.
        assert!(token_eq("ainguard_sécret", "ainguard_sécret"));
        assert!(!token_eq("ainguard_sécret", "ainguard_secret"));
    }

    #[test]
    fn context_statement_full_frame() {
        let frame = serde_json::json!({
            "os": {"family": "debian", "version": "12"},
            "init": "systemd",
            "kernel": "6.1.0",
            "container": false,
            "pkg_manager": "apt",
        });
        assert_eq!(
            context_statement(&frame),
            "Debian 12 · kernel 6.1.0 · systemd · apt · bare metal"
        );
    }

    #[test]
    fn context_statement_omits_unknown_and_empty() {
        let frame = serde_json::json!({
            "os": {"family": "unknown", "version": ""},
            "container": true,
        });
        assert_eq!(context_statement(&frame), "container");
    }

    /// A Debian-family Ubuntu frame must not render as "Debian 22.04".
    #[test]
    fn context_statement_prefers_distro_over_family() {
        let frame = serde_json::json!({
            "os": {"distro": "ubuntu", "family": "debian", "version": "22.04", "codename": "jammy"},
            "init": "systemd",
            "container": false,
            "pkg_manager": "apt",
        });
        assert_eq!(
            context_statement(&frame),
            "Ubuntu 22.04 · systemd · apt · bare metal"
        );
    }

    #[test]
    fn context_statement_codename_when_version_missing() {
        let frame = serde_json::json!({"os": {"distro": "alpine", "codename": "edge"}});
        assert_eq!(context_statement(&frame), "Alpine (edge)");
    }

    #[test]
    fn context_statement_family_without_version() {
        let frame = serde_json::json!({"os": {"family": "rhel"}});
        assert_eq!(context_statement(&frame), "Rhel");
    }

    #[test]
    fn context_statement_empty_frame() {
        assert_eq!(context_statement(&serde_json::json!({})), "");
    }
}
