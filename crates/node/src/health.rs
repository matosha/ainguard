//! Health and metrics endpoints for the operator console listener.
//!
//! Both routes sit on the loopback-only console listener (`serve::serve_web`
//! refuses to bind anything else), and both are deliberately outside the
//! `web_token` bearer check: a monitoring agent scraping `:8445/metrics` has no
//! business holding the operator's token, and the loopback binding is the
//! boundary that matters. Nothing here is reachable from the network.
//!
//! Every number comes from an existing table — this module adds no state of
//! its own, with one exception it reads rather than owns: the silence gauge
//! reflects [`crate::state::SilenceState`], which the silence sweep maintains.
//! Monitoring a fleet-management tool is only useful if the metrics describe
//! the same database the console renders, so a metric that needs new
//! bookkeeping is a metric not worth having.
//!
//! Failure policy: a scrape that hits a broken query emits whatever else it
//! could gather and logs the failure. A monitoring endpoint that 500s because
//! one table is slow is a monitoring endpoint that goes dark exactly when it
//! is needed most.

use crate::state::AppState;
use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

/// Statuses the enum columns allow, in the schema's own order. Emitting every
/// value — including the zeroes — keeps the series set stable, so a graph does
/// not reshuffle its lines the first time an agent is suspended.
const AGENT_STATUSES: &[&str] = &["active", "suspended", "revoked", "retired"];

const INSTRUCTION_STATUSES: &[&str] = &[
    "pending",
    "awaiting_approval",
    "approved",
    "dispatched",
    "completed",
    "failed",
    "rejected",
    "expired",
    "superseded",
];

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .with_state(state)
}

/// Liveness + database reachability. 200 means the node can serve; 503 means
/// it cannot reach Postgres, which is the one dependency that makes every
/// other endpoint here useless. Kept to a single round-trip so a scraper's
/// short timeout is enough.
async fn healthz(State(state): State<AppState>) -> Response {
    match sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.pool)
        .await
    {
        Ok(_) => (
            StatusCode::OK,
            axum::Json(serde_json::json!({"status": "ok"})),
        )
            .into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "healthz: database round-trip failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(serde_json::json!({
                    "status": "degraded",
                    "error": e.to_string(),
                })),
            )
                .into_response()
        }
    }
}

async fn metrics(State(state): State<AppState>) -> Response {
    let mut out = String::with_capacity(2048);

    agents_by_status(&state, &mut out).await;
    instructions_by_status(&state, &mut out).await;

    // The silence sweep owns the flag; the gauge is its size. With
    // `[silence] enabled = false` no sweep runs and this reads 0 — the honest
    // answer to "how many agents has the node flagged silent?" when nothing is
    // doing the flagging.
    header(
        &mut out,
        "ainguard_agent_silent",
        "gauge",
        "Agents currently flagged silent by the silence sweep",
    );
    sample(
        &mut out,
        "ainguard_agent_silent",
        None,
        state.silence.count(),
    );

    // Counters are derived from the tables rather than kept in memory: they
    // survive a node restart, which is the whole point of counting rejections.
    counter(
        &state,
        &mut out,
        "ainguard_planner_turns_total",
        "Planner turns taken across all sessions (sum of sessions.turn_count)",
        "SELECT COALESCE(sum(turn_count), 0)::bigint FROM sessions",
    )
    .await;

    counter(
        &state,
        &mut out,
        "ainguard_planner_rejections_total",
        "Planner turns rejected by the policy gate or the parse check",
        "SELECT COALESCE(sum(llm_rejections), 0)::bigint FROM sessions",
    )
    .await;

    counter(
        &state,
        &mut out,
        "ainguard_results_total",
        "Command results received, including node-generated expiry results",
        "SELECT count(*)::bigint FROM instruction_results",
    )
    .await;

    header(
        &mut out,
        "ainguard_sessions_open",
        "gauge",
        "Sessions without a completed_at",
    );
    match query_one(
        &state,
        "SELECT count(*)::bigint FROM sessions WHERE completed_at IS NULL",
    )
    .await
    {
        Ok(n) => sample(&mut out, "ainguard_sessions_open", None, n),
        Err(e) => tracing::warn!(error = %e, "metrics: open-sessions query failed"),
    }

    // Computed from the table, not from the sweep's warned set: the set
    // remembers what has been *announced*, while this gauge answers what is
    // inside the window right now, including on a node that has not swept yet.
    header(
        &mut out,
        "ainguard_cert_expiring_soon",
        "gauge",
        "Non-revoked agent certificates expiring within certs.warn_within_days",
    );
    match sqlx::query_scalar::<_, i64>(
        "SELECT count(*)::bigint FROM agents
          WHERE status <> 'revoked'
            AND cert_not_after < now() + ($1 * interval '1 day')",
    )
    .bind(state.config.certs.warn_within_days as f64)
    .fetch_one(&state.pool)
    .await
    {
        Ok(n) => sample(&mut out, "ainguard_cert_expiring_soon", None, n),
        Err(e) => tracing::warn!(error = %e, "metrics: cert-expiry query failed"),
    }

    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        out,
    )
        .into_response()
}

/// `ainguard_agents{status="..."}` — one sample per status the schema allows,
/// zero-filled so a graph keeps its series when the last agent of a status
/// disappears.
async fn agents_by_status(state: &AppState, out: &mut String) {
    let counts = match grouped_count(
        state,
        "SELECT status, count(*)::bigint FROM agents GROUP BY status",
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "metrics: agents-by-status query failed");
            return;
        }
    };
    header(out, "ainguard_agents", "gauge", "Enrolled agents by status");
    for status in AGENT_STATUSES {
        let n = counts
            .iter()
            .find(|(s, _)| s == status)
            .map(|(_, n)| *n)
            .unwrap_or(0);
        sample(out, "ainguard_agents", Some(("status", status)), n);
    }
}

async fn instructions_by_status(state: &AppState, out: &mut String) {
    let counts = match grouped_count(
        state,
        "SELECT status, count(*)::bigint FROM instructions GROUP BY status",
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "metrics: instructions-by-status query failed");
            return;
        }
    };
    header(
        out,
        "ainguard_instructions",
        "gauge",
        "Instructions by status",
    );
    for status in INSTRUCTION_STATUSES {
        let n = counts
            .iter()
            .find(|(s, _)| s == status)
            .map(|(_, n)| *n)
            .unwrap_or(0);
        sample(out, "ainguard_instructions", Some(("status", status)), n);
    }
}

/// A single-sample counter read from one query. A failed query means the
/// family is omitted entirely rather than reported as 0 — a counter that
/// silently drops to zero looks like a reset, and would fire every
/// `rate()`-based alert in the operator's stack.
async fn counter(state: &AppState, out: &mut String, name: &str, help: &str, sql: &'static str) {
    match query_one(state, sql).await {
        Ok(n) => {
            header(out, name, "counter", help);
            sample(out, name, None, n);
        }
        Err(e) => tracing::warn!(error = %e, metric = name, "metrics: counter query failed"),
    }
}

async fn query_one(state: &AppState, sql: &'static str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar::<_, i64>(sql)
        .fetch_one(&state.pool)
        .await
}

async fn grouped_count(
    state: &AppState,
    sql: &'static str,
) -> Result<Vec<(String, i64)>, sqlx::Error> {
    sqlx::query_as::<_, (String, i64)>(sql)
        .fetch_all(&state.pool)
        .await
}

// ------------------------------------------------------- Prometheus text

fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push_str("\n# TYPE ");
    out.push_str(name);
    out.push(' ');
    out.push_str(kind);
    out.push('\n');
}

fn sample(out: &mut String, name: &str, label: Option<(&str, &str)>, value: i64) {
    out.push_str(name);
    if let Some((key, value)) = label {
        out.push('{');
        out.push_str(key);
        out.push_str("=\"");
        out.push_str(&escape_label(value));
        out.push_str("\"}");
    }
    out.push(' ');
    out.push_str(&value.to_string());
    out.push('\n');
}

/// Prometheus label escaping: backslash, double quote and newline. The values
/// here are schema enums today, but `status` and friends reach this function
/// from the database, and a stray newline in a label value would split one
/// sample into two malformed lines and break the whole scrape.
fn escape_label(v: &str) -> String {
    let mut s = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => s.push_str("\\\\"),
            '"' => s.push_str("\\\""),
            '\n' => s.push_str("\\n"),
            _ => s.push(c),
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_a_labelled_sample() {
        let mut out = String::new();
        sample(&mut out, "ainguard_agents", Some(("status", "active")), 7);
        assert_eq!(out, "ainguard_agents{status=\"active\"} 7\n");
    }

    #[test]
    fn renders_an_unlabelled_sample() {
        let mut out = String::new();
        sample(&mut out, "ainguard_agent_silent", None, 0);
        assert_eq!(out, "ainguard_agent_silent 0\n");
    }

    #[test]
    fn header_declares_the_family() {
        let mut out = String::new();
        header(
            &mut out,
            "ainguard_sessions_open",
            "gauge",
            "Sessions without a completed_at",
        );
        assert_eq!(
            out,
            "# HELP ainguard_sessions_open Sessions without a completed_at\n\
             # TYPE ainguard_sessions_open gauge\n"
        );
    }

    #[test]
    fn label_values_are_escaped() {
        assert_eq!(escape_label("plain"), "plain");
        assert_eq!(escape_label("a\"b"), "a\\\"b");
        assert_eq!(escape_label("a\\b"), "a\\\\b");
        assert_eq!(escape_label("a\nb"), "a\\nb");
    }

    /// The console's SPA fallback is a `/{*path}` catch-all served from the
    /// same listener. Mounting `/metrics` beside it must not make axum panic
    /// on a route conflict — this test builds the same shape of router the
    /// node does, so a regression fails here instead of at startup.
    #[test]
    fn health_routes_coexist_with_the_console_catch_all() {
        let _app: Router = Router::new()
            .route("/", get(|| async { "index" }))
            .route("/{*path}", get(|| async { "static" }))
            .merge(
                Router::new()
                    .route("/healthz", get(|| async { "ok" }))
                    .route("/metrics", get(|| async { "metrics" })),
            );
    }
}
