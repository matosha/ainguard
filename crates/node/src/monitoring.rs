//! Small numeric aggregates only. The history worker never blocks socket sampling.
use crate::api::ApiError;
use crate::db::Pool;
use crate::state::AppState;
use crate::{resources, traffic};
use axum::{
    Json,
    extract::{Query, State},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Default, Serialize, Clone, Copy)]
struct Inference {
    calls: u64,
    tests: u64,
    failures: u64,
    latency_ms: u64,
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    usage_reports: u64,
}

static INFERENCE: Mutex<Inference> = Mutex::new(Inference {
    calls: 0,
    tests: 0,
    failures: 0,
    latency_ms: 0,
    input_tokens: None,
    output_tokens: None,
    usage_reports: 0,
});

pub fn inference(elapsed: Duration, ok: bool, test: bool) {
    let mut m = INFERENCE.lock().unwrap();
    m.calls += 1;
    m.tests += u64::from(test);
    m.failures += u64::from(!ok);
    m.latency_ms += elapsed.as_millis() as u64;
}

impl Inference {
    fn tokens(&mut self, usage: &Value) {
        let input = usage["prompt_tokens"]
            .as_u64()
            .or_else(|| usage["input_tokens"].as_u64());
        let output = usage["completion_tokens"]
            .as_u64()
            .or_else(|| usage["output_tokens"].as_u64());
        if input.is_some() || output.is_some() {
            self.usage_reports += 1;
        }
        if let Some(n) = input {
            self.input_tokens = Some(self.input_tokens.unwrap_or_default().saturating_add(n));
        }
        if let Some(n) = output {
            self.output_tokens = Some(self.output_tokens.unwrap_or_default().saturating_add(n));
        }
    }
}

pub fn tokens(usage: &Value) {
    INFERENCE.lock().unwrap().tokens(usage);
}

pub async fn persist(pool: &Pool) {
    let mut samples = traffic::SAMPLE.subscribe();
    let mut previous = traffic::Reading::default();
    let mut maintenance = None;
    while samples.changed().await.is_ok() {
        let Some(sample) = *samples.borrow_and_update() else {
            continue;
        };
        let current = sample.total;
        let size = if maintenance.is_none_or(|t: Instant| t.elapsed() >= Duration::from_secs(60)) {
            maintenance = Some(Instant::now());
            if let Err(e) = sqlx::query(
                "DELETE FROM node_traffic_minutes WHERE bucket < now() - interval '35 days'",
            )
            .execute(pool)
            .await
            {
                tracing::warn!(error=%e,"traffic history pruning failed");
            }
            sqlx::query_scalar::<_, i64>("SELECT pg_database_size(current_database())")
                .fetch_one(pool)
                .await
                .ok()
        } else {
            None
        };
        let result = sqlx::query("INSERT INTO node_traffic_minutes AS m (bucket,received,sent,database_bytes)
            VALUES (date_trunc('minute',now(),'UTC'),$1,$2,$3)
            ON CONFLICT (bucket) DO UPDATE SET received=m.received+EXCLUDED.received,
            sent=m.sent+EXCLUDED.sent, database_bytes=coalesce(EXCLUDED.database_bytes,m.database_bytes)")
            .bind((current.received_bytes-previous.received_bytes) as i64)
            .bind((current.sent_bytes-previous.sent_bytes) as i64).bind(size).execute(pool).await;
        match result {
            Ok(_) => previous = current,
            Err(e) => tracing::warn!(error=%e,"traffic history write failed"),
        }
    }
}

#[derive(Deserialize)]
pub struct Range {
    hours: u32,
}

#[derive(Serialize, sqlx::FromRow)]
struct Bucket {
    at: DateTime<Utc>,
    received: Option<i64>,
    sent: Option<i64>,
}

#[derive(Serialize, sqlx::FromRow)]
struct Totals {
    day_received: i64,
    day_sent: i64,
    month_received: i64,
    month_sent: i64,
    database_bytes: Option<i64>,
    previous_bytes: Option<i64>,
    first_sample: Option<DateTime<Utc>>,
}

#[derive(Serialize, sqlx::FromRow)]
struct Agent {
    id: uuid::Uuid,
    hostname: String,
    agent_uptime_secs: Option<i64>,
    last_seen_at: Option<DateTime<Utc>>,
    #[sqlx(skip)]
    traffic: Option<traffic::Reading>,
}

pub async fn report(
    State(state): State<AppState>,
    Query(range): Query<Range>,
) -> Result<Json<Value>, ApiError> {
    let (minutes, points): (i32, i32) = match range.hours {
        1 => (1, 60),
        24 => (15, 96),
        168 => (120, 84),
        720 => (720, 60),
        _ => {
            return Err(ApiError::new(
                axum::http::StatusCode::BAD_REQUEST,
                "range",
                "Choose 1, 24, 168 or 720 hours.",
            ));
        }
    };
    // Use fixed UTC bins and keep gaps null, rather than inventing zero-traffic data.
    let history = sqlx::query_as::<_, Bucket>(
        "WITH limits AS (
        SELECT date_trunc('minute',now(),'UTC') + interval '1 minute' AS finish,
               make_interval(mins => $1) AS width
    ), bins AS (
        SELECT generate_series(finish - width * $2::int,finish-width,width) AS at, width FROM limits
    ) SELECT b.at,sum(m.received)::bigint AS received,sum(m.sent)::bigint AS sent
      FROM bins b LEFT JOIN node_traffic_minutes m ON m.bucket >= b.at AND m.bucket < b.at + b.width
      GROUP BY b.at ORDER BY b.at",
    )
    .bind(minutes)
    .bind(points)
    .fetch_all(&state.pool)
    .await?;
    let totals = sqlx::query_as::<_,Totals>("SELECT
        coalesce(sum(received) FILTER(WHERE bucket >= date_trunc('day',now(),'UTC')),0)::bigint AS day_received,
        coalesce(sum(sent) FILTER(WHERE bucket >= date_trunc('day',now(),'UTC')),0)::bigint AS day_sent,
        coalesce(sum(received) FILTER(WHERE bucket >= date_trunc('month',now(),'UTC')),0)::bigint AS month_received,
        coalesce(sum(sent) FILTER(WHERE bucket >= date_trunc('month',now(),'UTC')),0)::bigint AS month_sent,
        (SELECT database_bytes FROM node_traffic_minutes WHERE database_bytes IS NOT NULL ORDER BY bucket DESC LIMIT 1) AS database_bytes,
        (SELECT database_bytes FROM node_traffic_minutes WHERE database_bytes IS NOT NULL AND bucket BETWEEN now()-interval '24 hours 5 minutes' AND now()-interval '24 hours' ORDER BY bucket DESC LIMIT 1) AS previous_bytes,
        min(bucket) AS first_sample FROM node_traffic_minutes").fetch_one(&state.pool).await?;
    let mut agents = sqlx::query_as::<_,Agent>("SELECT id,hostname,agent_uptime_secs,last_seen_at FROM agents WHERE status='active' ORDER BY lower(hostname) COLLATE \"C\",id LIMIT 100").fetch_all(&state.pool).await?;
    for agent in &mut agents {
        agent.traffic = traffic::agent(agent.id);
    }
    let inference = *INFERENCE.lock().unwrap();
    Ok(Json(
        json!({"hours":range.hours,"minutes":minutes,"history":history,"totals":totals,
        "agents":agents,"resources":resources::current(),"inference":inference}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tokens_ignore_missing_reports_and_accept_both_usage_schemas() {
        let mut m = Inference::default();
        m.tokens(&Value::Null);
        assert_eq!(m.input_tokens, None);
        m.tokens(&json!({"input_tokens":10,"output_tokens":2}));
        m.tokens(&json!({"prompt_tokens":12,"completion_tokens":0}));
        m.tokens(&json!({"input_tokens":-3}));
        assert_eq!(
            (m.input_tokens, m.output_tokens, m.usage_reports),
            (Some(22), Some(2), 2)
        );
    }
}
