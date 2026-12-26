//! Bounded reads for the fleet explorer and the independent remote pickers.
//! No planner frames, findings or inventory documents on this path.
use super::*;
#[cfg(test)]
mod tests;
use axum::Json;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Filter {
    q: String,
    os: String,
    mode: String,
    status: String,
    coverage: String,
    connection: String,
    package: String,
    eligible: bool,
    after: String,
    limit: Option<i32>,
}
fn bad() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "fleet_filter",
        "Invalid fleet filter or cursor. Reset the search.",
    )
}

// Both the group counts and host list use the very same predicate. Small,
// finite OS buckets avoid grouping on arbitrary client-provided strings.
const MATCHES: &str = r#"WITH matches AS NOT MATERIALIZED (
    SELECT a.id,a.hostname,a.last_ip,a.os,a.status,a.mode,a.agent_version,a.last_seen_at,
        f.distribution,f.release,k.coverage,k.connected,k.platform
    FROM agents a LEFT JOIN fleet_inventory f ON f.agent_id=a.id
    CROSS JOIN LATERAL (SELECT
        CASE WHEN a.os IN ('linux','windows','macos') THEN a.os ELSE 'other' END AS platform,
        COALESCE(a.last_seen_at>now()-make_interval(secs=>$1),false) AS connected,
        CASE WHEN f.agent_id IS NULL THEN 'missing'
             WHEN f.collected_at IS NULL OR f.collected_at NOT BETWEEN now()-interval '24 hours' AND now()+interval '5 minutes'
               OR a.last_seen_at IS NULL OR a.last_seen_at<now()-interval '24 hours' THEN 'stale'
             WHEN f.partial IS DISTINCT FROM false THEN 'partial' ELSE 'complete' END AS coverage) k
    WHERE ($2='' OR lower(a.hostname) COLLATE "C" LIKE lower($2) || '%' ESCAPE '\' OR a.last_ip=$3 OR a.id=$4)
      AND ($5='' OR k.platform=$5) AND ($6='' OR a.mode=$6) AND ($7='' OR a.status=$7)
      AND ($8='' OR k.coverage=$8) AND ($9='' OR k.connected=($9='Connected'))
      AND (NOT $10 OR (a.status='active' AND a.mode<>'monitor'))
      AND ($11='' OR EXISTS (SELECT 1 FROM software_usage u WHERE u.agent_id=a.id AND u.present
        AND (lower(u.name)=lower($11) OR inventory_product(u.source,u.name)=lower($11))))
) "#;
const PAGE: &str = r#"SELECT to_jsonb(p) FROM (SELECT * FROM matches WHERE ($12::text IS NULL OR
    (lower(hostname) COLLATE "C",id)>(lower($12) COLLATE "C",$13::uuid)) ORDER BY lower(hostname) COLLATE "C",id LIMIT $14) p"#;
const COUNTS: &str = r#"SELECT to_jsonb(g) FROM (SELECT platform,mode,status,coverage,count(*) AS total,
    count(*) FILTER(WHERE connected) AS connected FROM matches GROUP BY platform,mode,status,coverage) g"#;

async fn read(
    pool: &crate::db::Pool,
    seconds: i32,
    q: &Filter,
    counts: bool,
) -> Result<Vec<Value>, ApiError> {
    if !matches!(q.connection.as_str(), "" | "Connected" | "Offline")
        || q.q.len() > 256
        || q.package.len() > 256
        || q.after.len() > 4096
        || [&q.mode, &q.os, &q.status, &q.connection, &q.coverage]
            .iter()
            .any(|k| k.len() > 32)
    {
        return Err(bad());
    }
    let prefix =
        q.q.trim()
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
    // Only the two static projections above are joined. All user data is bound.
    let sql = sqlx::AssertSqlSafe(format!("{MATCHES}{}", if counts { COUNTS } else { PAGE }));
    let mut statement = sqlx::query_scalar(sql)
        .persistent(false)
        .bind(seconds)
        .bind(prefix)
        .bind(q.q.trim())
        .bind(q.q.trim().parse::<Uuid>().ok())
        .bind(&q.os)
        .bind(&q.mode)
        .bind(&q.status)
        .bind(&q.coverage)
        .bind(&q.connection)
        .bind(q.eligible)
        .bind(q.package.trim());
    if !counts {
        let cursor: Option<(String, Uuid)> = if q.after.is_empty() {
            None
        } else {
            let raw = data_encoding::BASE64URL_NOPAD
                .decode(q.after.as_bytes())
                .map_err(|_| bad())?;
            Some(serde_json::from_slice(&raw).map_err(|_| bad())?)
        };
        statement = statement
            .bind(cursor.as_ref().map(|c| c.0.clone()))
            .bind(cursor.map(|c| c.1))
            .bind(q.size() + 1);
    }
    Ok(statement.fetch_all(pool).await?)
}
impl Filter {
    fn size(&self) -> i32 {
        self.limit.unwrap_or(50).clamp(1, 100)
    }
}
fn window(s: &AppState) -> i32 {
    s.config
        .poll_interval_secs
        .saturating_mul(2)
        .min(i32::MAX as u64) as i32
}
async fn page(pool: &crate::db::Pool, seconds: i32, q: &Filter) -> Result<Value, ApiError> {
    let mut rows = read(pool, seconds, q, false).await?;
    let next = if rows.len() > q.size() as usize {
        rows.pop();
        let row = rows.last().expect("at least one row");
        let cursor = json!([row["hostname"], row["id"]]);
        Some(data_encoding::BASE64URL_NOPAD.encode(cursor.to_string().as_bytes()))
    } else {
        None
    };
    Ok(json!({"rows":rows,"next":next}))
}
pub(super) async fn hosts(
    State(s): State<AppState>,
    Query(q): Query<Filter>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(page(&s.pool, window(&s), &q).await?))
}
pub(super) async fn groups(
    State(s): State<AppState>,
    Query(q): Query<Filter>,
) -> Result<Json<Value>, ApiError> {
    let global = q.q.is_empty()
        && q.os.is_empty()
        && q.mode.is_empty()
        && q.status.is_empty()
        && q.coverage.is_empty()
        && q.connection.is_empty()
        && q.package.is_empty()
        && !q.eligible;
    let mut cache = if global {
        Some(s.fleet_summary.lock().await)
    } else {
        None
    };
    if let Some((at, data)) = cache.as_deref().and_then(|v| v.as_ref())
        && at.elapsed() < Duration::from_secs(30)
    {
        return Ok(Json(data.clone()));
    }
    let at = Utc::now();
    let rows = read(&s.pool, window(&s), &q, true).await?;
    let data = json!({"groups":rows,"as_of":at});
    if let Some(ref mut guard) = cache {
        **guard = Some((Instant::now(), data.clone()));
    }
    Ok(Json(data))
}
#[derive(Deserialize)]
pub(super) struct Ids {
    ids: Vec<Uuid>,
}
pub(super) async fn resolve(
    State(s): State<AppState>,
    Json(input): Json<Ids>,
) -> Result<Json<Vec<Value>>, ApiError> {
    if input.ids.len() > 100 {
        return Err(bad());
    }
    let rows=sqlx::query_scalar("SELECT jsonb_build_object('id',id,'hostname',hostname,'last_ip',last_ip,'mode',mode,'status',status,'os',os) FROM agents WHERE id=ANY($1) ORDER BY hostname,id")
        .bind(input.ids).fetch_all(&s.pool).await?;
    Ok(Json(rows))
}
pub(super) async fn summaries(State(s): State<AppState>) -> Result<Json<Vec<Value>>, ApiError> {
    let rows=sqlx::query_scalar("SELECT jsonb_build_object('id',a.id,'hostname',a.hostname,'latest_findings',left(s.summary,2000)) FROM sessions s JOIN agents a ON a.id=s.agent_id WHERE s.summary<>'' AND s.id=(SELECT x.id FROM sessions x WHERE x.agent_id=s.agent_id AND x.summary<>'' ORDER BY x.started_at DESC,x.id LIMIT 1) ORDER BY s.started_at DESC,s.id LIMIT 50").fetch_all(&s.pool).await?;
    Ok(Json(rows))
}
