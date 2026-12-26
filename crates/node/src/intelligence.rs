//! Inbound advisory data only. Sources are administrator-configured HTTPS
//! endpoints. Neither an advisory nor a model output authorizes execution.
mod parse;
#[cfg(test)]
#[tokio::test]
async fn sources_merge_and_revisions_are_idempotent() -> anyhow::Result<()> {
    let Ok(url) = std::env::var("AINGUARD_TEST_DATABASE_URL") else {
        return Ok(());
    };
    let pool = crate::db::connect(&url).await?;
    crate::db::migrate(&pool).await?;
    let id = format!("ADV-{}", uuid::Uuid::new_v4().simple()).to_uppercase();
    let epss = format!("epss-{id}");
    for patch in ["unavailable", "unavailable", "available"] {
        let data = json!({"id":id,"product":"Example","patch":patch});
        assert!(store(&pool, &id, &data.to_string()).await.is_ok());
    }
    assert!(
        store(&pool, &epss, &json!({"id":id,"epss":0.72}).to_string())
            .await
            .is_ok()
    );
    let row:(String,String,i64)=sqlx::query_as("SELECT patch,product,(SELECT count(*) FROM advisory_history WHERE advisory=$1) FROM advisory_summary WHERE id=$1").bind(&id).fetch_one(&pool).await?;
    assert_eq!(row, ("available".into(), "Example".into(), 3));
    sqlx::query("DELETE FROM advisory_cases WHERE id=$1")
        .bind(&id)
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM advisory_sources WHERE name IN ($1,$2)")
        .bind(&id)
        .bind(&epss)
        .execute(&pool)
        .await?;
    Ok(())
}
use crate::{api::ApiError, state::AppState};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

const ENISA_EXPLOITED: &str = "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities";
const MAX_FEED: usize = 8 * 1024 * 1024;
fn invalid(reason: &str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "advisory_input", reason)
}

async fn store(pool: &crate::db::Pool, source: &str, text: &str) -> Result<usize, ApiError> {
    let rows = parse::parse(text, source)
        .map_err(|_| invalid("No valid records. Use RSS, Atom or supported JSON."))?;
    let count = rows.len();
    let payload = serde_json::to_value(rows).map_err(ApiError::internal)?;
    let mut tx = pool.begin().await?;
    sqlx::query("INSERT INTO advisory_cases(id) SELECT item->>'id' FROM jsonb_array_elements($1) item ORDER BY 1 ON CONFLICT DO NOTHING")
        .bind(&payload).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO advisory_reports(advisory,source,report) SELECT item->>'id',$2,item FROM jsonb_array_elements($1) item ORDER BY 1
        ON CONFLICT(advisory,source) DO UPDATE SET report=excluded.report,received_at=now() WHERE advisory_reports.report IS DISTINCT FROM excluded.report")
        .bind(payload).bind(source).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO advisory_sources(name,successful_at,records) VALUES($1,now(),$2) ON CONFLICT(name) DO UPDATE SET checked_at=now(),successful_at=now(),records=$2,error=NULL")
        .bind(source).bind(count as i32).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(count)
}
async fn download(url: &str) -> anyhow::Result<String> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()?;
    let mut response = client.get(url).send().await?;
    anyhow::ensure!(response.status().is_success(), "source unavailable");
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(bytes.len() + chunk.len() <= MAX_FEED, "feed too large");
        bytes.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(bytes)?)
}
async fn refresh(s: &AppState, name: &str, url: &str) -> Result<usize, ApiError> {
    let result = match download(url).await {
        Ok(data) => store(&s.pool, name, &data).await,
        Err(_) => Err(invalid("Feed unavailable, redirected or over 8 MiB.")),
    };
    if result.is_err() {
        sqlx::query("INSERT INTO advisory_sources(name,error) VALUES($1,'Download or parsing failed') ON CONFLICT(name) DO UPDATE SET checked_at=now(),error=excluded.error")
            .bind(name).execute(&s.pool).await?;
    }
    result
}
pub fn spawn(s: AppState) {
    if s.config.intelligence_sources.is_empty() {
        return;
    }
    tokio::spawn(async move {
        loop {
            for (name, url) in &s.config.intelligence_sources {
                if refresh(&s, name, url).await.is_err() {
                    tracing::warn!(source=%name,"advisory refresh failed");
                }
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
}
#[derive(Deserialize)]
pub struct Import {
    source: String,
    document: Option<String>,
}
pub async fn ingest(
    State(s): State<AppState>,
    Json(input): Json<Import>,
) -> Result<Json<Value>, ApiError> {
    let document = input.document.as_deref().map(str::trim);
    // Only the literal built-in endpoint or administrator-configured feeds may be fetched.
    let count = if document == Some(ENISA_EXPLOITED)
        || (document.is_none() && input.source == ENISA_EXPLOITED)
    {
        refresh(&s, "ENISA EUVD exploited", ENISA_EXPLOITED).await?
    } else if let Some(doc) = document {
        if doc.starts_with("https://") || doc.starts_with("http://") {
            return Err(invalid(
                "Paste feed contents, use the ENISA exploited feed URL, or configure this endpoint in node.toml.",
            ));
        }
        if input.source.trim().is_empty() || input.source.len() > 80 || doc.len() > 1024 * 1024 {
            return Err(invalid("Provide a source name and a document up to 1 MiB."));
        }
        store(&s.pool, &format!("manual:{}", input.source.trim()), doc).await?
    } else {
        let url = s
            .config
            .intelligence_sources
            .get(&input.source)
            .ok_or_else(|| invalid("Unknown configured feed"))?;
        refresh(&s, &input.source, url).await?
    };
    Ok(Json(json!({"records":count})))
}
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Filter {
    search: String,
    filter: String,
    offset: i64,
}
pub async fn list(
    State(s): State<AppState>,
    Query(q): Query<Filter>,
) -> Result<Json<Value>, ApiError> {
    let rows:Vec<Value>=sqlx::query_scalar("SELECT to_jsonb(t) FROM (SELECT a.*,m.matched,m.active FROM advisory_summary a
        CROSS JOIN LATERAL (SELECT count(DISTINCT u.agent_id) AS matched, count(DISTINCT u.agent_id) FILTER(WHERE usage_state(u,$4)='active') AS active
            FROM software_usage u JOIN agents h ON h.id=u.agent_id WHERE h.status='active' AND u.present AND lower(u.name)=lower(a.product)) m
        WHERE strpos(lower(a.id||' '||a.title||' '||COALESCE(a.product,'')),lower($1))>0
        AND CASE $2 WHEN 'relevant' THEN m.matched>0 WHEN 'kev' THEN a.kev WHEN 'critical' THEN a.cvss>=9 WHEN 'no_patch' THEN a.patch='unavailable' WHEN 'unknown' THEN a.patch='unknown' WHEN 'guidance' THEN a.guidance WHEN 'unmapped' THEN a.product IS NULL ELSE true END
        ORDER BY (m.matched>0) DESC, a.kev DESC, (m.active>0) DESC, a.cvss DESC NULLS LAST, a.epss DESC NULLS LAST,a.updated_at DESC,a.id LIMIT 51 OFFSET $3) t")
        .bind(q.search.trim()).bind(q.filter).bind(q.offset.max(0)).bind(s.config.usage_dormancy_days.clamp(1,365) as i32).fetch_all(&s.pool).await?;
    let sources: Vec<Value> =
        sqlx::query_scalar("SELECT to_jsonb(s) FROM advisory_sources s ORDER BY name")
            .fetch_all(&s.pool)
            .await?;
    Ok(Json(
        json!({"rows":rows,"sources":sources,"configured":s.config.intelligence_sources.keys().collect::<Vec<_>>()}),
    ))
}

pub async fn detail(
    State(s): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let case: Value = sqlx::query_scalar("SELECT to_jsonb(s) FROM advisory_summary s WHERE id=$1")
        .bind(&id)
        .fetch_optional(&s.pool)
        .await?
        .ok_or_else(|| invalid("Unknown advisory"))?;
    let reports:Vec<Value>=sqlx::query_scalar("SELECT to_jsonb(h) FROM advisory_history h WHERE advisory=$1 ORDER BY revision DESC LIMIT 50").bind(&id).fetch_all(&s.pool).await?;
    let assets:Vec<Value>=sqlx::query_scalar("SELECT to_jsonb(t) FROM (
        SELECT a.id,a.hostname,a.last_seen_at,u.name,u.version,u.observed,u.signals,usage_state(u,$2) AS usage,
        CASE WHEN c.product IS NULL THEN 'Needs product mapping'
             WHEN a.software_inventory IS NULL OR a.last_seen_at IS NULL OR a.last_seen_at<now()-interval '24 hours' OR (a.software_inventory->>'collected_at')::timestamptz < now()-interval '24 hours' THEN 'Unknown / stale'
             WHEN u.name IS NULL THEN CASE WHEN (a.software_inventory->>'partial')::boolean THEN 'Unknown / incomplete' ELSE 'Not observed' END
             WHEN u.observed<now()-interval '24 hours' THEN 'Unknown / stale'
             WHEN NULLIF(c.version,'') IS NULL THEN 'Potential match'
             WHEN u.version=c.version THEN 'Exact version match' ELSE 'Other version · review' END AS assessment
        FROM agents a JOIN advisory_summary c ON c.id=$1 LEFT JOIN software_usage u ON u.agent_id=a.id AND u.present AND lower(u.name)=lower(c.product)
        WHERE a.status='active' ORDER BY u.name NULLS LAST,a.hostname,a.id) t")
        .bind(&id).bind(s.config.usage_dormancy_days.clamp(1,365) as i32).fetch_all(&s.pool).await?;
    Ok(Json(
        json!({"advisory":case,"revisions":reports,"assets":assets}),
    ))
}
#[derive(Deserialize)]
pub struct Mapping {
    product: String,
    version: String,
}
pub async fn map(
    State(s): State<AppState>,
    Path(id): Path<String>,
    Json(m): Json<Mapping>,
) -> Result<Json<Value>, ApiError> {
    if m.product.len() > 256 || m.version.len() > 256 || m.product.trim().is_empty() {
        return Err(invalid(
            "Specify an inventory name and optional exact version",
        ));
    }
    let mut tx = s.pool.begin().await?;
    let changed=sqlx::query("UPDATE advisory_cases SET product_override=$2,version_override=$3,reviewed_at=now() WHERE id=$1").bind(&id).bind(m.product.trim()).bind(m.version.trim()).execute(&mut *tx).await?;
    if changed.rows_affected() != 1 {
        return Err(invalid("Unknown advisory"));
    }
    crate::db::audit_tx(
        &mut tx,
        "operator",
        None,
        None,
        None,
        "advisory.mapping",
        json!({"advisory":id,"product":m.product,"version":m.version}),
    )
    .await?;
    tx.commit().await?;
    detail(State(s), Path(id)).await
}
