//! Inbound advisory data only. Sources are administrator-configured HTTPS
//! endpoints. Neither an advisory nor a model output authorizes execution.
mod applicability;
pub mod feeds;
mod parse;
pub use feeds::spawn;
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
    assert!(store(&pool, &id, "not json").await.is_err());
    let state:(i32,bool,bool)=sqlx::query_as("SELECT records,successful_at IS NOT NULL,error IS NOT NULL FROM advisory_sources WHERE name=$1").bind(&id).fetch_one(&pool).await?;
    assert_eq!(state, (1, true, true));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM feed_runs WHERE source=$1")
            .bind(&id)
            .fetch_one(&pool)
            .await?,
        4
    );
    sqlx::query("DELETE FROM feed_runs WHERE source IN ($1,$2)")
        .bind(&id)
        .bind(&epss)
        .execute(&pool)
        .await?;
    let old = json!({"id":id,"patch":"unavailable"}).to_string();
    let archive = format!("archive:{id}");
    for _ in 0..2 {
        store(&pool, &archive, &old)
            .await
            .map_err(|e| anyhow::anyhow!(e.message))?;
    }
    let row:(String,String,i64)=sqlx::query_as("SELECT patch,product,(SELECT count(*) FROM advisory_history WHERE advisory=$1) FROM advisory_summary WHERE id=$1").bind(&id).fetch_one(&pool).await?;
    assert_eq!(row, ("available".into(), "Example".into(), 4));
    sqlx::query("DELETE FROM feed_runs WHERE source=$1")
        .bind(&archive)
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM advisory_sources WHERE name=$1")
        .bind(&archive)
        .execute(&pool)
        .await?;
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
    let mut tx = pool.begin().await?;
    let result = save(&mut tx, source, text).await;
    feeds::finish(&mut tx, source, "import", &result).await?;
    tx.commit().await?;
    result
}
async fn save(tx: &mut sqlx::PgConnection, source: &str, text: &str) -> Result<usize, ApiError> {
    let rows = parse::parse(text, source).map_err(|_| {
        invalid("Invalid or oversized feed. Use RSS, Atom or supported JSON with up to 5,000 IDs.")
    })?;
    let count = rows.len();
    let payload = serde_json::to_value(rows).map_err(ApiError::internal)?;
    if source.starts_with("archive:") {
        // Only seed new cases. For an existing case, append evidence without replacing live intelligence.
        sqlx::query("WITH items AS (SELECT item->>'id' id,item FROM jsonb_array_elements($1) item),
            added AS (INSERT INTO advisory_cases(id) SELECT id FROM items ORDER BY id ON CONFLICT DO NOTHING RETURNING id),
            seeded AS (INSERT INTO advisory_reports(advisory,source,report) SELECT id,$2,item FROM items JOIN added USING(id))
            INSERT INTO advisory_history(advisory,source,received_at,report)
            SELECT id,$2,now(),item FROM items WHERE NOT EXISTS (SELECT 1 FROM added WHERE added.id=items.id)
            AND NOT EXISTS (SELECT 1 FROM advisory_history h WHERE h.advisory=items.id AND h.source=$2 AND h.report=items.item)")
            .bind(&payload).bind(source).execute(&mut *tx).await?;
    } else {
        sqlx::query("INSERT INTO advisory_cases(id) SELECT item->>'id' FROM jsonb_array_elements($1) item ORDER BY 1 ON CONFLICT DO NOTHING")
        .bind(&payload).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO advisory_reports(advisory,source,report) SELECT item->>'id',$2,item FROM jsonb_array_elements($1) item ORDER BY 1
        ON CONFLICT(advisory,source) DO UPDATE SET report=excluded.report,received_at=now() WHERE advisory_reports.report IS DISTINCT FROM excluded.report")
        .bind(payload).bind(source).execute(&mut *tx).await?;
    }
    sqlx::query("INSERT INTO advisory_sources(name,successful_at,records) VALUES($1,now(),$2) ON CONFLICT(name) DO UPDATE SET checked_at=now(),successful_at=now(),records=$2,error=NULL")
        .bind(source).bind(count as i32).execute(&mut *tx).await?;
    Ok(count)
}
#[derive(Deserialize)]
pub struct Import {
    source: String,
    document: Option<String>,
    #[serde(default)]
    archive: bool,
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
        feeds::sync(&s, ENISA_EXPLOITED).await?
    } else if let Some(doc) = document {
        if doc.starts_with("https://") || doc.starts_with("http://") {
            return Err(invalid(
                "Paste feed contents, use the ENISA exploited feed URL, or configure this endpoint in node.toml.",
            ));
        }
        if input.source.trim().is_empty() || input.source.len() > 80 || doc.len() > 1024 * 1024 {
            return Err(invalid("Provide a source name and a document up to 1 MiB."));
        }
        let prefix = if input.archive { "archive" } else { "manual" };
        store(&s.pool, &format!("{prefix}:{}", input.source.trim()), doc).await?
    } else {
        feeds::sync(&s, &input.source).await?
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
    let rows:Vec<Value>=sqlx::query_scalar("SELECT to_jsonb(t) FROM (SELECT a.*,c.labels,m.matched,m.active, jsonb_array_length(c.version_rules) AS rule_count,
        (c.version_rules<>'[]' AND (NOT c.rules_current OR c.reviewed_at<=now()-interval '30 days')) AS review_due
        FROM advisory_summary a JOIN advisory_cases c ON c.id=a.id
        CROSS JOIN LATERAL (SELECT count(DISTINCT u.agent_id) AS matched, count(DISTINCT u.agent_id) FILTER(WHERE usage_state(u,$4)='active') AS active
            FROM software_usage u JOIN agents h ON h.id=u.agent_id WHERE h.status='active' AND u.present AND (lower(u.name)=lower(a.product) OR inventory_product(u.source,u.name)=lower(a.product))) m
        WHERE (strpos(lower(a.id||' '||a.title||' '||COALESCE(a.product,'')),lower($1))>0 OR lower($1)=ANY(c.labels))
        AND CASE $2 WHEN 'review' THEN c.version_rules<>'[]' AND (NOT c.rules_current OR c.reviewed_at<=now()-interval '30 days') WHEN 'relevant' THEN m.matched>0 WHEN 'kev' THEN a.kev WHEN 'critical' THEN a.cvss>=9 WHEN 'no_patch' THEN a.patch='unavailable' WHEN 'unknown' THEN a.patch='unknown' WHEN 'guidance' THEN a.guidance WHEN 'unmapped' THEN a.product IS NULL ELSE true END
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
    Query(q): Query<Filter>,
) -> Result<Json<Value>, ApiError> {
    let mut tx = s.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let case: Value = sqlx::query_scalar("SELECT to_jsonb(s)||jsonb_build_object('labels',c.labels,'additional_context',c.additional_context,'rules',c.version_rules,'generation',c.generation,
        'current',c.rules_current AND c.reviewed_at>now()-interval '30 days') FROM advisory_summary s JOIN advisory_cases c USING(id) WHERE s.id=$1")
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| invalid("Unknown advisory"))?;
    let reports:Vec<Value>=sqlx::query_scalar("SELECT to_jsonb(h) FROM advisory_history h WHERE advisory=$1 ORDER BY revision DESC LIMIT 50").bind(&id).fetch_all(&mut *tx).await?;
    let mut assets:Vec<Value>=sqlx::query_scalar("SELECT to_jsonb(t)||jsonb_build_object('eligible',t.assessment IS NULL) FROM (
        SELECT a.id,a.hostname,a.os,a.software_inventory->'distribution' AS distribution,a.last_seen_at,u.source,u.name,u.version,u.observed,u.signals,usage_state(u,$2) AS usage,
        CASE WHEN c.product IS NULL THEN 'Needs product mapping'
             WHEN a.software_inventory IS NULL OR a.last_seen_at IS NULL OR a.last_seen_at<now()-interval '24 hours'
               OR a.software_inventory->>'collected_at' IS NULL OR (a.software_inventory->>'collected_at')::timestamptz NOT BETWEEN now()-interval '24 hours' AND now()+interval '5 minutes' THEN 'Unknown / stale'
             WHEN (a.software_inventory->>'partial')::boolean IS DISTINCT FROM false THEN 'Unknown / incomplete'
             WHEN u.name IS NULL THEN 'Not observed'
             WHEN u.observed<now()-interval '24 hours' THEN 'Unknown / stale'
             WHEN NULLIF(u.version,'') IS NULL THEN 'Unknown · missing package version' END AS assessment
        FROM agents a JOIN advisory_summary c ON c.id=$1 LEFT JOIN software_usage u ON u.agent_id=a.id AND u.present AND (lower(u.name)=lower(c.product) OR inventory_product(u.source,u.name)=lower(c.product))
        WHERE a.status='active' AND ($4='' OR starts_with(lower(a.hostname),lower($4)) OR a.last_ip=$4 OR a.id::text=$4) AND ($5<>'matched' OR u.name IS NOT NULL)
        ORDER BY u.name NULLS LAST,a.hostname,a.id,u.source,u.version LIMIT 51 OFFSET $3) t")
        .bind(&id).bind(s.config.usage_dormancy_days.clamp(1,365) as i32).bind(q.offset.max(0)).bind(q.search.trim()).bind(q.filter).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    applicability::assess(&case, &mut assets)?;
    Ok(Json(
        json!({"advisory":case,"revisions":reports,"assets":assets}),
    ))
}
#[derive(Deserialize)]
pub struct Mapping {
    product: String,
    version: String,
    #[serde(default)]
    rules: Vec<applicability::Rule>,
    generation: Option<i64>,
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
    applicability::validate(&m.rules)?;
    if !m.rules.is_empty() && (m.generation.is_none() || !m.version.trim().is_empty()) {
        return Err(invalid(
            "Use either one literal version or reviewed ranges. Reload the latest advisory first.",
        ));
    }
    let changed=sqlx::query("UPDATE advisory_cases SET product_override=$2,version_override=$3,reviewed_at=now(),version_rules=$4,rules_current=true,generation=generation+1 WHERE id=$1 AND (generation=$5 OR ($5 IS NULL AND version_rules='[]'))")
        .bind(&id).bind(m.product.trim()).bind(m.version.trim()).bind(json!(m.rules)).bind(m.generation).execute(&mut *tx).await?;
    if changed.rows_affected() != 1 {
        return Err(invalid(
            "Unknown or revised advisory. Reload before saving.",
        ));
    }
    crate::db::audit_tx(
        &mut tx,
        "operator",
        None,
        None,
        None,
        "advisory.mapping",
        json!({"advisory":id,"product":m.product,"version":m.version,"rules":m.rules,"generation":m.generation}),
    )
    .await?;
    tx.commit().await?;
    detail(State(s), Path(id), Query(Filter::default())).await
}
