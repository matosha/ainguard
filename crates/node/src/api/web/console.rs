//! Operator-maintained findings. No state transitions are inferred from task output.
use super::*;
use axum::Json;

#[derive(Serialize, FromRow)]
pub(super) struct Finding {
    id: Uuid,
    title: String,
    severity: String,
    evidence: String,
    stage: i32,
    notes: Vec<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct FindingsQuery {
    q: String,
    resolved: Option<bool>,
    offset: i64,
}
pub(super) async fn list(
    State(s): State<AppState>,
    Query(q): Query<FindingsQuery>,
) -> Result<Json<Vec<Finding>>, ApiError> {
    Ok(Json(
        sqlx::query_as("SELECT * FROM console_findings WHERE ($1 OR stage<4) AND strpos(lower(concat_ws(' ',title,evidence,severity,(ARRAY['Detected','Reviewed','Remediation pending','Verified','Resolved'])[stage+1])),lower($2))>0 ORDER BY updated_at DESC,id LIMIT 51 OFFSET $3")
            .bind(q.resolved.unwrap_or(true)).bind(q.q).bind(q.offset.max(0))
            .fetch_all(&s.pool)
            .await?,
    ))
}

#[derive(Deserialize)]
pub(super) struct NewFinding {
    title: String,
    severity: String,
    evidence: String,
}

fn valid(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.chars().count() <= max
}

pub(super) async fn create(
    State(s): State<AppState>,
    Json(f): Json<NewFinding>,
) -> Result<Json<Uuid>, ApiError> {
    if !valid(&f.title, 200)
        || !valid(&f.evidence, 1000)
        || !matches!(f.severity.as_str(), "Low" | "Medium" | "High" | "Critical")
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_finding",
            "Check title, severity and evidence",
        ));
    }
    Ok(Json(
        sqlx::query_scalar(
            "INSERT INTO console_findings(title,severity,evidence) VALUES ($1,$2,$3) RETURNING id",
        )
        .bind(f.title.trim())
        .bind(f.severity)
        .bind(f.evidence.trim())
        .fetch_one(&s.pool)
        .await?,
    ))
}

#[derive(Deserialize)]
pub(super) struct Transition {
    stage: i32,
    note: String,
}

pub(super) async fn advance(
    State(s): State<AppState>,
    Path(id): Path<Uuid>,
    Json(t): Json<Transition>,
) -> Result<Json<Uuid>, ApiError> {
    if !valid(&t.note, 1000) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_note",
            "Provide evidence (1–1000 characters)",
        ));
    }
    let row = sqlx::query_scalar("UPDATE console_findings SET stage=stage+1, updated_at=now(),
        notes=array_append(notes, now()::text || ' · ' || $3::text) WHERE id=$1 AND stage=$2 AND stage<4 RETURNING id")
        .bind(id).bind(t.stage).bind(t.note.trim()).fetch_optional(&s.pool).await?;
    row.map(Json).ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "stale_finding",
            "Refresh this finding before continuing",
        )
    })
}

// Do not fetch command text, output or operator notes for the dashboard.
#[derive(Serialize, FromRow)]
struct Event {
    hostname: String,
    ask_id: Option<Uuid>,
    origin: Option<String>,
    purpose: String,
    status: String,
    created_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub(super) struct Overview {
    open: i64,
    critical: i64,
    resolved: i64,
    recent: Vec<Event>,
}

pub(super) async fn overview(State(s): State<AppState>) -> Result<Json<Overview>, ApiError> {
    let (open, critical, resolved) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE stage < 4),
                count(*) FILTER (WHERE stage < 4 AND severity = 'Critical'),
                count(*) FILTER (WHERE stage = 4) FROM console_findings",
    )
    .fetch_one(&s.pool)
    .await?;
    let recent = sqlx::query_as(
        "SELECT a.hostname, i.ask_id, q.question AS origin, i.purpose, i.status, i.created_at
         FROM instructions i JOIN agents a ON a.id = i.agent_id
         LEFT JOIN asks q ON q.id = i.ask_id
         ORDER BY i.created_at DESC LIMIT 12",
    )
    .fetch_all(&s.pool)
    .await?;
    Ok(Json(Overview {
        open,
        critical,
        resolved,
        recent,
    }))
}

#[derive(Serialize, FromRow)]
pub(super) struct Outcome {
    day: String,
    status: String,
    total: i64,
}

pub(super) async fn outcomes(State(s): State<AppState>) -> Result<Json<Vec<Outcome>>, ApiError> {
    Ok(Json(sqlx::query_as("SELECT to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD') AS day, status::text AS status, count(*) AS total
        FROM instructions WHERE created_at >= (date_trunc('day', now() AT TIME ZONE 'UTC') - interval '6 days') AT TIME ZONE 'UTC'
        GROUP BY 1,2 ORDER BY 1 DESC,2").fetch_all(&s.pool).await?))
}
