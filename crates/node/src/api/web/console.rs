use super::*;
use axum::Json;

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
    recent: Vec<Event>,
}

pub(super) async fn overview(State(s): State<AppState>) -> Result<Json<Overview>, ApiError> {
    let recent = sqlx::query_as(
        "SELECT a.hostname, i.ask_id, q.question AS origin, i.purpose, i.status, i.created_at
         FROM instructions i JOIN agents a ON a.id = i.agent_id
         LEFT JOIN asks q ON q.id = i.ask_id
         ORDER BY i.created_at DESC LIMIT 12",
    )
    .fetch_all(&s.pool)
    .await?;
    Ok(Json(Overview { recent }))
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
