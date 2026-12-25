use super::*;
use axum::Json;
use serde_json::{Value, json};

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct Filter {
    search: String,
    state: String,
    offset: i64,
}

pub(super) async fn list(
    State(s): State<AppState>,
    Query(q): Query<Filter>,
) -> Result<Json<Value>, ApiError> {
    let days = s.config.usage_dormancy_days.clamp(1, 365) as i32;
    let rows: Vec<Value>=sqlx::query_scalar(
        "SELECT to_jsonb(t) FROM (
          SELECT u.*,a.hostname,usage_state(u,$1) AS usage,
            COALESCE(u.prior_quiet_days >= $1 AND u.reactivated > now()-interval '7 days',false) AS alert
          FROM software_usage u JOIN agents a ON a.id=u.agent_id
          WHERE a.status='active' AND strpos(lower(u.name||' '||a.hostname||' '||u.version),lower($2))>0
            AND ($3='' OR usage_state(u,$1)=$3 OR ($3='reactivated' AND u.prior_quiet_days >= $1 AND u.reactivated > now()-interval '7 days'))
          ORDER BY alert DESC, u.name,a.hostname,u.agent_id,u.source,u.version LIMIT 101 OFFSET $4) t")
        .bind(days).bind(q.search.trim()).bind(q.state).bind(q.offset.max(0)).fetch_all(&s.pool).await?;
    Ok(Json(json!({"days":days,"rows":rows})))
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn dormancy_requires_continuous_observation_and_reopens_on_use() -> anyhow::Result<()> {
        let Ok(url) = std::env::var("AINGUARD_TEST_DATABASE_URL") else {
            return Ok(());
        };
        let pool = crate::db::connect(&url).await?;
        crate::db::migrate(&pool).await?;
        let mut tx = pool.begin().await?;
        let id = uuid::Uuid::new_v4();
        sqlx::query("INSERT INTO agents(id,cert_fingerprint,cert_not_after) VALUES($1,$2,now())")
            .bind(id)
            .bind(id.as_bytes().as_slice())
            .execute(&mut *tx)
            .await?;
        let status = "SELECT usage_state(u,30) FROM software_usage u WHERE agent_id=$1";
        for (i, signals) in [vec!["tracked"], vec!["tracked", "running"]]
            .into_iter()
            .enumerate()
        {
            sqlx::query("UPDATE agents SET software_inventory=$2 WHERE id=$1").bind(id).bind(serde_json::json!({"partial":false,"programs":[{"name":"example","source":"dpkg","version":"1","signals":signals}]})).execute(&mut *tx).await?;
            let state: String = sqlx::query_scalar(status)
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
            if i == 0 {
                assert_eq!(state, "observing");
                sqlx::query("UPDATE software_usage SET quiet_since=now()-interval '31 days' WHERE agent_id=$1").bind(id).execute(&mut *tx).await?;
                assert_eq!(
                    sqlx::query_scalar::<_, String>(status)
                        .bind(id)
                        .fetch_one(&mut *tx)
                        .await?,
                    "dormant candidate"
                );
            } else {
                assert_eq!(state, "active");
                assert_eq!(
                    sqlx::query_scalar::<_, i32>(
                        "SELECT prior_quiet_days FROM software_usage WHERE agent_id=$1"
                    )
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await?,
                    31
                );
            }
        }
        tx.rollback().await?;
        Ok(())
    }
}
