//! Cross-object directory. Labels are search metadata, never execution scope.
use super::*;
use axum::Json;
use serde_json::{Value, json};

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct Search {
    kind: String,
    q: String,
    label: String,
    offset: i64,
}

pub(super) async fn list(
    State(s): State<AppState>,
    Query(q): Query<Search>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let rows = sqlx::query_scalar("SELECT to_jsonb(d) FROM label_directory d
        WHERE ($1='' OR kind=$1) AND ($2='' OR lower($2)=ANY(labels))
          AND ($3='' OR strpos(lower(concat_ws(' ',title,id,array_to_string(labels,' '))),lower($3))>0)
        ORDER BY kind,lower(title),id LIMIT 51 OFFSET $4")
        .bind(q.kind).bind(q.label.trim()).bind(q.q.trim()).bind(q.offset.max(0)).fetch_all(&s.pool).await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
pub(super) struct Edit {
    labels: Vec<String>,
    previous: Vec<String>,
}

fn normalize(labels: &[String]) -> Option<Vec<String>> {
    let mut result = Vec::new();
    for label in labels {
        let v = label.trim().to_ascii_lowercase();
        if v.is_empty()
            || v.len() > 40
            || !v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
        {
            return None;
        }
        if !result.contains(&v) {
            result.push(v);
        }
        if result.len() > 20 {
            return None;
        }
    }
    result.sort();
    Some(result)
}

pub(super) async fn save(
    State(s): State<AppState>,
    Path((kind, id)): Path<(String, String)>,
    Json(edit): Json<Edit>,
) -> Result<Json<Value>, ApiError> {
    // Only constants are interpolated. Object IDs and labels are bound.
    let table = match kind.as_str() {
        "asset" => "agents",
        "advisory" => "advisory_cases",
        "plan" => "mitigation_plans",
        "task" => "asks",
        "schedule" => "procedures",
        "step" => "instructions",
        "session" => "sessions",
        "key" => "binding_keys",
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "kind",
                "Unknown object type",
            ));
        }
    };
    let labels = normalize(&edit.labels).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "labels",
            "Use up to 20 labels, each 1–40 letters, digits or -_.:",
        )
    })?;
    let mut tx = s.pool.begin().await?;
    let sql = sqlx::AssertSqlSafe(format!(
        "UPDATE {table} SET labels=$1 WHERE id::text=$2 AND labels=$3"
    ));
    if sqlx::query(sql)
        .bind(&labels)
        .bind(&id)
        .bind(&edit.previous)
        .execute(&mut *tx)
        .await?
        .rows_affected()
        != 1
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "changed",
            "Object missing or labels changed. Reload first.",
        ));
    }
    crate::db::audit_tx(
        &mut tx,
        "operator",
        None,
        None,
        None,
        "labels.changed",
        json!({"kind":kind,"id":id,"count":labels.len()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"labels":labels})))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_and_canonical() {
        assert_eq!(
            normalize(&[" Ops ".into(), "ops".into(), "DB:1".into()]).unwrap(),
            ["db:1", "ops"]
        );
        for v in ["", "two words", "<b>"] {
            assert!(normalize(&[v.into()]).is_none());
        }
        assert!(normalize(&(0..21).map(|i| i.to_string()).collect::<Vec<_>>()).is_none());
    }
}
