use super::*;
use axum::Json;
use serde_json::{Value, json};

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct Filter {
    search: String,
    field: String,
    state: String,
    after: String,
}

#[derive(Serialize, Deserialize)]
struct Cursor {
    field: String,
    search: String,
    state: String,
    key: String,
    agent: Uuid,
    source: String,
    name: String,
    version: String,
}
fn bad() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "usage_filter",
        "Invalid software search or cursor. Start a new search.",
    )
}

pub(super) async fn list(
    State(s): State<AppState>,
    Query(q): Query<Filter>,
) -> Result<Json<Value>, ApiError> {
    page(
        &s.pool,
        s.config.usage_dormancy_days.clamp(1, 365) as i32,
        q,
    )
    .await
    .map(Json)
}

async fn page(pool: &crate::db::Pool, days: i32, q: Filter) -> Result<Value, ApiError> {
    let term = q.search.trim();
    if term.is_empty() {
        return Ok(json!({"days":days,"rows":[],"next":null}));
    }
    if term.len() > 256
        || q.after.len() > 8192
        || !matches!(
            q.state.as_str(),
            "" | "reactivated"
                | "active"
                | "scheduled"
                | "dependency"
                | "enabled"
                | "disabled"
                | "observing"
                | "dormant candidate"
                | "unknown"
                | "removed"
        )
    {
        return Err(bad());
    }

    // Only fixed SQL expressions enter the query. A single indexed prefix
    // avoids a scan of all observations for a concatenated substring search.
    let key = match q.field.as_str() {
        "" | "package" => "lower(u.name) COLLATE \"C\"",
        "asset" => "lower(a.hostname) COLLATE \"C\"",
        "version" => "lower(u.version) COLLATE \"C\"",
        _ => return Err(bad()),
    };
    let cursor = if q.after.is_empty() {
        None
    } else {
        let bytes = data_encoding::BASE64URL_NOPAD
            .decode(q.after.as_bytes())
            .map_err(|_| bad())?;
        let c: Cursor = serde_json::from_slice(&bytes).map_err(|_| bad())?;
        if c.field != q.field || c.search != term || c.state != q.state {
            return Err(bad());
        }
        Some(c)
    };
    let prefix = term
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    // On asset searches PostgreSQL can seek into the host index before
    // joining observations. Keep the boundary host for pages within it.
    let host_seek = if q.field == "asset" && cursor.is_some() {
        r#"AND (lower(a.hostname) COLLATE "C",a.id)>=($4,$5::uuid)"#
    } else {
        ""
    };
    let sql = sqlx::AssertSqlSafe(format!(
        r#"
        SELECT to_jsonb(t) FROM (
          SELECT u.*,a.hostname,a.os, {key} AS sort_key,usage_state(u,$1) AS usage,
            COALESCE(u.prior_quiet_days >= $1 AND u.reactivated > now()-interval '7 days',false) AS alert
          FROM software_usage u JOIN agents a ON a.id=u.agent_id
          WHERE a.status='active' AND {key} LIKE lower($2) || '%' ESCAPE '\'
            AND ($3='' OR usage_state(u,$1)=$3 OR ($3='reactivated' AND u.prior_quiet_days >= $1 AND u.reactivated > now()-interval '7 days'))
            {host_seek}
            AND ($4::text IS NULL OR ({key},u.agent_id,u.source,u.name,u.version)>($4,$5::uuid,$6,$7,$8))
          ORDER BY {key},u.agent_id,u.source,u.name,u.version LIMIT 101
        ) t"#
    ));
    let c = cursor.as_ref();
    let mut rows: Vec<Value> = sqlx::query_scalar(sql)
        .persistent(false)
        .bind(days)
        .bind(prefix)
        .bind(&q.state)
        .bind(c.map(|v| &v.key))
        .bind(c.map(|v| v.agent))
        .bind(c.map(|v| &v.source))
        .bind(c.map(|v| &v.name))
        .bind(c.map(|v| &v.version))
        .fetch_all(pool)
        .await?;
    let next = if rows.len() > 100 {
        rows.truncate(100);
        let last = &rows[99];
        let value = json!({"field":q.field,"search":term,"state":q.state,"key":last["sort_key"],
            "agent":last["agent_id"],"source":last["source"],"name":last["name"],"version":last["version"]});
        Some(data_encoding::BASE64URL_NOPAD.encode(value.to_string().as_bytes()))
    } else {
        None
    };
    for row in &mut rows {
        if let Some(obj) = row.as_object_mut() {
            obj.remove("sort_key");
        }
    }
    Ok(json!({"days":days,"rows":rows,"next":next}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn literal_prefix_and_stable_pages() -> anyhow::Result<()> {
        let Ok(url) = std::env::var("AINGUARD_TEST_DATABASE_URL") else {
            return Ok(());
        };
        let pool = crate::db::connect(&url).await?;
        crate::db::migrate(&pool).await?;
        let id = Uuid::new_v4();
        let name = format!("apt%_{id}");
        sqlx::query("INSERT INTO agents(id,hostname,cert_fingerprint,cert_not_after) VALUES($1,$2,$3,now())")
            .bind(id).bind(&name).bind(id.as_bytes().as_slice()).execute(&pool).await?;
        sqlx::query(
            "INSERT INTO software_usage(agent_id,source,name,version,signals)
            SELECT $1,'dpkg',$2,n::text,'{}' FROM generate_series(1,101) n",
        )
        .bind(id)
        .bind(&name)
        .execute(&pool)
        .await?;
        let get = |field: &str, after: String| {
            page(
                &pool,
                30,
                Filter {
                    field: field.to_string(),
                    search: name.to_uppercase(),
                    after,
                    ..Default::default()
                },
            )
        };
        let first = get("package", String::new()).await.unwrap();
        let token = first["next"].as_str().unwrap();
        let second = get("package", token.into()).await.unwrap();
        assert_eq!(first["rows"].as_array().unwrap().len(), 100);
        assert_eq!(second["rows"].as_array().unwrap().len(), 1);
        assert_ne!(first["rows"][99]["version"], second["rows"][0]["version"]);
        assert!(second["next"].is_null());
        assert!(get("asset", token.into()).await.is_err());
        let assets = get("asset", String::new()).await.unwrap();
        assert_eq!(assets["rows"][0]["hostname"], name);
        let last = get("asset", assets["next"].as_str().unwrap().into())
            .await
            .unwrap();
        assert_eq!(last["rows"].as_array().unwrap().len(), 1);
        assert_eq!(
            page(&pool, 30, Filter::default()).await.unwrap()["rows"],
            json!([])
        );
        sqlx::query("DELETE FROM agents WHERE id=$1")
            .bind(id)
            .execute(&pool)
            .await?;
        Ok(())
    }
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
        for path in [Some("/usr/bin/example"), None] {
            let snapshot = json!({"partial":false,"programs":[{"name":"example","version":"1","source":"dpkg","install_path":path}]});
            sqlx::query("UPDATE agents SET software_inventory=$2 WHERE id=$1")
                .bind(id)
                .bind(snapshot)
                .execute(&mut *tx)
                .await?;
            let saved: Option<String> =
                sqlx::query_scalar("SELECT install_path FROM software_usage WHERE agent_id=$1")
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await?;
            assert_eq!(saved.as_deref(), path);
        }
        tx.rollback().await?;
        Ok(())
    }
}
