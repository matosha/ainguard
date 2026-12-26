//! The console chooses a name and a cadence, never a network destination.
use super::*;
use std::collections::BTreeMap;

const ENISA: &str = "ENISA EUVD exploited";
const KEV: &str = "CISA KEV archive";
const CISA: &str = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";

fn catalog(s: &AppState) -> BTreeMap<&str, (&str, i32)> {
    let mut feeds = BTreeMap::from([(ENISA, (ENISA_EXPLOITED, 0)), (KEV, (CISA, 0))]);
    for (name, url) in &s.config.intelligence_sources {
        feeds.insert(name, (url, 60));
    }
    feeds
}
pub fn valid_endpoint(name: &str, url: &str) -> bool {
    match name {
        ENISA => url == ENISA_EXPLOITED,
        KEV => url == CISA,
        _ => true,
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    name: String,
    minutes: i32,
}

pub async fn set(
    State(s): State<AppState>,
    Json(input): Json<Schedule>,
) -> Result<Json<Value>, ApiError> {
    if !catalog(&s).contains_key(input.name.as_str()) || !matches!(input.minutes, 0 | 15..=10080) {
        return Err(invalid(
            "Choose an approved feed and 15–10080 minutes, or zero to pause.",
        ));
    }
    let mut tx = s.pool.begin().await?;
    sqlx::query("INSERT INTO feed_schedules(name,minutes) VALUES($1,$2) ON CONFLICT(name) DO UPDATE SET minutes=excluded.minutes")
        .bind(&input.name).bind(input.minutes).execute(&mut *tx).await?;
    crate::db::audit_tx(
        &mut tx,
        "operator",
        None,
        None,
        None,
        "feed.schedule",
        json!({"source":input.name,"minutes":input.minutes}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"minutes":input.minutes})))
}
async fn overrides(s: &AppState) -> Result<BTreeMap<String, i32>, sqlx::Error> {
    Ok(
        sqlx::query_as::<_, (String, i32)>("SELECT name,minutes FROM feed_schedules")
            .fetch_all(&s.pool)
            .await?
            .into_iter()
            .collect(),
    )
}
pub async fn list(State(s): State<AppState>) -> Result<Json<Value>, ApiError> {
    let changes = overrides(&s).await?;
    let entries:Vec<_>=catalog(&s).into_iter().map(|(name,(_,default))|json!({"name":name,"minutes":changes.get(name).copied().unwrap_or(default),"builtin":matches!(name,ENISA|KEV)})).collect();
    let history: Vec<Value> =
        sqlx::query_scalar("SELECT to_jsonb(r) FROM feed_runs r ORDER BY id DESC LIMIT 50")
            .fetch_all(&s.pool)
            .await?;
    Ok(Json(json!({"feeds":entries,"history":history})))
}

async fn download(url: &str) -> Result<String, ApiError> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|_| invalid("HTTPS client unavailable"))?;
    let mut response = client.get(url).send().await.map_err(|e| {
        invalid(if e.is_timeout() {
            "Feed timed out"
        } else {
            "Connection or TLS failed"
        })
    })?;
    if !response.status().is_success() {
        return Err(invalid(&format!(
            "Feed HTTP {} (redirects disabled)",
            response.status().as_u16()
        )));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| invalid("Incomplete download"))?
    {
        if bytes.len() + chunk.len() > MAX_FEED {
            return Err(invalid("Feed exceeds 8 MiB"));
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| invalid("Expected UTF-8 feed"))
}

// A transaction-scoped lock serializes manual and scheduled refreshes across nodes.
// A cancelled download releases its lock without committing partial data.
async fn run(s: &AppState, name: &str, url: &str, scheduled: bool) -> Result<usize, ApiError> {
    let mut tx = s.pool.begin().await?;
    let acquired: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1,920))")
            .bind(name)
            .fetch_one(&mut *tx)
            .await?;
    if !acquired {
        return Err(invalid("Sync already in progress"));
    }
    if scheduled {
        let default = catalog(s)[name].1;
        let due:bool=sqlx::query_scalar("SELECT minutes>0 AND NOT EXISTS(SELECT 1 FROM advisory_sources WHERE name=$1 AND checked_at>now()-make_interval(mins=>minutes)) FROM (SELECT COALESCE((SELECT minutes FROM feed_schedules WHERE name=$1),$2::int) minutes) d")
            .bind(name).bind(default).fetch_one(&mut *tx).await?;
        if !due {
            return Ok(0);
        }
    }
    let result = match download(url).await {
        Ok(data) => save(&mut tx, name, &data).await,
        Err(e) => Err(e),
    };
    finish(
        &mut tx,
        name,
        if scheduled { "scheduled" } else { "manual" },
        &result,
    )
    .await?;
    tx.commit().await?;
    result
}
pub(super) async fn finish(
    tx: &mut sqlx::PgConnection,
    name: &str,
    kind: &str,
    result: &Result<usize, ApiError>,
) -> Result<(), sqlx::Error> {
    let error = result.as_ref().err().map(|e| e.message.as_str());
    if let Some(reason) = error {
        sqlx::query("INSERT INTO advisory_sources(name,error) VALUES($1,$2) ON CONFLICT(name) DO UPDATE SET checked_at=now(),error=excluded.error")
            .bind(name).bind(reason).execute(&mut *tx).await?;
    }
    sqlx::query("INSERT INTO feed_runs(source,trigger_kind,records,error) VALUES($1,$2,$3,$4)")
        .bind(name)
        .bind(kind)
        .bind(result.as_ref().copied().unwrap_or_default() as i32)
        .bind(error)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM feed_runs WHERE id <= (SELECT id FROM feed_runs ORDER BY id DESC OFFSET 1000 LIMIT 1)").execute(&mut *tx).await?;
    Ok(())
}
pub(super) async fn sync(s: &AppState, name: &str) -> Result<usize, ApiError> {
    let name = if name == ENISA_EXPLOITED { ENISA } else { name };
    let (url, _) = catalog(s)
        .get(name)
        .copied()
        .ok_or_else(|| invalid("Unknown configured feed"))?;
    run(s, name, url, false).await
}
pub fn spawn(s: AppState) {
    tokio::spawn(async move {
        loop {
            match overrides(&s).await {
                Ok(changes) => {
                    for (name, (url, default)) in catalog(&s) {
                        if changes.get(name).copied().unwrap_or(default) > 0
                            && run(&s, name, url, true).await.is_err()
                        {
                            tracing::warn!(source=%name,"feed sync failed");
                        }
                    }
                }
                Err(_) => tracing::warn!("feed scheduler database unavailable"),
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}
