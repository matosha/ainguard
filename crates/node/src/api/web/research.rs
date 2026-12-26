//! Advisory notes and opt-in external research. Never dispatch model output.
use super::*;
use axum::Json;
use serde_json::{Value, json};
use std::time::Duration;

fn invalid(msg: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "context", msg)
}

fn public_id(id: &str) -> bool {
    static PUBLIC: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^(CVE-[0-9]{4}-[0-9]{4,19}|EUVD-[0-9]{4}-[0-9]{1,19})$").unwrap()
    });
    PUBLIC.is_match(id)
}

/// Create a local worksheet only when absent. Never claim that a vendor
/// published this identifier or invalidate an existing reviewed mapping.
pub(super) async fn review(
    State(s): State<AppState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    if !public_id(&id)
        && !(id.starts_with("ADV-")
            && (5..=96).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-'))
    {
        return Err(invalid("Enter a CVE, EUVD or ADV identifier."));
    }
    sqlx::query(
        "WITH new_case AS (
        INSERT INTO advisory_cases(id) VALUES ($1) ON CONFLICT DO NOTHING RETURNING id)
        INSERT INTO advisory_reports(advisory,source,report)
        SELECT id,'Local review',jsonb_build_object('id',id,'patch','unknown','kev',false,
        'description','Operator-entered ID only. No publisher evidence supplied.') FROM new_case",
    )
    .bind(id)
    .execute(&s.pool)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct Note {
    context: String,
    generation: i64,
}

pub(super) async fn save(
    State(s): State<AppState>,
    Path(id): Path<String>,
    Json(note): Json<Note>,
) -> Result<Json<Value>, ApiError> {
    if note.context.chars().count() > 12000 || note.context.contains('\0') {
        return Err(invalid("Use at most 12,000 characters."));
    }
    let mut tx = s.pool.begin().await?;
    let generation: i64 = sqlx::query_scalar(
        "UPDATE advisory_cases SET additional_context=$2,
        generation=generation+1 WHERE id=$1 AND generation=$3 RETURNING generation",
    )
    .bind(&id)
    .bind(&note.context)
    .bind(note.generation)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| invalid("Advisory changed. Copy your draft and reload before saving."))?;
    crate::db::audit_tx(
        &mut tx,
        "operator",
        None,
        None,
        None,
        "advisory.context",
        json!({"id":id}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"generation":generation})))
}

fn answer(payload: &Value) -> Option<String> {
    let mut lines = Vec::new();
    for message in payload["output"].as_array()? {
        if message["type"] != "message" {
            continue;
        }
        for block in message["content"].as_array()? {
            if block["type"] != "output_text" {
                continue;
            }
            if let Some(text) = block["text"].as_str() {
                lines.push(text.trim());
            }
            if let Some(citations) = block["annotations"].as_array() {
                for a in citations {
                    if let Some(url) = a["url"]
                        .as_str()
                        .filter(|v| v.starts_with("https://") && !lines.contains(v))
                    {
                        lines.push(url);
                    }
                }
            }
        }
    }
    let text = lines.join("\n");
    (!text.trim().is_empty() && text.chars().count() <= 12000).then_some(text)
}

pub(super) async fn research(
    State(s): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !public_id(&id) {
        return Err(invalid(
            "Only public CVE and EUVD identifiers can be researched.",
        ));
    }
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM advisory_cases WHERE id=$1)")
            .bind(&id)
            .fetch_one(&s.pool)
            .await?;
    if !exists {
        return Err(invalid("Open the advisory first."));
    }
    let key=std::env::var("PARALLEL_API_KEY").ok().filter(|k|!k.trim().is_empty())
        .ok_or_else(||invalid("Research requires PARALLEL_API_KEY on the node. Set it and restart the node, or enter context manually."))?;
    static LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let _permit = LIMIT
        .try_acquire()
        .map_err(|_| invalid("Research busy. Try again shortly."))?;
    // Only the validated public identifier leaves the node, never user notes,
    // agent evidence, hostnames, commands or imported feed text.
    let prompt = format!(
        "Review public vendor security bulletins for {id} for defensive patch management. If the ID is unconfirmed say so and do not infer versions. When supported by a bulletin, begin with a single line Package: followed by the exact inventory package name. Give affected products, affected and first fixed builds including distribution backports where documented, a short checklist for comparing installed package metadata, and HTTPS vendor references. Distinguish unknowns. No commands, exploit details or active testing. Plain text, under 2500 characters."
    );
    let failed = || {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "research",
            "Parallel research failed. Check node connectivity, API key and quota.",
        )
    };
    let mut response = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|_| failed())?
        .post("https://api.parallel.ai/v1/responses")
        .bearer_auth(key)
        .json(&json!({"model":"parallel","reasoning":{"effort":"low"},"input":prompt}))
        .send()
        .await
        .map_err(|_| failed())?
        .error_for_status()
        .map_err(|_| failed())?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| failed())? {
        if bytes.len() + chunk.len() > 1024 * 1024 {
            return Err(failed());
        }
        bytes.extend_from_slice(&chunk);
    }
    let body: Value = serde_json::from_slice(&bytes).map_err(|_| failed())?;
    let draft = answer(&body).ok_or_else(failed)?;
    Ok(Json(json!({"draft":draft})))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_public_ids_and_text() {
        assert!(public_id("CVE-2026-159651"));
        assert!(!public_id("CVE-2026-1234 internal.hostname"));
        assert!(!public_id("ADV-INTERNAL"));
        let payload = json!({"output":[{"type":"web_search_call"},{"type":"message","content":[{
            "type":"output_text","text":"Check vendor release","annotations":[{"url":"https://example.org"},{"url":"file:///local"}]
        }]}]});
        assert_eq!(
            answer(&payload).unwrap(),
            "Check vendor release\nhttps://example.org"
        );
        assert!(answer(&json!({"output":[]})).is_none());
    }
}
