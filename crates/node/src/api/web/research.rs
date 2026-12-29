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

const MCP: &str = "https://mcp.parallel.ai/mcp";
const PROTOCOL: &str = "2025-06-18";

fn failed() -> ApiError {
    ApiError::new(
        StatusCode::BAD_GATEWAY,
        "research",
        "Parallel search failed. Check node connectivity and retry.",
    )
}

// Streamable HTTP can return plain JSON or SSE notifications followed by the
// correlated JSON-RPC response. Never treat a progress event as an answer.
fn rpc_reply(bytes: &[u8], id: u64) -> Option<Value> {
    let parse = |v: &Value| v["jsonrpc"] == "2.0" && v["id"].as_u64() == Some(id);
    if let Ok(v) = serde_json::from_slice(bytes) {
        return parse(&v).then_some(v);
    }
    let text = std::str::from_utf8(bytes).ok()?.replace("\r\n", "\n");
    text.split("\n\n")
        .filter_map(|event| {
            let data = event
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .collect::<Vec<_>>()
                .join("\n");
            serde_json::from_str(&data).ok()
        })
        .find(parse)
}

async fn rpc(
    client: &reqwest::Client,
    session: &mut Option<reqwest::header::HeaderValue>,
    request: Value,
) -> Result<Value, ApiError> {
    let mut post = client
        .post(MCP)
        .header("Accept", "application/json, text/event-stream")
        .json(&request);
    if request["method"] != "initialize" {
        post = post.header("MCP-Protocol-Version", PROTOCOL);
        if let Some(key) = session.as_ref() {
            post = post.header("Mcp-Session-Id", key);
        }
    }
    let mut response = post.send().await.map_err(|_| failed())?;
    if response.status() == StatusCode::TOO_MANY_REQUESTS {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "research",
            "Parallel's public search limit was reached. Try again later.",
        ));
    }
    if !response.status().is_success() {
        return Err(failed());
    }
    if request["method"] == "initialize" {
        *session = response.headers().get("Mcp-Session-Id").cloned();
    }
    let Some(id) = request["id"].as_u64() else {
        return Ok(Value::Null);
    };
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| failed())? {
        if bytes.len() + chunk.len() > 1024 * 1024 {
            return Err(failed());
        }
        bytes.extend_from_slice(&chunk);
        if (bytes.ends_with(b"\n\n") || bytes.ends_with(b"\r\n\r\n"))
            && let Some(reply) = rpc_reply(&bytes, id)
        {
            return reply.get("result").cloned().ok_or_else(failed);
        }
    }
    rpc_reply(&bytes, id)
        .and_then(|v| v.get("result").cloned())
        .ok_or_else(failed)
}

fn snippet(s: &str, limit: usize) -> String {
    let clean = s
        .replace('\0', "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut chars = clean.chars();
    let mut text: String = chars.by_ref().take(limit).collect();
    if chars.next().is_some() {
        text.push('…');
    }
    text
}

// Untrusted source material is evidence for a human review only. Do not
// derive a package rule, issue a command or fetch a returned URL.
fn sources(result: &Value, id: &str) -> Vec<Value> {
    let payload = result.get("structuredContent").cloned().or_else(|| {
        result["content"]
            .as_array()?
            .iter()
            .find_map(|block| serde_json::from_str::<Value>(block["text"].as_str()?).ok())
    });
    let mut entries = Vec::new();
    if let Some(rows) = payload.as_ref().and_then(|p| p["results"].as_array()) {
        for row in rows {
            let Some(url) = row["url"]
                .as_str()
                .filter(|s| s.len() <= 512)
                .and_then(|s| reqwest::Url::parse(s).ok())
                .filter(|u| {
                    u.scheme() == "https" && u.username().is_empty() && u.password().is_none()
                })
            else {
                continue;
            };
            if entries.iter().any(|e: &Value| e["url"] == url.as_str()) {
                continue;
            }
            let title = snippet(row["title"].as_str().unwrap_or_default(), 140);
            let mut excerpts = row["excerpts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str);
            let excerpt = excerpts
                .clone()
                .find(|s| s.contains(id))
                .or_else(|| excerpts.next())
                .unwrap_or_default();
            if ![url.as_str(), &title, excerpt]
                .iter()
                .any(|v| v.to_ascii_uppercase().contains(id))
            {
                continue;
            }
            entries.push(json!({"title":title,"url":url.as_str(),"excerpt":snippet(excerpt,800)}));
            if entries.len() == 6 {
                break;
            }
        }
    }
    entries
}

async fn search(id: &str) -> Result<Vec<Value>, ApiError> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(40))
        .build()
        .map_err(|_| failed())?;
    let mut session = None;
    let init = rpc(&client, &mut session, json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":PROTOCOL,"capabilities":{},"clientInfo":{"name":"AInguard","version":env!("CARGO_PKG_VERSION")}
    }})).await?;
    if init["protocolVersion"] != PROTOCOL {
        return Err(failed());
    }
    rpc(
        &client,
        &mut session,
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await?;
    let result = rpc(&client, &mut session, json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
        "name":"web_search","arguments":{
            "objective":format!("Find official vendor security bulletins for {id} for defensive patch management. Prefer English vendor and distribution advisories naming affected products, affected and fixed versions, backports, and patch guidance. No exploit details or commands."),
            "search_queries":[format!("{id} vendor security bulletin"), format!("{id} affected versions fixed packages")]
        }
    }})).await?;
    if result["isError"] == true {
        return Err(failed());
    }
    Ok(sources(&result, id))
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
    static LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let _permit = LIMIT
        .try_acquire()
        .map_err(|_| invalid("Research busy. Try again shortly."))?;
    let results = tokio::time::timeout(Duration::from_secs(55), search(&id))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "research",
                "Parallel search timed out. Try again.",
            )
        })??;
    Ok(Json(json!({"sources":results})))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_public_ids() {
        assert!(public_id("CVE-2026-159651"));
        assert!(public_id("EUVD-2026-1234"));
        assert!(!public_id("CVE-2026-1234 internal.hostname"));
        assert!(!public_id("ADV-INTERNAL"));
    }

    #[test]
    fn rpc_matches_id_in_json_or_event_stream() {
        let msg = r#"{"jsonrpc":"2.0","id":2,"result":{"ok":true}}"#;
        let events = format!(
            ": keepalive\r\n\r\ndata: {{\"method\":\"progress\"}}\r\n\r\nevent: message\r\ndata: {msg}\r\n\r\n"
        );
        assert_eq!(
            rpc_reply(events.as_bytes(), 2),
            rpc_reply(msg.as_bytes(), 2)
        );
        assert_eq!(rpc_reply(msg.as_bytes(), 2).unwrap()["result"]["ok"], true);
        assert!(rpc_reply(events.as_bytes(), 1).is_none());
    }

    #[test]
    fn evidence_is_bounded_relevant_and_https_only() {
        let id = "CVE-2026-1234";
        let data = json!({"results":[
            {"url":"file:///local","title":id},
            {"url":"https://example.org/other","title":"Other advisory"},
            {"url":"https://example.org/patch","title":id,"excerpts":["a".repeat(900)]},
            {"url":"https://example.org/patch","title":id}
        ]});
        let rows = sources(&json!({"structuredContent":data}), id);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["excerpt"].as_str().unwrap().chars().count(), 801);
        assert_eq!(
            sources(
                &json!({"content":[{"type":"text","text":data.to_string()}]}),
                id
            ),
            rows
        );
    }
}
