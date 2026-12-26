//! Redacted provider settings, available only behind the console's token middleware.
use crate::api::ApiError;
use crate::config::LlmProvider;
use crate::planner::providers::{Preferences, profile};
use crate::state::AppState;
use axum::{Json, extract::State, http::StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "provider_settings", message)
}

#[derive(Serialize)]
struct ProfileView {
    defaults: Preferences,
    origin: Option<String>,
    external: bool,
    http: bool,
    has_key: bool,
}

#[derive(Serialize)]
pub struct Settings {
    revision: Uuid,
    active: Preferences,
    overridden: bool,
    profiles: Vec<ProfileView>,
    last_test: Option<crate::planner::providers::Observation>,
}

pub async fn get(State(state): State<AppState>) -> Json<Settings> {
    let node = &state.config;
    let profiles = std::iter::once("default")
        .chain(node.llm_profiles.keys().map(String::as_str))
        .filter_map(|name| {
            let c = profile(node, name).ok()?;
            let http = c.provider == LlmProvider::Llama;
            let origin = if http {
                reqwest::Url::parse(&c.base_url)
                    .ok()
                    .map(|u| u.origin().ascii_serialization())
            } else {
                None
            };
            Some(ProfileView {
                defaults: Preferences::from_config(name, c),
                origin,
                external: c.external_processing(),
                http,
                has_key: http && c.api_key.is_some(),
            })
        })
        .collect();
    let (revision, active, overridden, last_test) = state.planner.llm.settings().await;
    Json(Settings {
        revision,
        active,
        overridden,
        profiles,
        last_test,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    revision: Uuid,
    preferences: Option<Preferences>,
    reset: bool,
    confirm_external: bool,
}

pub async fn save(
    State(state): State<AppState>,
    Json(change): Json<Update>,
) -> Result<Json<Settings>, ApiError> {
    let (name, c) = match (&change.preferences, change.reset) {
        (Some(p), false) => (
            p.profile.as_str(),
            p.resolve(&state.config)
                .map_err(|e| invalid(e.to_string()))?,
        ),
        (None, true) => ("default", state.config.llm.clone()),
        _ => {
            return Err(invalid(
                "Select a provider configuration or reset to defaults.",
            ));
        }
    };
    if c.external_processing() && !change.confirm_external {
        return Err(invalid(
            "Confirm external processing before applying this provider.",
        ));
    }
    let saved = state
        .planner
        .llm
        .save(&state.pool, change.revision, name, &c, !change.reset)
        .await
        .map_err(|_| {
            ApiError::internal("Unable to apply settings. Check the node and database.")
        })?;
    if !saved {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "settings_changed",
            "Provider settings changed. Reload before saving.",
        ));
    }
    Ok(get(State(state)).await)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestRequest {
    revision: Uuid,
    confirm_external: bool,
}

pub async fn test(
    State(state): State<AppState>,
    Json(req): Json<TestRequest>,
) -> Result<Json<crate::planner::providers::Observation>, ApiError> {
    state
        .planner
        .llm
        .test(req.revision, req.confirm_external)
        .await
        .map(Json)
        .map_err(invalid)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Discovery {
    profile: String,
    confirm_external: bool,
}

/// No fleet data, prompt, arbitrary URL or browser-supplied key in discovery requests.
pub async fn models(
    State(state): State<AppState>,
    Json(req): Json<Discovery>,
) -> Result<Json<Vec<String>>, ApiError> {
    let c = profile(&state.config, &req.profile).map_err(|e| invalid(e.to_string()))?;
    if c.provider != LlmProvider::Llama || (c.external_processing() && !req.confirm_external) {
        return Err(invalid(
            "Select and confirm an OpenAI-compatible provider first.",
        ));
    }
    let unavailable = || {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "model_list",
            "Cannot read the model list. Check the provider or enter a model ID manually.",
        )
    };
    let client = crate::planner::llama::provider_http(c, 8)
        .build()
        .map_err(|_| unavailable())?;
    let mut request = client.get(format!("{}/v1/models", c.base_url.trim_end_matches('/')));
    if let Some(key) = &c.api_key {
        request = request.bearer_auth(key);
    }
    let mut response = request.send().await.map_err(|_| unavailable())?;
    if !response.status().is_success() {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "model_list",
            format!(
                "Model listing returned HTTP {}. Check the node profile or enter a model ID manually.",
                response.status().as_u16()
            ),
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
        crate::traffic::AI.received(chunk.len());
        if body.len() + chunk.len() > 1024 * 1024 {
            return Err(unavailable());
        }
        body.extend_from_slice(&chunk);
    }
    let value: Value = serde_json::from_slice(&body).map_err(|_| unavailable())?;
    let mut ids: Vec<_> = value["data"]
        .as_array()
        .ok_or_else(unavailable)?
        .iter()
        .filter_map(|m| m["id"].as_str())
        .filter(|s| !s.trim().is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
        .take(500)
        .map(String::from)
        .collect();
    ids.sort();
    ids.dedup();
    Ok(Json(ids))
}
