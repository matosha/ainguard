//! llama.cpp OpenAI-compatible chat client with a circuit breaker.
//!
//! When the LLM is down, planning pauses (agents keep receiving Idle) and
//! resumes automatically; the breaker backs off 1min → 15min.

use super::backend::Breaker;
use crate::traffic::AI;
use std::time::Duration;

pub struct LlamaClient {
    http: reqwest::Client,
    base_url: String,
    api_key: Option<String>,
    disable_thinking: bool,
    cache_prompt: bool,
    model: String,
    temperature: f32,
    max_tokens: u32,
    pub(super) breaker: Breaker,
}

#[derive(Debug, thiserror::Error)]
pub enum LlamaError {
    #[error("llm unavailable: {0}")]
    Unavailable(String),
    #[error("llm bad response: {0}")]
    BadResponse(String),
}

#[derive(serde::Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    messages: Vec<Message<'a>>,
    temperature: f32,
    max_tokens: u32,
    /// llama.cpp-specific prompt cache hint. Skipped in the request when
    /// disabled: strict OpenAI-compatible gateways reject unknown properties.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    cache_prompt: bool,
    response_format: ResponseFormat,
    /// Present only for reasoning models: turns the thinking preamble off so
    /// the token budget is spent on the JSON contract, not reasoning.
    #[serde(skip_serializing_if = "Option::is_none")]
    chat_template_kwargs: Option<ChatTemplateKwargs>,
}

#[derive(serde::Serialize)]
struct ChatTemplateKwargs {
    enable_thinking: bool,
}

#[derive(serde::Serialize)]
struct ResponseFormat {
    #[serde(rename = "type")]
    kind: &'static str,
}

#[derive(serde::Serialize)]
struct Message<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(serde::Deserialize)]
struct ChatResponse {
    #[serde(default)]
    usage: serde_json::Value,
    choices: Vec<Choice>,
}

#[derive(serde::Deserialize)]
struct Choice {
    message: MessageOut,
}

#[derive(serde::Deserialize)]
struct MessageOut {
    content: String,
}

pub fn provider_http(config: &crate::config::LlmConfig, timeout: u64) -> reqwest::ClientBuilder {
    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout));
    if config.external_processing() {
        builder
    } else {
        builder.no_proxy()
    }
}

impl LlamaClient {
    pub fn new(config: &crate::config::LlmConfig) -> Self {
        let http = provider_http(config, config.timeout_secs)
            .build()
            .expect("reqwest client build");
        Self {
            http,
            base_url: config.base_url.trim_end_matches('/').to_string(),
            api_key: config.api_key.clone(),
            disable_thinking: config.disable_thinking,
            cache_prompt: config.cache_prompt,
            model: config.model.clone(),
            temperature: config.temperature,
            max_tokens: config.max_tokens,
            breaker: Breaker::new(),
        }
    }

    pub async fn chat(&self, system: &str, user: &str) -> Result<String, LlamaError> {
        if let Err(secs) = self.breaker.check() {
            return Err(LlamaError::Unavailable(format!(
                "circuit open for {secs}s more"
            )));
        }
        let result = self
            .invoke(system, user, self.max_tokens)
            .await
            .map(|(text, _)| text);
        if result.is_ok() {
            self.breaker.record_success();
        } else {
            self.breaker.record_failure();
        }
        result
    }

    pub(super) async fn probe(
        &self,
        system: &str,
        user: &str,
    ) -> Result<(String, Option<u64>), LlamaError> {
        if self.max_tokens < 80 {
            return self.invoke(system, user, self.max_tokens).await;
        }
        self.invoke("You are a JSON echo service. Copy the user JSON verbatim. No other fields.",
            r#"Return exactly this JSON object without extra fields: {"ok":true,"sample":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]}"#,128).await
    }

    async fn invoke(
        &self,
        system: &str,
        user: &str,
        limit: u32,
    ) -> Result<(String, Option<u64>), LlamaError> {
        let req = ChatRequest {
            model: &self.model,
            messages: vec![
                Message {
                    role: "system",
                    content: system,
                },
                Message {
                    role: "user",
                    content: user,
                },
            ],
            temperature: self.temperature,
            max_tokens: self.max_tokens.min(limit),
            cache_prompt: self.cache_prompt,
            response_format: ResponseFormat {
                kind: "json_object",
            },
            chat_template_kwargs: self.disable_thinking.then_some(ChatTemplateKwargs {
                enable_thinking: false,
            }),
        };

        let mut builder = self
            .http
            .post(format!("{}/v1/chat/completions", self.base_url));
        if let Some(key) = &self.api_key {
            builder = builder.bearer_auth(key);
        }
        let body = serde_json::to_vec(&req)
            .map_err(|_| LlamaError::BadResponse("invalid request".into()))?;
        let size = body.len();
        let mut resp = builder
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(transport_error)?;
        AI.sent(size);
        let status = resp.status();
        let mut data = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(transport_error)? {
            AI.received(chunk.len());
            if data.len() + chunk.len() > 16 * 1024 * 1024 {
                return Err(LlamaError::BadResponse("response too large".into()));
            }
            data.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            let reason = match status.as_u16() {
                401 | 403 => "authentication or permission denied",
                404 => "check endpoint and model",
                429 => "rate limited",
                _ => "request rejected",
            };
            return Err(LlamaError::Unavailable(format!(
                "HTTP {}: {reason}",
                status.as_u16()
            )));
        }
        let parsed: ChatResponse = serde_json::from_slice(&data)
            .map_err(|_| LlamaError::BadResponse("invalid chat response".into()))?;
        crate::monitoring::tokens(&parsed.usage);
        let generated = parsed.usage["completion_tokens"]
            .as_u64()
            .or_else(|| parsed.usage["output_tokens"].as_u64())
            .filter(|n| *n > 0 && *n <= u64::from(req.max_tokens));
        parsed
            .choices
            .into_iter()
            .next()
            .map(|c| c.message.content)
            .filter(|text| !text.trim().is_empty())
            .map(|text| (text, generated))
            .ok_or_else(|| LlamaError::BadResponse("empty response".into()))
    }
}

fn transport_error(e: reqwest::Error) -> LlamaError {
    let reason = if e.is_timeout() {
        "timed out"
    } else if e.is_connect() {
        "connection failed"
    } else {
        "transport error"
    };
    LlamaError::Unavailable(reason.into())
}
