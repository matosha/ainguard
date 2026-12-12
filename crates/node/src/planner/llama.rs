//! llama.cpp OpenAI-compatible chat client with a circuit breaker.
//!
//! When the LLM is down, planning pauses (agents keep receiving Idle) and
//! resumes automatically; the breaker backs off 1min → 15min.

use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct LlamaClient {
    http: reqwest::Client,
    base_url: String,
    api_key: Option<String>,
    disable_thinking: bool,
    cache_prompt: bool,
    model: String,
    temperature: f32,
    max_tokens: u32,
    breaker: Mutex<Breaker>,
}

struct Breaker {
    failures: u32,
    open_until: Option<Instant>,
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

impl LlamaClient {
    pub fn new(config: &crate::config::LlmConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs))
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
            breaker: Mutex::new(Breaker {
                failures: 0,
                open_until: None,
            }),
        }
    }

    pub async fn chat(&self, system: &str, user: &str) -> Result<String, LlamaError> {
        {
            let b = self.breaker.lock().unwrap();
            if let Some(until) = b.open_until
                && Instant::now() < until
            {
                return Err(LlamaError::Unavailable(format!(
                    "circuit open for {}s more",
                    (until - Instant::now()).as_secs()
                )));
            }
        }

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
            max_tokens: self.max_tokens,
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
        let outcome = builder.json(&req).send().await;

        let resp = match outcome {
            Ok(r) => r,
            Err(e) => {
                self.record_failure();
                return Err(LlamaError::Unavailable(e.to_string()));
            }
        };

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            self.record_failure();
            return Err(LlamaError::Unavailable(format!("HTTP {status}: {body}")));
        }

        let parsed: ChatResponse = match resp.json().await {
            Ok(p) => p,
            Err(e) => {
                self.record_failure();
                return Err(LlamaError::BadResponse(e.to_string()));
            }
        };

        self.record_success();

        parsed
            .choices
            .into_iter()
            .next()
            .map(|c| c.message.content)
            .ok_or_else(|| LlamaError::BadResponse("no choices in response".into()))
    }

    fn record_failure(&self) {
        let mut b = self.breaker.lock().unwrap();
        b.failures = b.failures.saturating_add(1);
        let backoff = Duration::from_secs(60)
            .saturating_mul(1u32 << b.failures.min(4))
            .min(Duration::from_secs(15 * 60));
        b.open_until = Some(Instant::now() + backoff);
        tracing::warn!(
            failures = b.failures,
            backoff_secs = backoff.as_secs(),
            "llm circuit breaker backing off"
        );
    }

    fn record_success(&self) {
        let mut b = self.breaker.lock().unwrap();
        b.failures = 0;
        b.open_until = None;
    }
}
