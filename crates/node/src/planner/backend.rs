//! Planner backend selection.
//!
//! The planner talks to exactly one `LlmClient`, selected from node-approved profiles:
//! either a local OpenAI-compatible server (`llama.cpp`) or the Claude CLI used
//! strictly as a reasoning oracle. Both take a system + user turn and return the
//! raw model text, which `parse_llm_response` turns into the contract. A closed
//! set of backends, so a plain enum beats an async trait object — no extra deps,
//! no boxing, and the planner only ever needs `chat`.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::claude::ClaudeClient;
use super::llama::LlamaClient;

/// The active reasoning backend.
pub enum LlmClient {
    Llama(LlamaClient),
    Claude(ClaudeClient),
}

impl LlmClient {
    /// One reasoning turn: system + user in, raw model text out. Transient
    /// failures return `Err`; the planner logs them and leaves the session for
    /// the scheduler to retry, so a brief LLM outage never stalls a session.
    pub async fn chat(&self, system: &str, user: &str) -> anyhow::Result<String> {
        match self {
            LlmClient::Llama(c) => Ok(c.chat(system, user).await?),
            LlmClient::Claude(c) => c.chat(system, user).await,
        }
    }

    pub fn cooldown(&self) -> u64 {
        let breaker = match self {
            Self::Llama(c) => &c.breaker,
            Self::Claude(c) => &c.breaker,
        };
        breaker.check().err().unwrap_or(0)
    }

    /// Probe the selected transport without changing the planner's backoff.
    pub async fn test(&self) -> anyhow::Result<(String, Option<u64>)> {
        let system = "Reply only with the JSON object {\"ok\":true}.";
        let user = "Return the connection test JSON.";
        match self {
            Self::Llama(c) => Ok(c.probe(system, user).await?),
            Self::Claude(c) => c.invoke(system, user).await.map(|raw| (raw, None)),
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            LlmClient::Llama(_) => "llama",
            LlmClient::Claude(_) => "claude",
        }
    }
}

/// Backoff gate shared by the backends. After a failure the backend is skipped
/// until `open_until`, doubling 1min → 15min, so a dead LLM (server down, CLI
/// unauthenticated, quota exhausted) is not hammered on every planning tick.
pub struct Breaker {
    inner: Mutex<State>,
}

struct State {
    failures: u32,
    open_until: Option<Instant>,
}

impl Breaker {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(State {
                failures: 0,
                open_until: None,
            }),
        }
    }

    /// `Err(remaining_secs)` if the breaker is open right now, else `Ok`.
    pub fn check(&self) -> Result<(), u64> {
        let b = self.inner.lock().unwrap();
        if let Some(until) = b.open_until {
            let now = Instant::now();
            if now < until {
                return Err((until - now).as_secs_f64().ceil() as u64);
            }
        }
        Ok(())
    }

    pub fn record_failure(&self) {
        let mut b = self.inner.lock().unwrap();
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

    pub fn record_success(&self) {
        let mut b = self.inner.lock().unwrap();
        b.failures = 0;
        b.open_until = None;
    }
}

impl Default for Breaker {
    fn default() -> Self {
        Self::new()
    }
}
