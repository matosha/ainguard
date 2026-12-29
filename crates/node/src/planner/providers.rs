//! The console selects a node-approved backend; it cannot set URLs, credentials,
//! executable paths, external processing policy or planner safety limits.
use super::llama::LlamaError;
use super::{backend::LlmClient, claude::ClaudeClient, llama::LlamaClient};
use crate::config::{LlmConfig, LlmProvider, NodeConfig};
use crate::db::{self, Pool};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preferences {
    pub profile: String,
    pub model: String,
    pub timeout_secs: u64,
    pub temperature: f32,
    pub max_tokens: u32,
    pub cache_prompt: bool,
    pub disable_thinking: bool,
}

impl Preferences {
    pub fn from_config(name: &str, c: &LlmConfig) -> Self {
        Self {
            profile: name.into(),
            model: c.model.clone(),
            timeout_secs: c.timeout_secs,
            temperature: c.temperature,
            max_tokens: c.max_tokens,
            cache_prompt: c.cache_prompt,
            disable_thinking: c.disable_thinking,
        }
    }

    pub fn resolve(&self, node: &NodeConfig) -> Result<LlmConfig> {
        let mut c = profile(node, &self.profile)?.clone();
        let model = self.model.trim();
        ensure!(
            model.len() <= 256 && !model.starts_with('-') && !model.chars().any(char::is_control),
            "Invalid model identifier."
        );
        ensure!(
            (1..=600).contains(&self.timeout_secs),
            "Timeout must be 1–600 seconds."
        );
        c.model = model.to_owned();
        c.timeout_secs = self.timeout_secs;
        if c.provider == LlmProvider::Llama {
            ensure!(!model.is_empty(), "Enter a model identifier.");
            ensure!(
                (0.0..=2.0).contains(&self.temperature),
                "Temperature must be 0–2."
            );
            ensure!(
                (1..=65536).contains(&self.max_tokens),
                "Token limit must be 1–65536."
            );
            c.temperature = self.temperature;
            c.max_tokens = self.max_tokens;
            c.cache_prompt = self.cache_prompt;
            c.disable_thinking = self.disable_thinking;
        }
        Ok(c)
    }
}

pub fn profile<'a>(node: &'a NodeConfig, name: &str) -> Result<&'a LlmConfig> {
    let c = if name == "default" {
        &node.llm
    } else {
        node.llm_profiles
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("Unknown provider profile."))?
    };
    c.validate_processing()?;
    ensure!(
        !c.external_processing() || node.llm.allow_external_processing,
        "External processing is disabled on this node."
    );
    Ok(c)
}

#[derive(Clone, Serialize)]
pub struct Observation {
    pub ok: bool,
    pub message: String,
    latency_ms: u64,
    output_tokens: Option<u64>,
    output_tps: Option<f64>,
    at: chrono::DateTime<chrono::Utc>,
}

// End-to-end throughput, including queueing and prompt prefill. Tiny
// responses are not a useful basis for extrapolating capacity.
fn output_rate(tokens: Option<u64>, elapsed: f64) -> Option<f64> {
    tokens
        .filter(|n| *n >= 16 && elapsed.is_finite() && elapsed > 0.0)
        .map(|n| n as f64 / elapsed)
}

impl Observation {
    fn record(start: std::time::Instant, result: &Result<String>, test: bool) -> Self {
        let (ok, message) = match result {
            Ok(raw)
                if test
                    && !serde_json::from_str::<serde_json::Value>(raw)
                        .is_ok_and(|v| v["ok"] == true) =>
            {
                (
                    false,
                    "Provider replied, but did not return the expected JSON.".into(),
                )
            }
            Ok(_) => (true, "Response received".into()),
            Err(e) => {
                // Never expose arbitrary provider output or CLI stderr to the console.
                let message = e
                    .downcast_ref::<LlamaError>()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| {
                        "CLI request failed. Check sign-in and node configuration.".into()
                    });
                (false, message)
            }
        };
        Self {
            ok,
            message,
            latency_ms: start.elapsed().as_millis() as u64,
            output_tokens: None,
            output_tps: None,
            at: chrono::Utc::now(),
        }
    }
}

#[derive(Serialize)]
pub struct Diagnostics {
    pub cooldown_secs: u64,
    pub last_request: Option<Observation>,
    pub last_test: Option<Observation>,
}

struct Active {
    last_request: Option<Observation>,
    last_test: Option<Observation>,
    client: Arc<LlmClient>,
    revision: Uuid,
    preferences: Preferences,
    external: bool,
    overridden: bool,
}

impl Active {
    fn new(revision: Uuid, name: &str, c: &LlmConfig, overridden: bool) -> Result<Self> {
        let client = match c.provider {
            LlmProvider::Llama => LlmClient::Llama(LlamaClient::new(c)),
            LlmProvider::Claude => {
                LlmClient::Claude(ClaudeClient::new(&c.claude_bin, &c.model, c.timeout_secs)?)
            }
        };
        Ok(Self {
            client: Arc::new(client),
            last_request: None,
            last_test: None,
            revision,
            preferences: Preferences::from_config(name, c),
            external: c.external_processing(),
            overridden,
        })
    }
}

pub struct Providers(RwLock<Active>, tokio::sync::Mutex<()>);

impl Providers {
    pub async fn load(node: &NodeConfig, pool: &Pool) -> Result<Self> {
        ensure!(
            !node.llm_profiles.contains_key("default"),
            "Profile name 'default' is reserved for [llm]"
        );
        let (revision, saved): (Uuid, Option<sqlx::types::Json<Preferences>>) =
            sqlx::query_as("SELECT revision, preferences FROM provider_settings WHERE singleton")
                .fetch_one(pool)
                .await?;
        let active = match saved {
            Some(sqlx::types::Json(p)) => match p.resolve(node) {
                Ok(c) => Active::new(revision, &p.profile, &c, true)?,
                Err(_) => {
                    tracing::warn!("Saved AI profile unavailable; using node defaults");
                    Active::new(revision, "default", &node.llm, false)?
                }
            },
            None => Active::new(revision, "default", &node.llm, false)?,
        };
        tracing::info!(backend = active.client.label(), "planner backend selected");
        Ok(Self(RwLock::new(active), tokio::sync::Mutex::new(())))
    }

    pub async fn chat(&self, system: &str, user: &str) -> Result<String> {
        self.chat_for_task(system, user, false).await
    }

    /// Check locality and take the client snapshot under the same lock. A
    /// simultaneous settings change must not redirect an advisory to the cloud.
    pub async fn chat_for_task(
        &self,
        system: &str,
        user: &str,
        local_only: bool,
    ) -> Result<String> {
        let client = {
            let active = self.0.read().await;
            ensure!(
                !local_only || !active.external,
                "Select a local loopback model in Settings → AI provider for advisory assessments."
            );
            active.client.clone()
        };
        let start = std::time::Instant::now();
        let skipped = client.cooldown() > 0;
        let result = client.chat(system, user).await;
        if !skipped {
            crate::monitoring::inference(start.elapsed(), result.is_ok(), false);
            let mut active = self.0.write().await;
            if Arc::ptr_eq(&active.client, &client) {
                active.last_request = Some(Observation::record(start, &result, false));
            }
        }
        result
    }

    pub async fn test(&self, revision: Uuid, consent: bool) -> Result<Observation, &'static str> {
        let _guard = self
            .1
            .try_lock()
            .map_err(|_| "Another inference test is running.")?;
        let client = {
            let active = self.0.read().await;
            if active.revision != revision {
                return Err("Settings changed. Reload before testing.");
            }
            if active.external && !consent {
                return Err("Confirm external processing before testing.");
            }
            active.client.clone()
        };
        let start = std::time::Instant::now();
        let mut tokens = None;
        let result = client.test().await.map(|(text, count)| {
            tokens = count;
            text
        });
        let elapsed = start.elapsed().as_secs_f64();
        let mut observation = Observation::record(start, &result, true);
        if observation.ok {
            observation.output_tokens = tokens;
            observation.output_tps = output_rate(tokens, elapsed);
        }
        crate::monitoring::inference(start.elapsed(), observation.ok, true);
        let mut active = self.0.write().await;
        if !Arc::ptr_eq(&active.client, &client) {
            return Err("Provider changed during test. Reload and retry.");
        }
        active.last_test = Some(observation.clone());
        Ok(observation)
    }

    pub async fn status(&self) -> (&'static str, bool, Diagnostics) {
        let active = self.0.read().await;
        (
            active.client.label(),
            active.external,
            Diagnostics {
                cooldown_secs: active.client.cooldown(),
                last_request: active.last_request.clone(),
                last_test: active.last_test.clone(),
            },
        )
    }

    pub async fn settings(&self) -> (Uuid, Preferences, bool, Option<Observation>) {
        let active = self.0.read().await;
        (
            active.revision,
            active.preferences.clone(),
            active.overridden,
            active.last_test.clone(),
        )
    }

    /// Compare and swap the revision to avoid silently overwriting another operator's edits.
    pub async fn save(
        &self,
        pool: &Pool,
        revision: Uuid,
        name: &str,
        c: &LlmConfig,
        overridden: bool,
    ) -> Result<bool> {
        let next = Active::new(Uuid::new_v4(), name, c, overridden)?;
        let mut tx = pool.begin().await?;
        let mut active = self.0.write().await;
        if active.revision != revision {
            return Ok(false);
        }
        let result = sqlx::query("UPDATE provider_settings SET revision = $1, preferences = $2 WHERE singleton AND revision = $3")
            .bind(next.revision).bind(overridden.then_some(sqlx::types::Json(&next.preferences))).bind(revision)
            .execute(&mut *tx).await?;
        if result.rows_affected() != 1 {
            return Ok(false);
        }
        db::audit_tx(
            &mut tx,
            "operator",
            None,
            None,
            None,
            "provider.settings",
            serde_json::json!({"profile":name,"external":next.external,"reset":!overridden}),
        )
        .await?;
        tx.commit().await?;
        *active = next;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_tasks_refuse_external_profiles_before_inference() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let config = LlmConfig {
            base_url: "https://provider.invalid".into(),
            allow_external_processing: true,
            ..Default::default()
        };
        let active = Active::new(Uuid::new_v4(), "external", &config, false).unwrap();
        let providers = Providers(RwLock::new(active), tokio::sync::Mutex::new(()));
        let err = providers
            .chat_for_task("system", "advisory", true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("local loopback"));
        assert!(providers.status().await.2.last_request.is_none());
    }

    #[test]
    fn only_report_rates_for_usable_samples() {
        assert_eq!(output_rate(Some(90), 10.0), Some(9.0));
        assert_eq!(output_rate(None, 10.0), None);
        assert_eq!(output_rate(Some(4), 1.0), None);
        assert_eq!(output_rate(Some(80), 0.0), None);
    }

    #[test]
    fn profiles_are_independent_and_credentials_are_not_preferences() {
        let node: NodeConfig = toml::from_str(
            r#"
            [llm]
            api_key = "test-only-value"
            [llm_profiles.other]
            base_url = "http://127.0.0.1:11434"
        "#,
        )
        .unwrap();
        let mut p = Preferences::from_config("default", &node.llm);
        assert!(p.resolve(&node).unwrap().api_key.is_some());
        let mut view = serde_json::to_value(&p).unwrap();
        assert!(!view.to_string().contains("test-only-value"));
        view["base_url"] = "http://127.0.0.1:9999".into();
        assert!(serde_json::from_value::<Preferences>(view).is_err());
        p.profile = "other".into();
        let other = p.resolve(&node).unwrap();
        assert!(other.api_key.is_none());
        assert_eq!(other.base_url, "http://127.0.0.1:11434");
        p.profile = "unknown".into();
        assert!(p.resolve(&node).is_err());
    }

    #[test]
    fn external_profile_needs_both_operator_permissions() {
        let mut node = NodeConfig::default();
        node.llm_profiles.insert(
            "hosted".to_owned(),
            LlmConfig {
                provider: LlmProvider::Claude,
                ..Default::default()
            },
        );
        assert!(profile(&node, "hosted").is_err());
        node.llm.allow_external_processing = true;
        assert!(profile(&node, "hosted").is_err());
        node.llm_profiles
            .get_mut("hosted")
            .unwrap()
            .allow_external_processing = true;
        assert!(profile(&node, "hosted").is_ok());
        node.llm.allow_external_processing = false;
        assert!(profile(&node, "hosted").is_err());
    }

    #[test]
    fn invalid_generation_preferences_are_rejected() {
        let n = NodeConfig::default();
        let p = Preferences::from_config("default", &n.llm);
        assert!(p.resolve(&n).is_ok());
        for change in [
            Preferences {
                model: "  ".into(),
                ..p.clone()
            },
            Preferences {
                model: "--flag".into(),
                ..p.clone()
            },
            Preferences {
                temperature: f32::NAN,
                ..p.clone()
            },
            Preferences {
                max_tokens: 0,
                ..p.clone()
            },
            Preferences {
                timeout_secs: 601,
                ..p
            },
        ] {
            assert!(change.resolve(&n).is_err());
        }
    }
}
