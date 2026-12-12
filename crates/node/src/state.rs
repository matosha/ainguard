//! Shared application state for handlers and background tasks.

use crate::ca::Ca;
use crate::config::{LlmProvider, NodeConfig};
use crate::db::Pool;
use crate::planner::backend::LlmClient;
use crate::planner::claude::ClaudeClient;
use crate::planner::llama::LlamaClient;
use ainguard_common::policy::PolicyEngine;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use uuid::Uuid;

/// Everything the planner needs — also buildable from the CLI without a CA.
#[derive(Clone)]
pub struct PlannerCtx {
    pub pool: Pool,
    pub config: Arc<NodeConfig>,
    pub policy: Arc<PolicyEngine>,
    pub llm: Arc<LlmClient>,
    pub system_prompt_template: Arc<String>,
    pub correction_prompt_template: Arc<String>,
    pub ask_prompt_template: Arc<String>,
    pub probe_prompt_template: Arc<String>,
}

impl PlannerCtx {
    pub fn build(config: &NodeConfig, pool: Pool) -> anyhow::Result<Self> {
        config.llm.validate_processing()?;
        let policy = match &config.policy_path {
            Some(p) => PolicyEngine::from_toml_str(
                &std::fs::read_to_string(p)
                    .map_err(|e| anyhow::anyhow!("reading policy {}: {e}", p.display()))?,
            )?,
            None => PolicyEngine::from_default()?,
        };
        let llm = match config.llm.provider {
            LlmProvider::Llama => LlmClient::Llama(LlamaClient::new(&config.llm)),
            LlmProvider::Claude => LlmClient::Claude(ClaudeClient::new(
                &config.llm.claude_bin,
                &config.llm.model,
                config.llm.timeout_secs,
            )?),
        };
        tracing::info!(backend = llm.label(), "planner backend selected");
        Ok(Self {
            pool,
            config: Arc::new(config.clone()),
            policy: Arc::new(policy),
            llm: Arc::new(llm),
            system_prompt_template: Arc::new(
                config.load_prompt("system.md", crate::prompts::SYSTEM),
            ),
            correction_prompt_template: Arc::new(
                config.load_prompt("correction.md", crate::prompts::CORRECTION),
            ),
            ask_prompt_template: Arc::new(config.load_prompt("ask.md", crate::prompts::ASK)),
            probe_prompt_template: Arc::new(config.load_prompt("probe.md", crate::prompts::PROBE)),
        })
    }
}

#[derive(Clone)]
pub struct AppState {
    pub pool: Pool,
    pub config: Arc<NodeConfig>,
    pub ca: Arc<Ca>,
    pub planner: PlannerCtx,
    /// Per-IP enrollment failure limiter (in-memory is fine: the worst case
    /// on restart is the budget resets).
    pub enroll_failures: Arc<Mutex<HashMap<IpAddr, (u32, Instant)>>>,
    /// Which agents the silence task currently considers silent.
    pub silence: Arc<SilenceState>,
}

/// The set of agents currently flagged silent, plus its size for the metric.
///
/// Silence is a *transition*, not a fact you can re-derive on every read: the
/// audit row is written the moment an agent crosses the line and never again
/// while it stays there, so the node has to remember which side of the line
/// each agent is on between sweeps. In-memory is deliberate — after a restart
/// the node re-announces the currently-silent agents once, which is what an
/// operator wants from a node that just came back up.
#[derive(Default)]
pub struct SilenceState {
    silent: Mutex<std::collections::HashSet<Uuid>>,
    /// Mirror of `silent.len()`, readable without taking the lock so the
    /// /metrics handler can never be blocked behind a slow sweep.
    count: std::sync::atomic::AtomicI64,
}

impl SilenceState {
    /// Feed one sweep's verdict into the state machine. Returns the agents
    /// that just crossed into silence and those that just recovered — the
    /// only two moments that are worth an audit row.
    pub fn reconcile(
        &self,
        now_silent: &std::collections::HashSet<Uuid>,
    ) -> (Vec<Uuid>, Vec<Uuid>) {
        let mut current = self.silent.lock().unwrap();
        let entered = now_silent.difference(&current).copied().collect();
        let recovered = current.difference(now_silent).copied().collect();
        *current = now_silent.clone();
        self.count
            .store(current.len() as i64, std::sync::atomic::Ordering::Relaxed);
        (entered, recovered)
    }

    /// Agents flagged silent as of the last sweep.
    pub fn count(&self) -> i64 {
        self.count.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl AppState {
    /// Fixed-window limiter: max 10 enrollment failures per IP per 10 min.
    pub fn enroll_allowed(&self, ip: IpAddr) -> bool {
        let mut map = self.enroll_failures.lock().unwrap();
        let entry = map.entry(ip).or_insert((0, Instant::now()));
        if entry.1.elapsed().as_secs() > 600 {
            *entry = (0, Instant::now());
        }
        entry.0 < 10
    }

    pub fn enroll_failed(&self, ip: IpAddr) {
        let mut map = self.enroll_failures.lock().unwrap();
        let entry = map.entry(ip).or_insert((0, Instant::now()));
        if entry.1.elapsed().as_secs() > 600 {
            *entry = (0, Instant::now());
        }
        entry.0 += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::SilenceState;
    use std::collections::HashSet;
    use uuid::Uuid;

    fn set(ids: &[Uuid]) -> HashSet<Uuid> {
        ids.iter().copied().collect()
    }

    /// The audit log must see each crossing exactly once — a daily-scraped
    /// fleet of hundreds of agents would drown the record otherwise.
    #[test]
    fn silence_transitions_are_reported_once() {
        let state = SilenceState::default();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();

        let (entered, recovered) = state.reconcile(&set(&[a]));
        assert_eq!(entered, vec![a]);
        assert!(recovered.is_empty());
        assert_eq!(state.count(), 1);

        // Same verdict again: nothing to announce.
        let (entered, recovered) = state.reconcile(&set(&[a]));
        assert!(entered.is_empty(), "a second sweep must not re-audit");
        assert!(recovered.is_empty());
        assert_eq!(state.count(), 1);

        // b goes silent while a comes back.
        let (entered, recovered) = state.reconcile(&set(&[b]));
        assert_eq!(entered, vec![b]);
        assert_eq!(recovered, vec![a]);
        assert_eq!(state.count(), 1);

        let (entered, recovered) = state.reconcile(&set(&[]));
        assert!(entered.is_empty());
        assert_eq!(recovered, vec![b]);
        assert_eq!(state.count(), 0);
    }
}
