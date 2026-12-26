//! Shared AppState assembly used by `serve` and by CLI commands that drive
//! the planner (session start, reject → replan).

use crate::config::NodeConfig;
use crate::db::Pool;
use crate::state::{AppState, PlannerCtx, SilenceState};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub async fn build_state(config: &NodeConfig, pool: Pool) -> anyhow::Result<AppState> {
    let ca = crate::ca::Ca::load(&config.ca_dir)?;
    let planner = PlannerCtx::build(config, pool.clone()).await?;
    Ok(AppState {
        pool,
        config: Arc::new(config.clone()),
        ca: Arc::new(ca),
        planner,
        enroll_failures: Arc::new(Mutex::new(HashMap::new())),
        silence: Arc::new(SilenceState::default()),
        fleet_summary: Default::default(),
    })
}
