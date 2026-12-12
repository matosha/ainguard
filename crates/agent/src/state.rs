//! Runtime state persisted as JSON in `state.json` (mode 0600).
//!
//! The critical piece is the idempotency cache: the last
//! [`MAX_STORED_RESULTS`] (idempotency_key, result) pairs. When the node
//! redelivers an instruction (e.g. our result POST was lost after the node
//! dispatched, or the ack was lost in transit), we must NOT re-execute the
//! command — we re-post the stored result instead.

use ainguard_common::protocol::ResultSubmission;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use uuid::Uuid;

use crate::config::STATE_FILE;

pub const MAX_STORED_RESULTS: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredResult {
    pub idempotency_key: Uuid,
    pub submission: ResultSubmission,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentState {
    pub agent_id: Uuid,
    pub poll_interval_secs: u64,
    /// Node-reported policy hash from the most recent checkin.
    pub policy_hash: String,
    /// `not_after` of the client cert the node issued at enrollment (or at the
    /// last renewal) — protocol v2 only.
    ///
    /// Renewal is scheduled from this rather than from the node's validity
    /// constant, which used to be duplicated on both sides (300-day renewal
    /// against 365-day validity, neither number crossing the wire). `None`
    /// for a pre-v2 node, or for a state file written before this field
    /// existed; run.rs then falls back to the age heuristic.
    #[serde(default)]
    pub cert_not_after: Option<DateTime<Utc>>,
    /// Newest first; capped at [`MAX_STORED_RESULTS`].
    #[serde(default)]
    pub last_results: VecDeque<StoredResult>,
    #[serde(default)]
    pub last_checkin_at: Option<DateTime<Utc>>,
}

impl AgentState {
    pub fn new(agent_id: Uuid, poll_interval_secs: u64, policy_hash: String) -> Self {
        Self {
            agent_id,
            poll_interval_secs,
            policy_hash,
            cert_not_after: None,
            last_results: VecDeque::new(),
            last_checkin_at: None,
        }
    }

    /// `Ok(None)` when the file does not exist (first run after enrollment).
    pub fn load(dir: &Path) -> Result<Option<Self>> {
        let path = dir.join(STATE_FILE);
        match fs::read_to_string(&path) {
            Ok(text) => {
                let state = serde_json::from_str(&text)
                    .with_context(|| format!("parsing {}", path.display()))?;
                Ok(Some(state))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn load_or_new(
        dir: &Path,
        agent_id: Uuid,
        poll_interval_secs: u64,
        policy_hash: String,
    ) -> Result<Self> {
        Ok(
            Self::load(dir)?
                .unwrap_or_else(|| Self::new(agent_id, poll_interval_secs, policy_hash)),
        )
    }

    /// Atomic write: `state.json.tmp` then rename, so a crash mid-write can
    /// never leave a truncated state file.
    pub fn save(&self, dir: &Path) -> Result<()> {
        let path = dir.join(STATE_FILE);
        let tmp = dir.join("state.json.tmp");
        let text = serde_json::to_string_pretty(self).context("serializing state")?;
        fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
        #[cfg(unix)]
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, &path)
            .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
        Ok(())
    }

    pub fn find(&self, key: &Uuid) -> Option<&ResultSubmission> {
        self.last_results
            .iter()
            .find(|r| &r.idempotency_key == key)
            .map(|r| &r.submission)
    }

    /// Remember a result (newest first), replacing any stale entry with the
    /// same key, capped at [`MAX_STORED_RESULTS`].
    pub fn remember(&mut self, key: Uuid, submission: ResultSubmission) {
        self.last_results.retain(|r| r.idempotency_key != key);
        self.last_results.push_front(StoredResult {
            idempotency_key: key,
            submission,
        });
        self.last_results.truncate(MAX_STORED_RESULTS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ainguard_common::ids::InstructionId;

    fn tmpdir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ainguard-agent-state-{}", Uuid::new_v4()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn submission(key: Uuid) -> ResultSubmission {
        ResultSubmission {
            instruction_id: InstructionId::new(),
            idempotency_key: key,
            exit_code: Some(0),
            timed_out: false,
            stdout: "ok".into(),
            stderr: String::new(),
            truncated: false,
            duration_ms: 12,
            reboot_initiated: false,
            agent_boot_id: "boot-1".into(),
            policy_rejected: None,
        }
    }

    #[test]
    fn cache_is_capped_at_four_newest_first() {
        let mut s = AgentState::new(Uuid::new_v4(), 300, "hash".into());
        let keys: Vec<Uuid> = (0..6).map(|_| Uuid::new_v4()).collect();
        for k in &keys {
            s.remember(*k, submission(*k));
        }
        assert_eq!(s.last_results.len(), MAX_STORED_RESULTS);
        // The two oldest keys fell off the back.
        assert!(s.find(&keys[0]).is_none());
        assert!(s.find(&keys[1]).is_none());
        for k in &keys[2..] {
            assert!(s.find(k).is_some());
        }
        // Newest is at the front.
        assert_eq!(s.last_results[0].idempotency_key, keys[5]);
    }

    #[test]
    fn remember_dedupes_same_key() {
        let mut s = AgentState::new(Uuid::new_v4(), 300, "hash".into());
        let k = Uuid::new_v4();
        s.remember(k, submission(k));
        s.remember(Uuid::new_v4(), submission(Uuid::new_v4()));
        let mut newer = submission(k);
        newer.stdout = "second".into();
        s.remember(k, newer);
        assert_eq!(s.last_results.len(), 2);
        assert_eq!(s.find(&k).unwrap().stdout, "second");
        assert_eq!(s.last_results[0].idempotency_key, k);
    }

    #[test]
    fn save_load_roundtrip() {
        let dir = tmpdir();
        let mut s = AgentState::new(Uuid::new_v4(), 120, "abc".into());
        let k = Uuid::new_v4();
        s.remember(k, submission(k));
        s.last_checkin_at = Some(Utc::now());
        s.cert_not_after = Some(Utc::now() + chrono::Duration::days(365));
        s.save(&dir).unwrap();

        let loaded = AgentState::load(&dir).unwrap().unwrap();
        assert_eq!(loaded.agent_id, s.agent_id);
        assert_eq!(loaded.poll_interval_secs, 120);
        assert_eq!(loaded.last_results.len(), 1);
        assert_eq!(loaded.find(&k).unwrap().agent_boot_id, "boot-1");
        assert!(loaded.last_checkin_at.is_some());
        // The expiry drives renewal scheduling; losing it on a restart would
        // silently drop the agent back to the legacy age heuristic.
        assert_eq!(loaded.cert_not_after, s.cert_not_after);

        #[cfg(unix)]
        {
            let mode = fs::metadata(dir.join(STATE_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        fs::remove_dir_all(&dir).ok();
    }

    /// An agent upgrading into a build that renews from the real expiry keeps
    /// its old state.json: the field is absent, so it must default rather
    /// than fail the parse and take the whole agent down.
    #[test]
    fn loads_state_predating_cert_not_after() {
        let dir = tmpdir();
        let legacy = serde_json::json!({
            "agent_id": Uuid::new_v4(),
            "poll_interval_secs": 300,
            "policy_hash": "abc",
        });
        fs::write(dir.join(STATE_FILE), legacy.to_string()).unwrap();

        let loaded = AgentState::load(&dir).unwrap().unwrap();
        assert_eq!(loaded.poll_interval_secs, 300);
        assert!(loaded.cert_not_after.is_none());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_missing_is_none() {
        let dir = tmpdir();
        assert!(AgentState::load(&dir).unwrap().is_none());
        fs::remove_dir_all(&dir).ok();
    }
}
