//! Wire protocol between agent and node. All bodies are JSON.

use crate::contract::Risk;
use crate::ids::{AgentId, InstructionId, SessionId};
use crate::policy::Mode;
use serde::{Deserialize, Serialize};

pub const ENROLL_PATH: &str = "/v1/enroll";
pub const CHECKIN_PATH: &str = "/v1/checkin";
pub const RESULTS_PATH: &str = "/v1/results";
pub const RENEW_PATH: &str = "/v1/renew";

// ------------------------------------------------------------ protocol version

/// Wire protocol version.
///
///  - **v0** — a build predating this field. The field is absent, which is
///    indistinguishable over the wire from a deliberate 0, and both mean
///    "this agent is older than versioning".
///  - **v1** — reserved; never shipped.
///  - **v2** — carries [`PROTOCOL_VERSION`] itself, and `cert_not_after` on
///    enroll and renew so the agent can renew from the real expiry instead of
///    a lifetime constant duplicated on both sides.
///
/// Bump this for any change that would break an agent built against an
/// earlier version. Additive optional fields (`#[serde(default)]`) do not
/// require a bump.
pub const PROTOCOL_VERSION: u32 = 2;

/// The oldest version the node still serves.
///
/// An agent below this is refused at enroll and checkin with an error naming
/// the version it sent and the version required — the point of versioning is
/// that a stale agent gets an actionable message rather than a bare serde
/// `missing field '...'` from some deeper payload.
pub const MIN_SUPPORTED_PROTOCOL_VERSION: u32 = 2;

/// The version implied by an absent `protocol_version` field.
pub const LEGACY_PROTOCOL_VERSION: u32 = 0;

/// True when the node can serve an agent reporting `version`.
pub fn protocol_supported(version: u32) -> bool {
    version >= MIN_SUPPORTED_PROTOCOL_VERSION
}

/// The rejection message for an agent the node is too new to serve. Kept here
/// so every rejection path words it identically.
pub fn unsupported_protocol_message(version: u32) -> String {
    format!(
        "this node requires agent protocol v{MIN_SUPPORTED_PROTOCOL_VERSION} or newer; \
         the agent reported v{version}. Upgrade the agent package on this host.",
    )
}

// ---------------------------------------------------------------- enrollment

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// One-time binding key issued by the operator (`ainguard_...`).
    pub binding_key: String,
    /// PKCS#10 CSR (PEM) for the agent's freshly generated keypair.
    pub csr_pem: String,
    pub hostname: String,
    pub agent_version: String,
    /// Basic OS type, reported by the agent itself at pairing time (`
    /// std::env::consts::OS` — `windows`, `linux`, `macos`, ...). The node
    /// persists this as ground truth so the planner can target commands at
    /// the real OS instead of assuming a Linux host. Pre-v2 agents omit it;
    /// `CheckinRequest` backfills it on their first new-protocol checkin.
    #[serde(default)]
    pub os: String,
    /// Absent on a build predating versioning; see [`LEGACY_PROTOCOL_VERSION`].
    #[serde(default)]
    pub protocol_version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub agent_id: AgentId,
    pub agent_cert_pem: String,
    pub ca_cert_pem: String,
    pub mode: Mode,
    pub poll_interval_secs: u64,
    /// When the certificate just issued expires.
    ///
    /// The agent schedules renewal from this rather than assuming the node's
    /// lifetime constant — the two were independently hardcoded (300 days of
    /// assumed renewal against a 365-day validity), so shortening the validity
    /// on the node would have left every agent renewing after it had expired.
    /// `None` when the node is older than this field; the agent then falls
    /// back to its legacy age heuristic.
    #[serde(default)]
    pub cert_not_after: Option<chrono::DateTime<chrono::Utc>>,
}

// ------------------------------------------------------------------ check-in

/// Optional, read-only snapshot for operators. Never merged into planner context.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemProfile {
    pub os_version: Option<String>,
    pub architecture: String,
    pub processor: Option<String>,
    pub logical_cpus: Option<u32>,
    pub memory_bytes: Option<u64>,
    pub available_memory_bytes: Option<u64>,
    pub storage_bytes: Option<u64>,
    pub free_storage_bytes: Option<u64>,
    pub reboot_hint: Option<bool>,
}

impl SystemProfile {
    pub fn valid(&self) -> bool {
        let safe_text = |s: &str| s.len() <= 256 && !s.chars().any(char::is_control);
        let capacity = |available: Option<u64>, total: Option<u64>| {
            total.is_none_or(|n| n > 0) && available.is_none_or(|n| total.is_some_and(|t| n <= t))
        };
        safe_text(&self.architecture)
            && !self.architecture.is_empty()
            && self.os_version.as_deref().is_none_or(safe_text)
            && self.processor.as_deref().is_none_or(safe_text)
            && self.logical_cpus != Some(0)
            && capacity(self.available_memory_bytes, self.memory_bytes)
            && capacity(self.free_storage_bytes, self.storage_bytes)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckinRequest {
    /// Receipt for a fresh, locally enabled software snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refreshed: Option<uuid::Uuid>,
    /// None opts out; Unchanged preserves the last separately measured snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software: Option<crate::software::Report>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_profile: Option<SystemProfile>,
    pub hostname: String,
    /// /proc/sys/kernel/random/boot_id — changes across reboots.
    pub boot_id: String,
    pub uptime_secs: u64,
    /// Elapsed time in the running agent, distinct from host uptime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_uptime_secs: Option<u64>,
    pub agent_version: String,
    /// The agent's OS type, the same value it reported at enrollment. Sent on
    /// every checkin so the node can backfill `agents.os` for agents that
    /// enrolled before the column existed; the node keeps the stored value
    /// when it is already non-empty.
    #[serde(default)]
    pub os: String,
    /// Local policy probes, absent on legacy agents. The node can use these
    /// before a planner session has ever populated the context frame.
    #[serde(default)]
    pub pkg_manager: Option<String>,
    #[serde(default)]
    pub container: Option<bool>,
    /// Absent on a build predating versioning; see [`LEGACY_PROTOCOL_VERSION`].
    #[serde(default)]
    pub protocol_version: u32,
}

/// Everything the node can tell a checking-in agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CheckinResponse {
    Instruction(InstructionPayload),
    Idle(IdlePayload),
    SessionComplete(SessionCompletePayload),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstructionPayload {
    pub instruction_id: InstructionId,
    pub idempotency_key: uuid::Uuid,
    pub command: String,
    pub timeout_secs: u64,
    pub risk: Risk,
    /// Common response fields.
    #[serde(flatten)]
    pub common: CheckinCommon,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdlePayload {
    pub poll_after_secs: u64,
    pub reason: IdleReason,
    #[serde(flatten)]
    pub common: CheckinCommon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdleReason {
    NoWork,
    Planning,
    AwaitingApproval,
    Secure,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionCompletePayload {
    pub session_id: SessionId,
    pub summary: String,
    pub poll_after_secs: u64,
    #[serde(flatten)]
    pub common: CheckinCommon,
}

/// Fields present in every checkin response so the agent can resync.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckinCommon {
    /// Coalesced inventory request. Never changes local collection permissions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<uuid::Uuid>,
    /// The agent's current enforcement mode as stored on the node.
    pub mode: Mode,
    /// Hash of the node's policy ruleset; agent warns on skew.
    pub policy_hash: String,
    /// Node wall-clock, for clock-skew diagnostics.
    pub server_time: chrono::DateTime<chrono::Utc>,
}

// ------------------------------------------------------------------- results

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultSubmission {
    pub instruction_id: InstructionId,
    pub idempotency_key: uuid::Uuid,
    /// None when the command timed out or was killed.
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub duration_ms: u64,
    /// True when the agent reported the result *before* initiating a reboot.
    pub reboot_initiated: bool,
    /// Boot id at execution time.
    pub agent_boot_id: String,
    /// Set when the agent-side policy engine refused to run the command.
    pub policy_rejected: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultAck {
    pub ack: bool,
    /// True when this result was already recorded (stop retrying).
    pub duplicate: bool,
    /// True when the agent should check in again immediately (burst chaining).
    pub burst: bool,
}

// --------------------------------------------------------------------- renew

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenewRequest {
    pub csr_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenewResponse {
    pub agent_cert_pem: String,
    pub ca_cert_pem: String,
    /// The renewed certificate's expiry — see [`EnrollResponse::cert_not_after`].
    #[serde(default)]
    pub cert_not_after: Option<chrono::DateTime<chrono::Utc>>,
}

// ------------------------------------------------------------------- errors

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub error: String,
    pub message: String,
}

impl ErrorEnvelope {
    pub fn new(error: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            error: error.into(),
            message: message.into(),
        }
    }
}
