//! Blast-radius control: bounds how much of the fleet one change can reach.
//!
//! Every other gate in this system is per-command and per-host. The policy
//! engine decides whether *this* command may run on *that* host, and the mode
//! gate decides how aggressive an agent is allowed to be. Nothing bounded the
//! fleet-wide dimension: `targets: "all"` resolved to every active agent and
//! fanned out in a single pass, so one `install`-risk command reached the whole
//! estate at once — and the planner could propose the same.
//!
//! Two controls, opt-in via `[blast]` in node.toml so an existing config keeps
//! its current behaviour:
//!
//!  - [`BlastConfig::paused`] — stop all *change* work fleet-wide. Read-only
//!    asks and probes still run, so an operator can keep observing a fleet
//!    they have frozen.
//!  - [`BlastConfig::max_concurrent_change`] — cap change instructions in
//!    flight fleet-wide.
//!
//! The cap doubles as a canary. A fleet-wide ask still *enqueues* one
//! instruction per agent (they sit `pending`, which is inert), and the cap is
//! enforced where an instruction is actually **dispatched** — so with a cap of
//! 1 or 2 a fleet roll proceeds a few hosts at a time, in whatever order the
//! agents poll, instead of all at once. There is deliberately no separate
//! canary mechanism: two ways to express the same bound would only drift.

use crate::db::Pool;
use ainguard_common::contract::Risk;
use serde::Deserialize;

/// Instruction statuses that count as in flight for the concurrency cap.
///
/// Only `dispatched` — a change an agent is actually executing right now. The
/// queued statuses (`pending`, `approved`) must NOT count, and the distinction
/// is load-bearing rather than pedantic. A fleet-wide ask enqueues one
/// instruction per host, so counting `pending` would make the cap see the
/// entire fan-out the instant it was created and refuse every dispatch
/// thereafter: nothing would ever run, nothing would ever resolve, and the
/// count would never fall — a permanent deadlock of the very roll the cap
/// exists to stage. Counting only what is genuinely running is what lets a low
/// cap roll a fleet a few hosts at a time instead of freezing it.
///
/// `awaiting_approval` is likewise excluded — it is held, not running — which
/// keeps a stack of held changes from starving live work.
const IN_FLIGHT: &[&str] = &["dispatched"];

/// Risk values that can change a host. The complement — `read_only` and
/// `pkg_query` — is what stays permitted while the fleet is paused.
const CHANGE_RISKS: &[&str] = &["install", "restart", "reboot", "unknown"];

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct BlastConfig {
    /// Freeze all change work fleet-wide. Read-only work continues.
    pub paused: bool,
    /// Maximum change instructions in flight across the whole fleet.
    /// Defaults to one. Zero explicitly opts into unlimited concurrency.
    pub max_concurrent_change: i64,
}

impl Default for BlastConfig {
    fn default() -> Self {
        Self {
            paused: false,
            max_concurrent_change: 1,
        }
    }
}

impl BlastConfig {
    /// True when neither control is configured, so callers can skip the
    /// count query entirely on an explicitly unlimited node.
    pub fn unrestricted(&self) -> bool {
        !self.paused && self.max_concurrent_change <= 0
    }
}

/// True when this risk classification can change the host.
pub fn is_change(risk: Risk) -> bool {
    !matches!(risk, Risk::ReadOnly | Risk::PkgQuery)
}

/// Why a change was refused, in a form both the API error and the audit
/// detail can carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The operator has frozen the fleet.
    Paused,
    /// The fleet already has as many changes in flight as configured.
    AtCapacity { in_flight: i64, max: i64 },
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::Paused => "fleet_paused",
            Refusal::AtCapacity { .. } => "change_capacity",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Paused => write!(
                f,
                "the fleet is paused ([blast].paused); no change work will be dispatched \
                 until an operator resumes it"
            ),
            Refusal::AtCapacity { in_flight, max } => write!(
                f,
                "the fleet already has {in_flight} change instruction(s) in flight, \
                 at the configured limit of {max} ([blast].max_concurrent_change)"
            ),
        }
    }
}

/// Count change instructions currently in flight across the fleet.
pub async fn in_flight_change(pool: &Pool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM instructions
          WHERE status = ANY($1)
            AND effective_risk = ANY($2)",
    )
    .bind(IN_FLIGHT)
    .bind(CHANGE_RISKS)
    .fetch_one(pool)
    .await
}

/// The cap arithmetic, given an already-known in-flight count.
///
/// Pure and public so that a caller which has to read the count *itself* still
/// reaches the same verdict from the same code. The dispatch gate in
/// `api::checkin` is exactly that caller: it counts inside the transaction
/// holding the fleet-wide admission lock, because counting on a second pooled
/// connection would be the check-then-act race the lock exists to close. It
/// cannot call [`admit_change`], and a local copy of this decision is how one
/// bound quietly becomes two that drift — which is the failure this module's
/// own header warns about.
pub fn admit(cfg: &BlastConfig, in_flight: i64) -> Option<Refusal> {
    if cfg.paused {
        return Some(Refusal::Paused);
    }
    if cfg.max_concurrent_change <= 0 {
        return None;
    }
    if in_flight >= cfg.max_concurrent_change {
        return Some(Refusal::AtCapacity {
            in_flight,
            max: cfg.max_concurrent_change,
        });
    }
    None
}

/// Decide whether one more change may be admitted right now.
///
/// `Ok(None)` means admitted. Errors are deliberately non-fatal at the call
/// sites: a database blip must not silently become "unlimited change", but it
/// also must not wedge the fleet — callers log and refuse.
pub async fn admit_change(cfg: &BlastConfig, pool: &Pool) -> Result<Option<Refusal>, sqlx::Error> {
    // Both controls are answered without touching the database, so an
    // unlimited or paused node never spends the count query.
    if cfg.paused || cfg.max_concurrent_change <= 0 {
        return Ok(admit(cfg, 0));
    }
    let in_flight = in_flight_change(pool).await?;
    Ok(admit(cfg, in_flight))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_work_is_not_a_change() {
        assert!(!is_change(Risk::ReadOnly));
        assert!(!is_change(Risk::PkgQuery));
    }

    #[test]
    fn anything_that_touches_the_host_is_a_change() {
        for risk in [Risk::Install, Risk::Restart, Risk::Reboot, Risk::Unknown] {
            assert!(is_change(risk), "{risk:?} should count as a change");
        }
    }

    /// `Unknown` counts: it is the classification the mode gate treats as most
    /// dangerous, so it must not slip past the fleet bound.
    #[test]
    fn unknown_risk_is_treated_as_a_change() {
        assert!(is_change(Risk::Unknown));
    }

    #[test]
    fn the_cap_admits_below_the_limit_and_refuses_at_it() {
        let cfg = BlastConfig {
            paused: false,
            max_concurrent_change: 2,
        };
        assert!(admit(&cfg, 0).is_none());
        assert!(admit(&cfg, 1).is_none());
        assert_eq!(
            admit(&cfg, 2),
            Some(Refusal::AtCapacity {
                in_flight: 2,
                max: 2
            })
        );
        // Past the limit must stay refused, not wrap around.
        assert!(matches!(admit(&cfg, 3), Some(Refusal::AtCapacity { .. })));
    }

    /// The two controls answered without a count query must still answer
    /// correctly — this is the path `admit_change` short-circuits through.
    #[test]
    fn an_unlimited_or_paused_node_decides_without_a_count() {
        let unlimited = BlastConfig {
            paused: false,
            max_concurrent_change: 0,
        };
        assert!(admit(&unlimited, 0).is_none());
        assert!(admit(&unlimited, 1_000_000).is_none());
        // A pause refuses however much room there is.
        let paused = BlastConfig {
            paused: true,
            max_concurrent_change: 8,
        };
        assert_eq!(admit(&paused, 0), Some(Refusal::Paused));
    }

    #[test]
    fn an_unconfigured_node_limits_changes() {
        assert!(!BlastConfig::default().unrestricted());
        assert!(admit(&BlastConfig::default(), 1).is_some());
        let capped = BlastConfig {
            paused: false,
            max_concurrent_change: 4,
        };
        assert!(!capped.unrestricted());
        let paused = BlastConfig {
            paused: true,
            max_concurrent_change: 0,
        };
        assert!(!paused.unrestricted());
    }

    #[test]
    fn refusals_are_labelled_for_the_api_and_audit() {
        assert_eq!(Refusal::Paused.code(), "fleet_paused");
        assert_eq!(
            Refusal::AtCapacity {
                in_flight: 3,
                max: 3
            }
            .code(),
            "change_capacity"
        );
    }

    #[test]
    fn refusal_messages_name_the_setting() {
        assert!(Refusal::Paused.to_string().contains("[blast].paused"));
        assert!(
            Refusal::AtCapacity {
                in_flight: 3,
                max: 3
            }
            .to_string()
            .contains("[blast].max_concurrent_change")
        );
    }
}
