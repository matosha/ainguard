//! LLM translation of an operator ask: a natural-language question becomes
//! one shell command per distinct target system type.
//!
//! The ask is NOT fanned out verbatim. Instead, the operator's question is
//! pushed to the LLM once per distinct system type present in the target set
//! (os distro/version, package manager, init, container flag from each
//! agent's context frame), and the returned command is gated through the node
//! policy engine before being enqueued per agent. Agents of the same system
//! type share one translation; the LLM is never asked to emit a command for a
//! system it has no frame for.

use crate::state::PlannerCtx;
use ainguard_common::contract::{Risk, parse_llm_response};
use ainguard_common::policy::{Decision, Mode};
use ainguard_common::schema;
use anyhow::{anyhow, bail};
use serde::Serialize;
use std::process::Stdio;
use uuid::Uuid;

/// The system-type fingerprint an agent's context frame is reduced to. Two
/// agents share a translation iff these match.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct SystemType {
    /// The distribution, not its lineage — the field name predates the frame
    /// schema and has always held the distro. An Ubuntu 22.04 frame groups as
    /// `ubuntu`, never as `debian`: describing the target to the model as
    /// "os=debian 22.04" invites commands for the wrong release.
    pub platform: String,
    pub family: String,
    pub version: String,
    pub pkg_manager: String,
    pub init: String,
    pub container: bool,
}

impl SystemType {
    /// Reduce a context frame to a system-type fingerprint. Unknown fields
    /// become "unknown" so agents without a frame group together.
    ///
    /// The reduction deliberately agrees with `ainguard_common::schema`, the
    /// frame validator: a frame the validator rejects (or repairs a certain
    /// way) must not still drive grouping from its rejected content, or the
    /// ask path would translate for a system the node has already decided it
    /// cannot stand behind.
    pub fn from_frame(frame: &serde_json::Value) -> Self {
        let os = frame.get("os").and_then(|o| o.as_object());
        let family = os
            .and_then(os_identity)
            .unwrap_or_else(|| schema::UNKNOWN.to_string());
        // Each of these is stored (and so must be read) in the form
        // `schema::normalize` put it in: `version` trimmed, the two enum-ish
        // tokens lowercased and trimmed. Grouping by the raw spelling would
        // split one real system type into several — an extra LLM translation
        // each, and a "different system" that is not one.
        let version = os
            .and_then(|o| o.get("version"))
            .and_then(|v| v.as_str())
            .map(|v| v.trim().to_string())
            .unwrap_or_else(|| schema::UNKNOWN.to_string());
        let pkg_manager = frame
            .get("pkg_manager")
            .and_then(|v| v.as_str())
            .and_then(stated)
            .map(normalize_token)
            .unwrap_or_else(|| schema::UNKNOWN.to_string());
        let init = frame
            .get("init")
            .and_then(|v| v.as_str())
            .and_then(stated)
            .map(normalize_token)
            .unwrap_or_else(|| schema::UNKNOWN.to_string());
        let container = frame
            .get("container")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Self {
            platform: String::new(),
            family,
            version,
            pkg_manager,
            init,
            container,
        }
    }

    /// A short system description for the LLM prompt.
    pub fn describe(&self) -> String {
        format!(
            "platform={} os={} {} pkg_manager={} init={} container={}",
            self.platform, self.family, self.version, self.pkg_manager, self.init, self.container
        )
    }
}

/// The distribution an `os` object identifies, or `None` when the frame does
/// not actually say. Mirrors what `schema::normalize` would store:
///
///  - `os.distro` wins. It is the authoritative fact and `os.family` is
///    *derived* from it on write, so a frame carrying both has already had a
///    contradictory `family` overwritten. The token is lowercased and trimmed
///    exactly as `normalize` stores it, so `"Ubuntu "` and `"ubuntu"` group as
///    one system type rather than two — the same reason the validator
///    normalizes at all.
///  - With no usable `os.distro`, `os.family` is used only when it names a
///    *distribution* rather than a lineage — the `{"family": "ubuntu"}` shape
///    the schema promotes. `family: "debian"` is deliberately not used: it is
///    equally consistent with Debian, Ubuntu, Mint or Kali, and reading it as
///    the system identity is how an Ubuntu host came to be described to the
///    model as "debian 22.04" and handed the wrong release's commands.
///    `normalize` drops such a `family` for the same reason (it cannot be
///    checked without a distro), so grouping it would contradict the validator.
///  - An unrecognised `os.distro` (say `plan9`) is kept as stated. `normalize`
///    reports it as a violation but leaves it in the frame so the operator can
///    see what the model claimed, and grouping follows the frame.
fn os_identity(os: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    if let Some(distro) = os
        .get("distro")
        .and_then(serde_json::Value::as_str)
        .and_then(stated)
    {
        return Some(normalize_token(distro));
    }
    let family = os
        .get("family")
        .and_then(serde_json::Value::as_str)
        .and_then(stated)?;
    (schema::is_known_distro(family) && !schema::is_lineage(family))
        .then(|| normalize_token(family))
}

/// Mirror the schema's handling of the `unknown` sentinel: a fact stated as an
/// empty string or as `unknown` asserts nothing and is treated as absent.
fn stated(token: &str) -> Option<&str> {
    let t = token.trim();
    (!t.is_empty() && !t.eq_ignore_ascii_case(schema::UNKNOWN)).then_some(t)
}

/// The canonical form `schema::normalize` stores tokens in.
fn normalize_token(token: &str) -> String {
    token.trim().to_ascii_lowercase()
}

/// One translated command for one system type: the command itself plus the
/// LLM's risk classification (the node policy re-classifies before enqueue).
#[derive(Debug, Clone, Serialize)]
pub struct TranslatedCommand {
    pub system: SystemType,
    pub command: String,
    pub purpose: String,
    pub risk: Risk,
}

/// Result of translating an ask for one target set.
#[derive(Debug, Serialize)]
pub struct AskTranslation {
    /// Distinct system types the question was translated for.
    pub systems: Vec<SystemType>,
    /// The command chosen for each system type (deduped by system).
    pub commands: Vec<TranslatedCommand>,
    /// The system type each agent was assigned at translation time, in the
    /// order the caller passed the agents. The handler uses this to pick the
    /// translated command rather than re-deriving the type from a fresh frame
    /// read (the frame may change between the two reads on a busy agent).
    pub per_agent: Vec<(Uuid, SystemType)>,
}

/// Translate `question` for the given agents' system types with an explicit
/// prompt template — operator asks pass ask.md, the probe fan-out probe.md.
/// Grouping is by `SystemType` fingerprint; the LLM is called once per
/// distinct type. A system type with no context frame is grouped under
/// "unknown".
pub async fn translate_with_template(
    ctx: &PlannerCtx,
    prompt_template: &str,
    question: &str,
    agents: &[(Uuid, String)], // (agent_id, hostname)
    update_check: bool,
) -> anyhow::Result<AskTranslation> {
    if agents.is_empty() {
        bail!("no target agents");
    }

    // Load each agent's context frame → system type.
    let mut types: Vec<(Uuid, SystemType)> = Vec::with_capacity(agents.len());
    for (agent_id, _hostname) in agents {
        let (os, frame): (String, serde_json::Value) = sqlx::query_as(
            "SELECT a.os, COALESCE(c.frame, '{}'::jsonb) FROM agents a
             LEFT JOIN asset_context c ON c.agent_id = a.id WHERE a.id = $1",
        )
        .bind(agent_id)
        .fetch_one(&ctx.pool)
        .await?;
        let mut system = SystemType::from_frame(&frame);
        system.platform = normalize_token(&os);
        types.push((*agent_id, system));
    }

    // Group by system type, preserving first-seen order.
    let mut seen: Vec<SystemType> = Vec::new();
    let mut commands: Vec<TranslatedCommand> = Vec::new();
    for (_agent_id, st) in &types {
        if let Some(existing) = seen.iter().position(|s| s == st) {
            commands[existing].system = st.clone(); // keep the shared command
            continue;
        }
        seen.push(st.clone());
        let cmd = if update_check {
            update_translation(ctx, prompt_template, question, st).await
        } else {
            translate_one(ctx, prompt_template, question, st).await?
        };
        commands.push(TranslatedCommand {
            system: st.clone(),
            command: cmd.command,
            purpose: cmd.purpose,
            risk: cmd.risk,
        });
    }

    tracing::debug!(
        systems = ?seen,
        commands = ?commands.iter().map(|c| (&c.system, &c.command)).collect::<Vec<_>>(),
        "ask translation grouped"
    );

    Ok(AskTranslation {
        systems: seen,
        commands,
        per_agent: types,
    })
}

// Scheduled checks never accept arbitrary model-generated shell. Both the
// primary and the alternate are fixed package queries, still subject to policy.
const APT: &str = "apt list --upgradable";
const DNF: &str = "dnf list --updates";
const YUM: &str = "yum list updates";
const ZYPPER: &str = "zypper list-updates";
const APK: &str = "apk list --upgradable";
const PACMAN: &str = "pacman -Qu";
const WINGET: &str = "winget list --upgrade-available";
const DETECT: &str = "if command -v apt >/dev/null; then apt list --upgradable; elif command -v dnf >/dev/null; then dnf list --updates; elif command -v yum >/dev/null; then yum list updates; elif command -v zypper >/dev/null; then zypper list-updates; elif command -v apk >/dev/null; then apk list --upgradable; elif command -v pacman >/dev/null; then pacman -Qu; else echo 'No supported package manager' >&2; exit 1; fi";
const ALTERNATE: &str = "if command -v apt-get >/dev/null; then apt-get --simulate upgrade; elif command -v dnf >/dev/null; then dnf check-update || test $? -eq 100; elif command -v yum >/dev/null; then yum check-update || test $? -eq 100; elif command -v zypper >/dev/null; then zypper list-patches; elif command -v apk >/dev/null; then apk version -l '<'; else echo 'No alternate update source' >&2; exit 1; fi";

fn update_options(st: &SystemType) -> (&'static str, &'static str) {
    if st.platform == "windows" {
        return (WINGET, "winget ls --upgrade-available");
    }
    match st.pkg_manager.as_str() {
        "apt" | "apt-get" => (APT, "apt-get --simulate upgrade"),
        "dnf" => (DNF, "dnf check-update || test $? -eq 100"),
        "yum" => (YUM, "yum check-update || test $? -eq 100"),
        "zypper" => (ZYPPER, "zypper list-patches"),
        "apk" => (APK, "apk version -l '<'"),
        "pacman" => (PACMAN, "pacman -Qu --native"),
        _ => (DETECT, ALTERNATE),
    }
}

pub fn alternate_update_query(st: &SystemType, previous: &str) -> Option<&'static str> {
    let (first, second) = update_options(st);
    if previous == first {
        Some(second)
    } else if previous == second {
        Some(first)
    } else {
        None
    }
}

async fn update_translation(
    ctx: &PlannerCtx,
    template: &str,
    question: &str,
    st: &SystemType,
) -> TranslatedCommand {
    let (primary, alternate) = update_options(st);
    let prompt = format!(
        "{question} Select exactly one of these two literal update queries: {primary} OR {alternate}. Do not modify it."
    );
    let command = match translate_one(ctx, template, &prompt, st).await {
        Ok(c) if c.command == alternate => alternate,
        Ok(c) if c.command == primary => primary,
        _ => {
            tracing::warn!(system = %st.describe(), "no valid model selection; using standard update query");
            primary
        }
    };
    TranslatedCommand {
        system: st.clone(),
        command: command.into(),
        purpose: "Report available package updates without installing them".into(),
        risk: Risk::PkgQuery,
    }
}

/// Parse-check a translated command without running it.
///
/// The agent executes a command with `sh -c` (crates/agent/src/executor.rs), so
/// anything `sh -n` rejects dies on every target with a shell syntax error
/// instead of answering the question — the local model does occasionally emit
/// unbalanced parens. Checking here lets the retry loop ask again.
async fn shell_syntax_ok(command: &str) -> bool {
    tokio::process::Command::new("sh")
        .arg("-n")
        .arg("-c")
        .arg(command)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|s| s.success())
        // No `sh` on the node itself: don't block the ask on it.
        .unwrap_or(true)
}

/// One LLM call: translate `question` into a single shell command for `st`.
/// The local LLM occasionally emits a response that fails the output contract;
/// retry a couple of times (the prompt is stateless) before surfacing a 502.
async fn translate_one(
    ctx: &PlannerCtx,
    prompt_template: &str,
    question: &str,
    st: &SystemType,
) -> anyhow::Result<TranslatedCommand> {
    let system = prompt_template
        .replace("{{QUESTION}}", question)
        .replace("{{SYSTEM}}", &st.describe());
    let user = format!(
        "System: {}\nOperator question: {}\nTranslate this question into one shell command that answers it on this system.",
        st.describe(),
        question
    );

    const MAX_ATTEMPTS: usize = 3;
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 0..MAX_ATTEMPTS {
        let raw = match ctx.llm.chat(&system, &user).await {
            Ok(raw) => raw,
            Err(e) => {
                last_err = Some(anyhow!("llm ask translation failed: {e}"));
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                continue;
            }
        };
        let resp = match parse_llm_response(&raw) {
            Ok(resp) => resp,
            Err(e) => {
                tracing::warn!(
                    attempt,
                    error = %e,
                    "ask translation contract violation, retrying"
                );
                last_err = Some(anyhow!("llm ask translation contract violation: {e}"));
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                continue;
            }
        };

        if resp.done || resp.next_command.trim().is_empty() {
            last_err = Some(anyhow!("llm returned no command for the ask"));
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            continue;
        }

        if !shell_syntax_ok(&resp.next_command).await {
            tracing::warn!(
                attempt,
                command = %resp.next_command,
                "translated command is not valid shell, retrying"
            );
            last_err = Some(anyhow!(
                "llm returned a command that fails a shell syntax check"
            ));
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            continue;
        }

        return Ok(TranslatedCommand {
            system: st.clone(),
            command: resp.next_command,
            purpose: resp.purpose,
            risk: resp.risk,
        });
    }

    Err(last_err.unwrap_or_else(|| anyhow!("llm ask translation failed")))
}

/// Gate a translated command through the node policy engine for a specific
/// agent (its mode + context frame). Mirrors the planner's gate in
/// `planner::plan_next` so an ask command receives the same treatment as a
/// planner-proposed command.
pub fn gate_command(
    ctx: &PlannerCtx,
    command: &str,
    mode: Mode,
    frame: &serde_json::Value,
) -> Decision {
    let eval_ctx = ainguard_common::policy::EvalContext::from_frame(frame);
    ctx.policy.evaluate(command, mode, &eval_ctx)
}

/// Insert a translated, gated command as an instruction for one agent.
/// Returns the instruction id and seq. Mirrors `session::enqueue_instruction`
/// but sets llm_risk/effective_risk from the gate result and honors the gate's
/// status (`pending` when allowed, `awaiting_approval` when held).
// Same flat one-row INSERT as its mirror `session::enqueue_instruction`, and
// deliberately the same signature shape: a wrapper struct introduced here but
// not there would obscure that the two are the same statement.
#[allow(clippy::too_many_arguments)]
pub async fn enqueue_gated(
    pool: &crate::db::Pool,
    session_id: Uuid,
    agent_id: Uuid,
    command: &str,
    purpose: &str,
    status: &str,
    risk: Risk,
    timeout_secs: i32,
    ask_id: Option<Uuid>,
) -> Result<(Uuid, i32), sqlx::Error> {
    let seq: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM instructions WHERE session_id = $1",
    )
    .bind(session_id)
    .fetch_one(pool)
    .await?;

    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO instructions
            (id, session_id, agent_id, seq, phase, command, purpose, llm_risk, effective_risk,
             status, timeout_secs, ask_id)
         VALUES ($1,$2,$3,$4,'assess',$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(id)
    .bind(session_id)
    .bind(agent_id)
    .bind(seq)
    .bind(command)
    .bind(purpose)
    .bind(risk.as_str())
    .bind(risk.as_str())
    .bind(status)
    .bind(timeout_secs)
    .bind(ask_id)
    .execute(pool)
    .await?;

    Ok((id, seq))
}
#[cfg(test)]
mod tests {
    use super::{SystemType, alternate_update_query, shell_syntax_ok, update_options};

    #[tokio::test]
    async fn update_queries_are_distinct_and_pass_passive_policy() {
        use ainguard_common::contract::Risk;
        use ainguard_common::policy::{Decision, EvalContext, Mode, PolicyEngine};
        let policy = PolicyEngine::from_default().unwrap();
        for manager in [
            "apt", "dnf", "yum", "zypper", "apk", "pacman", "unknown", "winget",
        ] {
            let frame = serde_json::json!({"pkg_manager": manager});
            let mut system = SystemType::from_frame(&frame);
            if manager == "winget" {
                system.platform = "windows".into();
            }
            let (a, b) = update_options(&system);
            assert_ne!(a, b);
            assert_eq!(alternate_update_query(&system, a), Some(b));
            assert_eq!(alternate_update_query(&system, b), Some(a));
            assert_eq!(alternate_update_query(&system, "unrelated"), None);
            for cmd in [a, b] {
                assert!(shell_syntax_ok(cmd).await, "{cmd}");
                let result = policy.evaluate(cmd, Mode::Passive, &EvalContext::from_frame(&frame));
                assert!(
                    matches!(
                        result,
                        Decision::Allow {
                            risk: Risk::ReadOnly | Risk::PkgQuery
                        }
                    ),
                    "{cmd}: {result:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn accepts_a_valid_command() {
        assert!(shell_syntax_ok("dpkg -l | grep -i nginx").await);
        // Nested subshells are fine when the parens balance.
        assert!(shell_syntax_ok("(a && b) || (c && d)").await);
        // Parens inside a quoted string are literal, not syntax.
        assert!(shell_syntax_ok(r#"echo "no scanner (needrestart)""#).await);
    }

    /// The exact shape the model emitted for the processes probe: one closing
    /// paren too many. Both sh and bash reject it, and the agent runs `sh -c`.
    #[tokio::test]
    async fn rejects_unbalanced_parens() {
        assert!(
            !shell_syntax_ok(
                r#"systemctl list-units && (which needrestart && needrestart -b || (which checkrestart && checkrestart || echo "none"))) && echo done"#
            )
            .await
        );
    }

    #[tokio::test]
    async fn rejects_unterminated_quote() {
        assert!(!shell_syntax_ok(r#"echo "unterminated"#).await);
    }

    /// Ubuntu frames report family=debian; grouping by family would describe
    /// the target to the LLM as "debian 22.04" and invite the wrong commands.
    #[test]
    fn fingerprint_prefers_distro_over_family() {
        let frame = serde_json::json!({
            "os": {"distro": "ubuntu", "family": "debian", "version": "22.04"},
            "init": "systemd",
            "pkg_manager": "apt",
            "container": false,
        });
        let st = SystemType::from_frame(&frame);
        assert_eq!(st.family, "ubuntu");
        assert_eq!(
            st.describe(),
            "platform= os=ubuntu 22.04 pkg_manager=apt init=systemd container=false"
        );
    }

    /// A `family` that names a distribution is the promotion case: the schema
    /// moves it to `os.distro`, and grouping must land on the same answer.
    #[test]
    fn fingerprint_uses_a_distribution_named_family() {
        let frame = serde_json::json!({"os": {"family": "ubuntu", "version": "22.04"}});
        assert_eq!(SystemType::from_frame(&frame).family, "ubuntu");
    }

    /// A bare lineage is NOT an identity. `family: "debian"` fits Debian, Ubuntu,
    /// Mint and Kali equally; schema::normalize drops it for exactly that
    /// reason, so grouping it as "debian 12" would describe a host the node has
    /// already refused to stand behind — and invite the wrong release's
    /// commands. Both sides must say "unknown" here.
    #[test]
    fn fingerprint_does_not_group_by_a_bare_lineage() {
        let frame = serde_json::json!({"os": {"family": "debian", "version": "12"}});
        let st = SystemType::from_frame(&frame);
        assert_eq!(st.family, "unknown");
        // The version is still read: it is not derived and asserts nothing
        // false on its own.
        assert_eq!(st.version, "12");
    }

    /// The schema stores tokens lowercased and trimmed; grouping by the raw
    /// string would split one real system type into several and pay for an
    /// extra LLM translation per spelling.
    #[test]
    fn fingerprint_matches_the_schema_token_form() {
        let noisy = SystemType::from_frame(&serde_json::json!({
            "os": {"distro": "  Ubuntu "},
            "pkg_manager": " APT ",
            "init": "systemd",
        }));
        let clean = SystemType::from_frame(&serde_json::json!({
            "os": {"distro": "ubuntu"},
            "pkg_manager": "apt",
            "init": "systemd",
        }));
        assert_eq!(noisy, clean);
    }

    /// `unknown` is the schema's sentinel for "not stated", not a distribution.
    #[test]
    fn fingerprint_treats_the_unknown_sentinel_as_absent() {
        let frame = serde_json::json!({"os": {"distro": "unknown", "version": "12"}});
        assert_eq!(SystemType::from_frame(&frame).family, "unknown");
    }

    #[test]
    fn fingerprint_empty_frame_is_unknown() {
        let st = SystemType::from_frame(&serde_json::json!({}));
        assert_eq!(st.family, "unknown");
        assert_eq!(st.version, "unknown");
        assert!(!st.container);
    }
}
