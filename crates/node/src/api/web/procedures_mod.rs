//! Standard Procedures: user-defined recurring work the node fires on a cron
//! schedule, plus one-shot "run now" runs from the console.
//!
//! A procedure stores a natural-language `question` — the same kind of input
//! an operator types into the ask bar — and on each cron hit (and on manual
//! runs) it is fanned out through the exact same pipeline as a console ask:
//! LLM translation per system type, policy gating, per-agent enqueue, audit.
//! Runs therefore appear in the Asks tab and write normal instruction rows,
//! so the history and approval surface works for them with no extra code.
//!
//! Kinds:
//!  - `patch`   — routine update work ("check for pending OS updates …").
//!  - `security` — vulnerability checks; the console offers a CVE/GHSA field
//!    that turns into a "is this host affected by X" question.
//!  - `custom`  — anything else the operator wants monitored on a schedule.
//!
//! The cron matcher is a small self-contained five-field parser (minute hour
//! day month weekday) rather than a dependency: procedures are one minute
//! granularity, and anything beyond that is schedule theatre.

use super::*;
use chrono::{Datelike, Timelike};

#[derive(FromRow, Serialize, Deserialize, Clone)]
pub struct Procedure {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    pub description: Option<String>,
    pub question: String,
    pub cron_expr: String,
    pub enabled: bool,
    pub agent_ids: Option<Vec<Uuid>>,
    pub update_check: bool,
    pub last_run_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

const KINDS: [&str; 3] = ["patch", "security", "custom"];

// ───────────────────────────────────────── a minimal five-field cron matcher

/// One parsed field. `star` is true only when the source was a bare
/// `*`/`?` — the day-or-weekday Vixie rule keys off exactly that distinction
/// (`*/2` in day-of-month is "restricted" in standard cron).
struct CronField {
    star: bool,
    /// Every value in the domain this field matches, sorted.
    values: Vec<u32>,
}

struct Cron {
    minute: CronField,
    hour: CronField,
    dom: CronField,
    month: CronField,
    dow: CronField,
}

/// Parse one field into its matching value set. Syntax: `*`, `?`, `a`, `a-b`,
/// `*/n`, `a/n` (start at a, step n to the max), `a-b/n`, comma lists.
fn parse_cron_field(spec: &str, min: u32, max: u32) -> Result<CronField, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("empty field".into());
    }
    if spec == "*" || spec == "?" {
        return Ok(CronField {
            star: true,
            values: (min..=max).collect(),
        });
    }
    let mut values: Vec<u32> = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        let (base, step) = match part.split_once('/') {
            Some((b, s)) => {
                let step: u32 = s
                    .trim()
                    .parse()
                    .map_err(|_| format!("bad step in {part:?}"))?;
                if step == 0 {
                    return Err(format!("step must be >= 1 in {part:?}"));
                }
                (b, step)
            }
            None => (part, 1),
        };
        let (lo, hi) = if base == "*" {
            (min, max)
        } else if let Some((a, b)) = base.split_once('-') {
            let a: u32 = a
                .trim()
                .parse()
                .map_err(|_| format!("bad range in {part:?}"))?;
            let b: u32 = b
                .trim()
                .parse()
                .map_err(|_| format!("bad range in {part:?}"))?;
            if a > b {
                return Err(format!("inverted range in {part:?}"));
            }
            (a, b)
        } else {
            let a: u32 = base.parse().map_err(|_| format!("bad value in {part:?}"))?;
            // `a/n` (a single start with a step) means "from a to the max,
            // every n" — the standard cron reading of `5/15`.
            if step > 1 { (a, max) } else { (a, a) }
        };
        if lo < min || hi > max {
            return Err(format!("value out of range {min}..={max} in {part:?}"));
        }
        values.extend((lo..=hi).step_by(step as usize));
    }
    values.sort_unstable();
    values.dedup();
    Ok(CronField {
        star: false,
        values,
    })
}

/// Parse a standard five-field cron expression. Weekday accepts 0-7 with both
/// 0 and 7 meaning Sunday; `?` is accepted as `*` (Quartz habit).
fn parse_cron(expr: &str) -> Result<Cron, String> {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(format!(
            "expected 5 fields, got {} in {expr:?}",
            fields.len()
        ));
    }
    let minute = parse_cron_field(fields[0], 0, 59)?;
    let hour = parse_cron_field(fields[1], 0, 23)?;
    let dom = parse_cron_field(fields[2], 1, 31)?;
    let month = parse_cron_field(fields[3], 1, 12)?;
    let mut dow = parse_cron_field(fields[4], 0, 7)?;
    // Collapsing 7 → 0 up front keeps the matcher free of day-7 special
    // cases: chrono's weekday is 0-6, Sunday = 0.
    if dow.values.contains(&7) {
        dow.values.retain(|v| *v != 7);
        if !dow.values.contains(&0) {
            dow.values.insert(0, 0);
            dow.values.sort_unstable();
        }
    }
    Ok(Cron {
        minute,
        hour,
        dom,
        month,
        dow,
    })
}

impl Cron {
    fn matches(&self, t: DateTime<Utc>) -> bool {
        if !self.minute.values.contains(&t.minute())
            || !self.hour.values.contains(&t.hour())
            || !self.month.values.contains(&t.month())
        {
            return false;
        }
        // Vixie day rule: with both day-of-month and weekday restricted the
        // match is their OR; with one restricted, the other is the match.
        let dom_ok = self.dom.values.contains(&t.day());
        let dow_ok = self
            .dow
            .values
            .contains(&t.weekday().num_days_from_sunday());
        match (self.dom.star, self.dow.star) {
            (true, true) => true,
            (true, false) => dow_ok,
            (false, true) => dom_ok,
            (false, false) => dom_ok || dow_ok,
        }
    }
}

// ────────────────────────────────────────────────────────── shared run logic

/// Fan one procedure out to its active targets through the normal ask
/// pipeline, then stamp `last_run_at`. Shared by the cron pass and the
/// manual run-now endpoint so both write identical records.
async fn fire_procedure(
    state: &AppState,
    p: &Procedure,
    scheduled: bool,
) -> Result<axum::Json<AskResponse>, ApiError> {
    // Do not build a backlog of hourly update checks while a host is offline.
    // Explicit Run now remains independent of this scheduler-only guard.
    let targets: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT a.id, a.hostname FROM agents a
         WHERE a.status = 'active' AND a.mode <> 'monitor' AND ($1::uuid[] IS NULL OR a.id = ANY($1))
           AND (NOT $2 OR NOT EXISTS (
             SELECT 1 FROM instructions i JOIN asks q ON q.id = i.ask_id
             WHERE i.agent_id = a.id AND q.update_check
               AND i.status IN ('pending','approved','dispatched','awaiting_approval')
           )) ORDER BY a.hostname LIMIT 101",
    )
    .bind(&p.agent_ids)
    .bind(scheduled && p.update_check)
    .fetch_all(&state.pool)
    .await?;
    super::check_scope(targets.len())?;
    if targets.is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "no_active_agents",
            "no eligible active agents for this schedule",
        ));
    }
    let resp = fan_out_ask(
        state,
        &p.question,
        TaskMode::ask(p.update_check),
        if scheduled { "scheduler" } else { "operator" },
        if p.agent_ids.is_some() {
            "selected"
        } else {
            "all"
        },
        targets,
        300,
    )
    .await?;
    sqlx::query("UPDATE procedures SET last_run_at = now() WHERE id = $1")
        .bind(p.id)
        .execute(&state.pool)
        .await?;
    Ok(resp)
}

/// Cron scheduler entry point (called by `session::spawn_procedure_scheduler`
/// on a 15 s tick). Fires every enabled procedure whose expression matches
/// this minute and which has not already fired in it — the `last_run_at`
/// bound on the current minute is what keeps the 15 s tick from firing four
/// times per minute. Errors are logged and retried on the next tick of the
/// same minute, then abandoned with the minute: a flaky LLM must not turn a
/// once-a-day patch check into a every-eighteen-seconds hammer.
pub async fn run_due_procedures(state: &AppState) {
    let rows: Vec<Procedure> =
        match sqlx::query_as("SELECT * FROM procedures WHERE enabled = TRUE ORDER BY name")
            .fetch_all(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "procedures pass: list failed");
                return;
            }
        };
    if rows.is_empty() {
        return;
    }

    let now = Utc::now();
    // The minute this tick belongs to. A procedure that already fired any
    // time in this minute (last_run_at >= its start) is done for it.
    let this_minute_start = match now.with_second(0).and_then(|t| t.with_nanosecond(0)) {
        Some(t) => t,
        None => return,
    };

    for p in rows {
        let cron = match parse_cron(&p.cron_expr) {
            Ok(c) => c,
            // A bad expression quarantines one procedure, never the pass.
            Err(e) => {
                tracing::warn!(proc = %p.name, cron = %p.cron_expr, error = %e,
                    "procedure has an invalid cron expression; skipped");
                continue;
            }
        };
        if !cron.matches(now) {
            continue;
        }
        if p.last_run_at.is_some_and(|last| last >= this_minute_start) {
            continue;
        }
        tracing::info!(proc = %p.name, question = %p.question, "procedure firing");
        if let Err(e) = fire_procedure(state, &p, true).await {
            tracing::warn!(proc = %p.name, error = ?e, "procedure run failed");
        }
    }
}

// ───────────────────────────────────────────────────────────────── the routes

/// GET /api/procedures — every procedure, new operators see the whole board.
pub async fn list_procedures(
    State(state): State<AppState>,
) -> Result<axum::Json<Vec<Procedure>>, ApiError> {
    let rows: Vec<Procedure> = sqlx::query_as("SELECT * FROM procedures ORDER BY name")
        .fetch_all(&state.pool)
        .await?;
    Ok(axum::Json(rows))
}

/// GET /api/procedures/{id}
pub async fn get_procedure(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<axum::Json<Procedure>, ApiError> {
    let row: Option<Procedure> = sqlx::query_as("SELECT * FROM procedures WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?;
    row.map(axum::Json).ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "no_such_procedure",
            "no procedure with that id",
        )
    })
}

#[derive(Deserialize)]
pub struct ProcedureIn {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub description: Option<String>,
    pub question: String,
    pub cron_expr: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    pub targets: Option<AskTargets>,
    #[serde(default)]
    pub update_check: bool,
}

/// What both create and update must satisfy. Cron is validated against the
/// same parser the scheduler uses, so the operator can never save a schedule
/// the node would quarantine.
fn validate_procedure_input(
    name: &str,
    kind: &str,
    question: &str,
    cron: &str,
) -> Result<(), ApiError> {
    if name.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "empty_name",
            "procedure name must not be empty",
        ));
    }
    if !KINDS.contains(&kind) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_kind",
            format!("kind must be one of {}", KINDS.join(", ")),
        ));
    }
    if question.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "empty_question",
            "procedure question must not be empty",
        ));
    }
    if question.len() > 4096 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "question_too_long",
            "question exceeds 4096 characters",
        ));
    }
    if let Err(e) = parse_cron(cron) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_cron",
            format!("invalid cron expression: {e}"),
        ));
    }
    Ok(())
}

// Resolve names once at save time; never retarget a replacement host by name.
async fn scope(
    state: &AppState,
    targets: Option<AskTargets>,
) -> Result<Option<Vec<Uuid>>, ApiError> {
    match targets {
        Some(AskTargets::All(s)) if s == "all" => Ok(None),
        other => {
            let (_, agents) = resolve_targets(state, other).await?;
            Ok(Some(agents.into_iter().map(|(id, _)| id).collect()))
        }
    }
}

/// POST /api/procedures
pub async fn create_procedure(
    State(state): State<AppState>,
    axum::Json(req): axum::Json<ProcedureIn>,
) -> Result<(StatusCode, axum::Json<Procedure>), ApiError> {
    validate_procedure_input(&req.name, &req.kind, &req.question, &req.cron_expr)?;
    let ids = scope(&state, req.targets).await?;
    let row: Procedure = sqlx::query_as(
        "INSERT INTO procedures (name, kind, description, question, cron_expr, enabled, agent_ids, update_check)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING *",
    )
    .bind(req.name.trim())
    .bind(&req.kind)
    .bind(&req.description)
    .bind(req.question.trim())
    .bind(req.cron_expr.trim())
    .bind(req.enabled.unwrap_or(false))
    .bind(ids)
    .bind(req.update_check)
    .fetch_one(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, axum::Json(row)))
}

/// Partial update: absent fields keep their stored value, so a console edit
/// that only flips "enabled" must not clobber the question.
#[derive(Deserialize)]
pub struct ProcedureUpdate {
    pub name: Option<String>,
    pub kind: Option<String>,
    /// `Some(null)` clears the description; absent leaves it alone.
    pub description: Option<Option<String>>,
    pub question: Option<String>,
    pub cron_expr: Option<String>,
    pub enabled: Option<bool>,
    pub targets: Option<AskTargets>,
    pub update_check: Option<bool>,
}

/// PUT /api/procedures/{id}
pub async fn update_procedure(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    axum::Json(req): axum::Json<ProcedureUpdate>,
) -> Result<axum::Json<Procedure>, ApiError> {
    let cur: Procedure = sqlx::query_as("SELECT * FROM procedures WHERE id = $1")
        .bind(id)
        .fetch_one(&state.pool)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "no_such_procedure",
                "no procedure with that id",
            )
        })?;

    let name = req.name.as_deref().unwrap_or(&cur.name);
    let kind = req.kind.as_deref().unwrap_or(&cur.kind);
    let question = req.question.as_deref().unwrap_or(&cur.question);
    let cron = req.cron_expr.as_deref().unwrap_or(&cur.cron_expr);
    validate_procedure_input(name, kind, question, cron)?;

    let description = match &req.description {
        Some(v) => v.clone(),
        None => cur.description,
    };
    let enabled = req.enabled.unwrap_or(cur.enabled);
    let ids = match req.targets {
        None => cur.agent_ids,
        targets => scope(&state, targets).await?,
    };

    let row: Procedure = sqlx::query_as(
        "UPDATE procedures
         SET name = $2, kind = $3, description = $4, question = $5,
             cron_expr = $6, enabled = $7, agent_ids = $8, update_check = $9, updated_at = now()
         WHERE id = $1
         RETURNING *",
    )
    .bind(id)
    .bind(name.trim())
    .bind(kind)
    .bind(&description)
    .bind(question.trim())
    .bind(cron.trim())
    .bind(enabled)
    .bind(ids)
    .bind(req.update_check.unwrap_or(cur.update_check))
    .fetch_one(&state.pool)
    .await?;
    Ok(axum::Json(row))
}

/// DELETE /api/procedures/{id} — removing a schedule never touches the asks,
/// instructions or results it produced; those are the audit trail.
pub async fn delete_procedure(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let n = sqlx::query("DELETE FROM procedures WHERE id = $1")
        .bind(id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no_such_procedure",
            "no procedure with that id",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// POST /api/procedures/{id}/run — fire immediately, outside the schedule.
/// Returns the same ask-response a normal ask does, so the console can jump
/// straight to the run's ask card.
pub async fn run_procedure(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<axum::Json<AskResponse>, ApiError> {
    let p: Procedure = sqlx::query_as("SELECT * FROM procedures WHERE id = $1")
        .bind(id)
        .fetch_one(&state.pool)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "no_such_procedure",
                "no procedure with that id",
            )
        })?;
    fire_procedure(&state, &p, false).await
}

#[cfg(test)]
mod cron_tests {
    use super::*;
    use chrono::TimeZone;

    /// 2024-03-15 02:00:00 UTC — a Friday.
    fn at(_y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(_y, mo, d, h, mi, 0).unwrap()
    }

    #[test]
    fn hourly_schedule_matches_once_each_hour() {
        let c = parse_cron("0 * * * *").unwrap();
        for hour in 0..24 {
            for minute in 0..60 {
                assert_eq!(c.matches(at(2024, 3, 15, hour, minute)), minute == 0);
            }
        }
    }

    #[test]
    fn schedule_edits_distinguish_preserve_all_and_selected() {
        let parse = |s: &str| serde_json::from_str::<ProcedureUpdate>(s).unwrap();
        assert!(parse(r#"{"enabled":false}"#).targets.is_none());
        assert!(matches!(
            parse(r#"{"targets":"all"}"#).targets,
            Some(AskTargets::All(_))
        ));
        assert!(matches!(
            parse(r#"{"targets":["host"]}"#).targets,
            Some(AskTargets::Selected(_))
        ));
    }

    #[test]
    fn minute_hour_only() {
        let c = parse_cron("0 2 * * *").unwrap();
        assert!(c.matches(at(2024, 3, 15, 2, 0)));
        assert!(!c.matches(at(2024, 3, 15, 2, 1)));
        assert!(!c.matches(at(2024, 3, 15, 3, 0)));
    }

    #[test]
    fn lists_ranges_steps() {
        let c = parse_cron("*/15 9-17 * * 1-5").unwrap();
        // Friday 09:45 in hours-of-work:
        assert!(c.matches(at(2024, 3, 15, 9, 45)));
        assert!(c.matches(at(2024, 3, 15, 17, 0)));
        // Saturday is weekday 6:
        assert!(!c.matches(at(2024, 3, 16, 9, 45)));
        // 09:50 is not on the 15-minute step:
        assert!(!c.matches(at(2024, 3, 15, 9, 50)));
    }

    #[test]
    fn dom_dow_or_semantics() {
        // Vixie: both restricted → OR. 2024-08-01 is a Thursday (weekday 4);
        // day 1 matches the dom list, so the expression fires.
        let c = parse_cron("0 0 1,15 * 1").unwrap();
        assert!(c.matches(at(2024, 8, 1, 0, 0)));
        // 2024-08-05 is a Monday but day 5 is not in the dom list… and
        // weekday MON is in the dow list → OR still fires.
        assert!(c.matches(at(2024, 8, 5, 0, 0)));
        // 2024-08-07 is a Wednesday and day 7: neither matches.
        assert!(!c.matches(at(2024, 8, 7, 0, 0)));

        // Only dom restricted: weekday is ignored.
        let c = parse_cron("0 0 1 * *").unwrap();
        assert!(c.matches(at(2024, 8, 1, 0, 0)));
        assert!(!c.matches(at(2024, 8, 2, 0, 0)));
    }

    #[test]
    fn sunday_is_both_zero_and_seven() {
        // 2024-03-17 is a Sunday.
        let c = parse_cron("0 0 * * 0").unwrap();
        assert!(c.matches(at(2024, 3, 17, 0, 0)));
        let c = parse_cron("0 0 * * 7").unwrap();
        assert!(c.matches(at(2024, 3, 17, 0, 0)));
        let c = parse_cron("0 0 * * 6").unwrap();
        assert!(!c.matches(at(2024, 3, 17, 0, 0)));
    }

    #[test]
    fn single_value_with_step_runs_to_max() {
        // 5/15 → 5,20,35,50
        let c = parse_cron("5/15 * * * *").unwrap();
        assert!(c.matches(at(2024, 3, 15, 1, 5)));
        assert!(c.matches(at(2024, 3, 15, 1, 35)));
        assert!(!c.matches(at(2024, 3, 15, 1, 10)));
    }

    #[test]
    fn bad_expressions_are_rejected() {
        assert!(parse_cron("* * * *").is_err());
        assert!(parse_cron("* * * * * *").is_err());
        assert!(parse_cron("60 * * * *").is_err());
        assert!(parse_cron("*/0 * * * *").is_err());
        assert!(parse_cron("a * * * *").is_err());
        assert!(parse_cron("5-1 * * * *").is_err());
        assert!(parse_cron("0 0 32 * *").is_err());
    }
}
