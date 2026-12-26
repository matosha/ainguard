use super::*;

#[test]
fn recipe_is_closed_and_requires_preflight_and_rollback_for_changes() {
    let mut recipe:Recipe=serde_json::from_value(json!({"version":"1","platform":"linux","impact":"read only","guidance":"vendor bulletin","rollback_notes":"manual","interval_minutes":60,"review_days":7,"checks":[{"label":"runtime","command":"uname -s","expected":"Linux"}]})).unwrap();
    assert!(recipe.valid());
    recipe.apply = Some("install".into());
    assert!(!recipe.valid());
    recipe.rollback = Some("undo".into());
    assert!(!recipe.valid());
    recipe.preflight = recipe.checks.clone();
    assert!(recipe.valid());
    assert!(
        serde_json::from_value::<Action>(json!({"action":"verify","command":"other"})).is_err()
    );
}

#[tokio::test]
async fn mandatory_evidence_freshness_and_drift() -> anyhow::Result<()> {
    let Ok(url) = std::env::var("AINGUARD_TEST_DATABASE_URL") else {
        return Ok(());
    };
    let pool = crate::db::connect(&url).await?;
    crate::db::migrate(&pool).await?;
    let mut tx = pool.begin().await?;
    let agent = Uuid::new_v4();
    sqlx::query("INSERT INTO agents(id,cert_fingerprint,cert_not_after,last_seen_at,mode,os,boot_id) VALUES($1,$2,now(),now(),'passive','linux','start')")
        .bind(agent).bind(agent.as_bytes().as_slice()).execute(&mut *tx).await?;
    let advisory = format!("ADV-{agent}");
    sqlx::query("INSERT INTO advisory_cases(id) VALUES($1)")
        .bind(&advisory)
        .execute(&mut *tx)
        .await?;
    let plan:Uuid=sqlx::query_scalar("INSERT INTO mitigation_plans(advisory,recipe,definition,canary,review_at,poll_secs) VALUES($1,'example',$2,$3,now()+interval '1 day',60) RETURNING id")
        .bind(advisory).bind(json!({"interval_minutes":60})).bind(agent).fetch_one(&mut *tx).await?;
    sqlx::query("INSERT INTO mitigation_targets(plan,agent_id) VALUES($1,$2)")
        .bind(plan)
        .bind(agent)
        .execute(&mut *tx)
        .await?;
    let sid: Uuid =
        sqlx::query_scalar("INSERT INTO sessions(agent_id,one_shot) VALUES($1,true) RETURNING id")
            .bind(agent)
            .fetch_one(&mut *tx)
            .await?;
    let posture = "SELECT posture FROM mitigation_posture WHERE plan=$1";
    for (n, result, kind, expected) in [
        (1, "wrong", "verify", "failed"),
        (2, "effective", "verify", "mitigated"),
        (3, "reverted", "verify", "drift"),
        (4, "effective", "permanent", "permanent fix verified"),
    ] {
        let run:Uuid=sqlx::query_scalar("INSERT INTO mitigation_runs(plan,agent_id,kind,boot_id,steps,created_at) VALUES($1,$2,$3,'start',2,now()-make_interval(mins=>$4)) RETURNING id")
            .bind(plan).bind(agent).bind(kind).bind(5-n).fetch_one(&mut *tx).await?;
        for (index, observed) in [(0, "effective"), (1, result)] {
            let inst:Uuid=sqlx::query_scalar("INSERT INTO instructions(session_id,agent_id,seq,phase,command,mitigation_run,expected_output,status,completed_at) VALUES($1,$2,$3,'verify','reviewed check',$4,'effective','completed',now()) RETURNING id")
                .bind(sid).bind(agent).bind(n*2+index).bind(run).fetch_one(&mut *tx).await?;
            sqlx::query("INSERT INTO instruction_results(instruction_id,exit_code,stdout,agent_boot_id) VALUES($1,0,$2,'start')").bind(inst).bind(observed).execute(&mut *tx).await?;
        }
        assert_eq!(
            sqlx::query_scalar::<_, String>(posture)
                .bind(plan)
                .fetch_one(&mut *tx)
                .await?,
            expected
        );
    }
    sqlx::query("UPDATE agents SET boot_id='new' WHERE id=$1")
        .bind(agent)
        .execute(&mut *tx)
        .await?;
    assert_eq!(
        sqlx::query_scalar::<_, String>(posture)
            .bind(plan)
            .fetch_one(&mut *tx)
            .await?,
        "stale"
    );
    sqlx::query("UPDATE agents SET last_seen_at=now()-interval '1 day' WHERE id=$1")
        .bind(agent)
        .execute(&mut *tx)
        .await?;
    assert_eq!(
        sqlx::query_scalar::<_, String>(posture)
            .bind(plan)
            .fetch_one(&mut *tx)
            .await?,
        "unknown"
    );
    // A passing patch check does not authorize an apply. Even an approved
    // instruction needs a recent matching preflight at actual dispatch.
    sqlx::query("UPDATE agents SET boot_id='start',last_seen_at=now() WHERE id=$1")
        .bind(agent)
        .execute(&mut *tx)
        .await?;
    let run:Uuid=sqlx::query_scalar("INSERT INTO mitigation_runs(plan,agent_id,kind,boot_id,steps) VALUES($1,$2,'apply','start',1) RETURNING id")
        .bind(plan).bind(agent).fetch_one(&mut *tx).await?;
    let inst:Uuid=sqlx::query_scalar("INSERT INTO instructions(session_id,agent_id,seq,phase,command,mitigation_run,status) VALUES($1,$2,12,'remediate','reviewed change',$3,'approved') RETURNING id")
        .bind(sid).bind(agent).bind(run).fetch_one(&mut *tx).await?;
    let dispatch = "UPDATE instructions SET status='dispatched' WHERE id=$1";
    assert_eq!(
        sqlx::query(dispatch)
            .bind(inst)
            .execute(&mut *tx)
            .await?
            .rows_affected(),
        0
    );
    sqlx::query("UPDATE mitigation_runs SET kind='preflight' WHERE plan=$1 AND kind='permanent'")
        .bind(plan)
        .execute(&mut *tx)
        .await?;
    assert_eq!(
        sqlx::query(dispatch)
            .bind(inst)
            .execute(&mut *tx)
            .await?
            .rows_affected(),
        1
    );
    tx.rollback().await?;
    Ok(())
}
