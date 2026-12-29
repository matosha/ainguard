//! Exercise real SQL and the provider protocol without executing shell commands.
use super::*;
use crate::{ask_translate::translate_with_template, config::NodeConfig, db};
use axum::{Json, Router, routing::post};
use serde_json::Value;

async fn model(Json(body): Json<Value>) -> Json<Value> {
    let input: Value =
        serde_json::from_str(body["messages"][1]["content"].as_str().unwrap()).unwrap();
    let asset = &input["asset"];
    assert_eq!(asset["hostname"], asset["context"]["role"]);
    assert_eq!(
        asset["hostname"],
        asset["measured_software"]["tcp_listeners"][0]["process"]
    );
    let reply = if let Some(history) = input["history"].as_array() {
        assert_eq!(input["original_goal"], "Identify the OS");
        assert_eq!(asset["hostname"], "first");
        assert_eq!(history[0]["stdout"], "sh not found");
        if history.len() == 1 {
            json!({"passed":false,"expected_failure":false,"reason":"missing shell","next_command":"cat /etc/os-release"})
        } else {
            assert_eq!(history[1]["stdout"], "Ubuntu 22.04");
            json!({"passed":true,"expected_failure":false,"reason":"Distribution identified","evidence":"Ubuntu 22.04","next_command":""})
        }
    } else {
        let cmd = match asset["hostname"].as_str().unwrap() {
            "first" => "uname -s",
            "second" => "uname -a",
            _ => {
                assert_eq!(asset["reported_os"], "windows");
                if input["operator_question"] == "List installed programs" {
                    assert!(
                        body["messages"][0]["content"]
                            .as_str()
                            .unwrap()
                            .contains("WINDOWS_PROGRAMS")
                    );
                    "WINDOWS_PROGRAMS"
                } else {
                    "systeminfo"
                }
            }
        };
        json!({"analysis":"OS", "phase":"assess", "next_command":cmd, "purpose":"OS", "risk":"read_only", "done":false,"summary":""})
    };
    Json(json!({"choices":[{"message":{"content":reply.to_string()}}]}))
}

#[tokio::test]
async fn isolated_translation_and_verified_follow_up() -> anyhow::Result<()> {
    let Ok(url) = std::env::var("AINGUARD_TEST_DATABASE_URL") else {
        return Ok(());
    };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let pool = db::connect(&url).await?;
    db::migrate(&pool).await?;
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut config = NodeConfig::default();
    config.llm.base_url = format!("http://{}", socket.local_addr()?);
    let server = tokio::spawn(async move {
        axum::serve(
            socket,
            Router::new().route("/v1/chat/completions", post(model)),
        )
        .await
        .unwrap();
    });
    let ctx = PlannerCtx::build(&config, pool.clone()).await?;
    let mut agents = Vec::new();
    for (name, os) in [
        ("first", "linux"),
        ("second", "linux"),
        ("third", "windows"),
    ] {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO agents(id,hostname,os,mode,cert_fingerprint,cert_not_after) VALUES($1,$2,$3,'passive',$4,now()+interval '1 day')")
            .bind(id).bind(name).bind(os).bind(id.as_bytes().as_slice()).execute(&pool).await?;
        sqlx::query("INSERT INTO asset_context(agent_id,frame) VALUES($1,$2)")
            .bind(id)
            .bind(json!({"role":name}))
            .execute(&pool)
            .await?;
        sqlx::query("UPDATE agents SET software_inventory=$2 WHERE id=$1").bind(id)
            .bind(json!({"programs":[],"partial":false,"listeners":[{"process":name,"tcp_port":8080,"origin":"non_os"}]})).execute(&pool).await?;
        agents.push((id, name.to_string()));
    }
    let commands = translate_with_template(
        &ctx,
        &ctx.ask_prompt_template,
        "Identify the OS",
        &agents,
        false,
        false,
    )
    .await?;
    assert_eq!(commands[&agents[0].0].command, "uname -s");
    assert_eq!(commands[&agents[1].0].command, "uname -a");
    assert_eq!(commands[&agents[2].0].command, "systeminfo");
    let inventory = translate_with_template(
        &ctx,
        &ctx.ask_prompt_template,
        "List installed programs",
        &agents[2..],
        false,
        false,
    )
    .await?;
    assert_eq!(
        inventory[&agents[2].0].command,
        ainguard_common::software::WINDOWS_PROGRAMS
    );
    // An advisory mentioning archives or containers must not be translated
    // into a compound script or abort the other host's assessment.
    sqlx::query("UPDATE asset_context SET frame=frame||'{\"pkg_manager\":\"apt-get\"}'::jsonb WHERE agent_id=$1")
        .bind(agents[0].0).execute(&pool).await?;
    let checks = translate_with_template(
        &ctx, &ctx.ask_prompt_template,
        "For CVE-2026-161211, is Nu Html Checker (vnu) before 26.12.22 deployed as a service via vnu.war or Docker?",
        &[agents[0].clone(),agents[2].clone()],false,true,
    ).await?;
    assert_eq!(checks[&agents[0].0].command, "dpkg -l");
    assert_eq!(
        checks[&agents[2].0].command,
        ainguard_common::software::WINDOWS_PROGRAMS
    );
    let agent = agents[0].0;
    let mut tx = pool.begin().await?;
    let session: Uuid =
        sqlx::query_scalar("INSERT INTO sessions(agent_id,one_shot) VALUES($1,true) RETURNING id")
            .bind(agent)
            .fetch_one(&mut *tx)
            .await?;
    let ask: Uuid =
        sqlx::query_scalar("INSERT INTO asks(question) VALUES('Identify the OS') RETURNING id")
            .fetch_one(&mut *tx)
            .await?;
    sqlx::query("INSERT INTO instructions(session_id,agent_id,seq,phase,command,ask_id) VALUES($1,$2,1,'assess','uname -s',$3)")
        .bind(session).bind(agent).bind(ask).execute(&mut *tx).await?;
    for (seq, output, expected) in [(1, "sh not found", "failed"), (2, "Ubuntu 22.04", "passed")] {
        let id:Uuid=sqlx::query_scalar("UPDATE instructions SET status='completed', verification='pending' WHERE session_id=$1 AND seq=$2 AND status='pending' RETURNING id")
            .bind(session).bind(seq).fetch_one(&mut *tx).await?;
        sqlx::query(
            "INSERT INTO instruction_results(instruction_id,exit_code,stdout) VALUES($1,0,$2)",
        )
        .bind(id)
        .bind(output)
        .execute(&mut *tx)
        .await?;
        verify_pending(&ctx, &mut tx, session).await?;
        verify_pending(&ctx, &mut tx, session).await?;
        let status: String =
            sqlx::query_scalar("SELECT verification FROM instructions WHERE id=$1")
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        assert_eq!(status, expected);
    }
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM instructions WHERE ask_id=$1 AND agent_id=$2")
            .bind(ask)
            .bind(agent)
            .fetch_one(&mut *tx)
            .await?;
    assert_eq!(count, 2);
    tx.rollback().await?;
    for (id, _) in agents {
        sqlx::query("DELETE FROM agents WHERE id=$1")
            .bind(id)
            .execute(&pool)
            .await?;
    }
    server.abort();
    Ok(())
}
