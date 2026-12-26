use super::*;

#[tokio::test]
async fn bounded_cursor_preserves_ties_and_counts() -> anyhow::Result<()> {
    let Ok(url) = std::env::var("AINGUARD_TEST_DATABASE_URL") else {
        return Ok(());
    };
    let pool = crate::db::connect(&url).await?;
    crate::db::migrate(&pool).await?;
    let host = format!("test-{}%_", Uuid::new_v4());
    let ids:Vec<Uuid>=sqlx::query_scalar("INSERT INTO agents(hostname,os,mode,last_seen_at,cert_fingerprint,cert_not_after) SELECT $1,'linux',CASE WHEN n=1 THEN 'monitor' ELSE 'passive' END,now(),uuid_send(gen_random_uuid()),now() FROM generate_series(1,105) n RETURNING id")
        .bind(&host).fetch_all(&pool).await?;
    let mut q = Filter {
        q: host.to_uppercase(),
        limit: Some(10000),
        ..Default::default()
    };
    let first = page(&pool, 300, &q).await.unwrap();
    assert_eq!(first["rows"].as_array().unwrap().len(), 100);
    assert!(first["rows"][0].get("context_frame").is_none());
    q.after = first["next"].as_str().unwrap().into();
    let second = page(&pool, 300, &q).await.unwrap();
    assert!(second["next"].is_null());
    let hosts = first["rows"]
        .as_array()
        .unwrap()
        .iter()
        .chain(second["rows"].as_array().unwrap())
        .map(|r| r["id"].as_str().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(hosts.len(), 105);
    q.eligible = true;
    let groups = read(&pool, 300, &q, true).await.unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["connected"], 104);
    assert_eq!(groups[0]["coverage"], "missing");
    q.after = "invalid!".into();
    assert!(page(&pool, 300, &q).await.is_err());
    sqlx::query("UPDATE agents SET software_inventory=$2 WHERE id=$1").bind(ids[1]).bind(json!({"collected_at":Utc::now(),"partial":true,"programs":[{"name":"example:amd64","version":"1","source":"dpkg"}]})).execute(&pool).await?;
    q.after.clear();
    q.eligible = false;
    q.package = "example".into();
    q.coverage = "partial".into();
    let packages = page(&pool, 300, &q).await.unwrap();
    assert_eq!(packages["rows"].as_array().unwrap().len(), 1);
    sqlx::query("DELETE FROM agents WHERE id=ANY($1)")
        .bind(ids)
        .execute(&pool)
        .await?;
    Ok(())
}

#[test]
fn action_limits_do_not_truncate() {
    assert!(check_scope(100).is_ok());
    assert!(check_scope(101).is_err());
}
