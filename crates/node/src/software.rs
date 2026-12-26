//! Keep measured inventory outside planner-writable asset_context. Only a
//! bounded, task-relevant projection goes to the configured model provider.
use ainguard_common::software::Inventory;
use serde_json::{Value, json};
use uuid::Uuid;

pub async fn context<'a>(
    db: impl sqlx::Executor<'a, Database = sqlx::Postgres>,
    id: Uuid,
    question: &str,
) -> Result<Option<Value>, sqlx::Error> {
    let data: Option<sqlx::types::Json<Inventory>> =
        sqlx::query_scalar("SELECT software_inventory FROM agents WHERE id=$1")
            .bind(id)
            .fetch_one(db)
            .await?;
    Ok(data.map(|s| summary(&s, question)))
}

fn summary(data: &Inventory, question: &str) -> Value {
    let query = question.to_lowercase();
    let mut listeners: Vec<_> = data.listeners.iter().collect();
    listeners.sort_by_key(|l| {
        !(query.contains(&l.process.to_lowercase()) || query.contains(&l.tcp_port.to_string()))
    });
    let mut programs: Vec<_> = data.programs.iter().collect();
    programs.sort_by_cached_key(|p| {
        let name = p.name.to_lowercase();
        !query
            .split(|c: char| !c.is_alphanumeric())
            .any(|word| word.len() >= 3 && name.contains(word))
    });
    let mut out = json!({"collected_at":data.collected_at,"partial":data.partial,
        "tcp_listener_count":listeners.len(),"installed_count":programs.len(),
        "tcp_listeners":[],"programs":[]});
    for (field, rows, mut budget) in [
        (
            "tcp_listeners",
            listeners
                .into_iter()
                .take(32)
                .map(|l| json!(l))
                .collect::<Vec<_>>(),
            1800usize,
        ),
        (
            "programs",
            programs
                .into_iter()
                .take(40)
                .map(|p| {
                    // Local operator evidence is not model context.
                    let mut row = json!(p);
                    row.as_object_mut().unwrap().remove("install_path");
                    row
                })
                .collect::<Vec<_>>(),
            1600usize,
        ),
    ] {
        for row in rows {
            let len = row.to_string().len() + 1;
            if len <= budget {
                budget -= len;
                out[field].as_array_mut().unwrap().push(row);
            }
        }
    }
    out["sampled"] = json!(
        out["tcp_listeners"].as_array().unwrap().len() < data.listeners.len()
            || out["programs"].as_array().unwrap().len() < data.programs.len()
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ainguard_common::software::{Listener, Origin, Program};
    #[test]
    fn matching_programs_and_listener_ports_are_prioritized() {
        let mut data = Inventory::default();
        for n in 0..100 {
            data.programs.push(Program {
                name: format!("pkg-{n}"),
                install_path: String::new(),
                signals: Default::default(),
                version: "1".into(),
                source: "dpkg".into(),
                publisher: String::new(),
            });
        }
        data.programs.push(Program {
            name: "nginx".into(),
            install_path: "/usr/sbin/nginx".into(),
            signals: Default::default(),
            version: "2".into(),
            source: "dpkg".into(),
            publisher: String::new(),
        });
        data.listeners.push(Listener {
            process: "node".into(),
            tcp_port: 8080,
            origin: Origin::NonOs,
            package: None,
        });
        let view = summary(&data, "check nginx and 8080");
        assert_eq!(view["programs"][0]["name"], "nginx");
        assert!(view["programs"][0].get("install_path").is_none());
        assert_eq!(view["tcp_listeners"][0]["origin"], "non_os");
        assert_eq!(view["sampled"], true);
        assert!(view.to_string().len() < 4000);
    }
}
