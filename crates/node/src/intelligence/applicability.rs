//! Version evidence is independent of observed activity and mitigation posture.
use super::*;
use serde::Serialize;
use std::cmp::Ordering;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rule {
    // Debian and Ubuntu use dpkg ordering, not upstream SemVer. Windows
    // requires an explicitly reviewed SemVer mapping, not a guessed format.
    platform: String,
    release: String,
    introduced: String,
    fixed: String,
    reference: String,
}

fn compare(platform: &str, left: &str, right: &str) -> Option<Ordering> {
    if platform == "windows-semver" {
        let a = left.parse::<semver::Version>().ok()?;
        let b = right.parse::<semver::Version>().ok()?;
        return Some(a.cmp_precedence(&b));
    }
    let parse = |v: &str| {
        if !v.is_ascii() || !v.as_bytes().first()?.is_ascii_digit() || v.ends_with('-') {
            return None;
        }
        let parsed = v.parse::<debversion::Version>().ok()?;
        if !parsed.upstream_version.as_bytes().first()?.is_ascii_digit() {
            return None;
        }
        Some(parsed)
    };
    Some(parse(left)?.cmp(&parse(right)?))
}

pub(super) fn validate(rules: &[Rule]) -> Result<(), ApiError> {
    let mut seen = std::collections::BTreeSet::new();
    if rules.len() > 16 {
        return Err(invalid("Maximum 16 release rules per mapping."));
    }
    for r in rules {
        let distro = ainguard_common::software::Distribution {
            id: r.platform.clone(),
            release: r.release.clone(),
        };
        if !(distro.valid() || (r.platform == "windows-semver" && r.release.is_empty()))
            || !seen.insert((&r.platform, &r.release))
        {
            return Err(invalid(
                "Choose one rule per Debian/Ubuntu release or Windows SemVer product.",
            ));
        }
        if r.reference.len() > 512
            || !reqwest::Url::parse(&r.reference).is_ok_and(|u| {
                u.scheme() == "https"
                    && u.has_host()
                    && u.username().is_empty()
                    && u.password().is_none()
            })
        {
            return Err(invalid(
                "Include an HTTPS vendor bulletin reference without credentials.",
            ));
        }
        if r.fixed.len() > 160
            || r.introduced.len() > 160
            || compare(&r.platform, &r.fixed, &r.fixed).is_none()
            || (!r.introduced.is_empty()
                && compare(&r.platform, &r.introduced, &r.fixed) != Some(Ordering::Less))
        {
            return Err(invalid(
                "Invalid versions: introduced must precede the first fixed version.",
            ));
        }
    }
    Ok(())
}

impl Rule {
    fn applies(&self, a: &Value) -> bool {
        match self.platform.as_str() {
            "windows-semver" => {
                a["os"] == "windows"
                    && matches!(a["source"].as_str(), Some("registry" | "Get-Package"))
            }
            _ => {
                a["os"] == "linux"
                    && a["source"] == "dpkg"
                    && a["distribution"]["id"] == self.platform
                    && a["distribution"]["release"] == self.release
            }
        }
    }
    fn verdict(&self, version: &str) -> &'static str {
        let unknown = "Unknown · unsupported version";
        if !self.introduced.is_empty() {
            match compare(&self.platform, version, &self.introduced) {
                None => return unknown,
                Some(Ordering::Less) => return "Before reviewed range",
                _ => {}
            }
        }
        match compare(&self.platform, version, &self.fixed) {
            Some(Ordering::Less) => "In affected version range",
            Some(_) => "At or above vendor fix threshold",
            None => unknown,
        }
    }
}

pub(super) fn assess(case: &Value, assets: &mut [Value]) -> Result<(), ApiError> {
    let rules: Vec<Rule> =
        serde_json::from_value(case["rules"].clone()).map_err(ApiError::internal)?;
    for asset in assets {
        if asset["eligible"] != true {
            continue;
        }
        if rules.is_empty() {
            asset["assessment"] = json!(match case["version"].as_str() {
                None | Some("") => "Potential match",
                Some(v) if asset["version"] == v => "Exact version match",
                _ => "Other version · review",
            });
        } else if case["current"] != true {
            asset["assessment"] = json!("Review required · expired or revised");
        } else if let Some(rule) = rules.iter().find(|r| r.applies(asset)) {
            asset["assessment"] =
                json!(rule.verdict(asset["version"].as_str().unwrap_or_default()));
            asset["rule"] = json!(rule);
        } else {
            asset["assessment"] = json!("Unknown · no matching release rule");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn only_a_changed_report_invalidates_review() -> anyhow::Result<()> {
        let Ok(url) = std::env::var("AINGUARD_TEST_DATABASE_URL") else {
            return Ok(());
        };
        let pool = crate::db::connect(&url).await?;
        crate::db::migrate(&pool).await?;
        let mut tx = pool.begin().await?;
        let id = format!("ADV-{}", uuid::Uuid::new_v4());
        for (index, title) in ["initial", "initial", "changed"].iter().enumerate() {
            save(
                &mut tx,
                "example",
                &json!({"id":id,"title":title}).to_string(),
            )
            .await
            .map_err(|e| anyhow::anyhow!(e.message))?;
            if index == 0 {
                sqlx::query("UPDATE advisory_cases SET rules_current=true,version_rules=$2 WHERE id=upper($1)").bind(&id).bind(json!([ubuntu()])).execute(&mut *tx).await?;
            }
            let row:(i64,bool,String)=sqlx::query_as("SELECT generation,rules_current,inventory_product('dpkg','example:amd64') FROM advisory_cases WHERE id=upper($1)").bind(&id).fetch_one(&mut *tx).await?;
            assert_eq!(
                row,
                (if index == 2 { 2 } else { 1 }, index != 2, "example".into())
            );
        }
        tx.rollback().await?;
        Ok(())
    }
    fn ubuntu() -> Rule {
        Rule {
            platform: "ubuntu".into(),
            release: "22.04".into(),
            introduced: "1:2.0-1".into(),
            fixed: "1:2.0-1ubuntu0.10".into(),
            reference: "https://example.org/bulletin".into(),
        }
    }
    #[test]
    fn dpkg_epochs_backports_and_tildes() {
        let r = ubuntu();
        assert_eq!(r.verdict("2.8-7"), "Before reviewed range");
        assert_eq!(r.verdict("1:2.0-1ubuntu0.9"), "In affected version range");
        assert_eq!(
            r.verdict("1:2.0-1ubuntu0.10~rc1"),
            "In affected version range"
        );
        assert_eq!(r.verdict(&r.fixed), "At or above vendor fix threshold");
        assert_eq!(r.verdict("unknown"), "Unknown · unsupported version");
        assert_eq!(compare("ubuntu", "1.0", "1.0-0"), Some(Ordering::Equal));
    }
    #[test]
    fn explicit_windows_semver_and_validation() {
        let r = Rule {
            platform: "windows-semver".into(),
            release: String::new(),
            introduced: "1.2.0".into(),
            fixed: "1.10.0".into(),
            ..ubuntu()
        };
        assert!(validate(std::slice::from_ref(&r)).is_ok());
        assert_eq!(r.verdict("1.10.0-rc.1"), "In affected version range");
        assert_eq!(
            r.verdict("1.10.0+build"),
            "At or above vendor fix threshold"
        );
        assert!(r.verdict("1.10.0.4").starts_with("Unknown"));
        assert!(validate(&[ubuntu(), ubuntu()]).is_err());
        assert!(
            validate(&[Rule {
                fixed: "0.1".into(),
                ..ubuntu()
            }])
            .is_err()
        );
    }
    #[test]
    fn never_use_lineage_activity_or_partial_evidence_as_a_fix() {
        let mut case = json!({"rules":[ubuntu()],"current":true});
        let mut assets = [
            json!({"os":"linux","distribution":{"id":"ubuntu","release":"22.04"},"source":"dpkg","version":"1:2.0-1ubuntu0.9","usage":"dormant candidate","eligible":true}),
            json!({"os":"linux","distribution":{"id":"ubuntu","release":"24.04"},"source":"dpkg","version":"9.0","eligible":true}),
            json!({"assessment":"Unknown / incomplete","eligible":false}),
        ];
        assess(&case, &mut assets).unwrap();
        assert_eq!(assets[0]["assessment"], "In affected version range");
        assert_eq!(
            assets[1]["assessment"],
            "Unknown · no matching release rule"
        );
        assert_eq!(assets[2]["assessment"], "Unknown / incomplete");
        case["current"] = json!(false);
        assess(&case, &mut assets).unwrap();
        assert!(
            assets[0]["assessment"]
                .as_str()
                .unwrap()
                .starts_with("Review required")
        );
    }
}
