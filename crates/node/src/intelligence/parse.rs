//! Feed documents are untrusted data. No entity expansion, HTML rendering,
//! instruction generation, automatic link following or agent identifiers.
use anyhow::{Result, bail};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::LazyLock;

static CVE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"(?i)\bCVE-\d{4}-\d{4,19}\b").unwrap());

static EUVD: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^EUVD-[0-9]{4}-[0-9]{1,19}$").unwrap());

#[derive(Debug, Default, Serialize)]
pub(super) struct Report {
    pub id: String,
    pub title: String,
    pub published: String,
    pub description: String,
    pub link: String,
    pub product: String,
    pub version: String,
    pub patch: String,
    pub mitigation: String,
    pub kev: bool,
    pub cvss: Option<f64>,
    pub epss: Option<f64>,
}
fn clean(s: &str, n: usize) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(n)
        .collect()
}
fn insert(out: &mut BTreeMap<String, Report>, mut r: Report) {
    r.id = clean(&r.id, 96).to_ascii_uppercase();
    if !(CVE.find(&r.id).is_some_and(|m| m.as_str() == r.id)
        || EUVD.is_match(&r.id)
        || (r.id.starts_with("ADV-")
            && r.id.len() > 4
            && r.id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')))
    {
        return;
    }
    r.title = clean(&r.title, 300);
    r.description = clean(&r.description, 3000);
    r.product = clean(&r.product, 200);
    r.version = clean(&r.version, 160);
    r.link = clean(&r.link, 500);
    r.published = clean(&r.published, 80);
    r.mitigation = clean(&r.mitigation, 2000);
    if !matches!(r.patch.as_str(), "available" | "unavailable") {
        r.patch = "unknown".into();
    }
    if out.len() <= 5000 {
        out.entry(r.id.clone()).or_insert(r);
    }
}
fn xml(text: &str, source: &str, out: &mut BTreeMap<String, Report>) -> Result<()> {
    let opt = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: 100_000,
        ..Default::default()
    };
    let doc = roxmltree::Document::parse_with_options(text, opt)?;
    for node in doc
        .descendants()
        .filter(|n| matches!(n.tag_name().name(), "item" | "entry"))
    {
        let get = |key: &str| {
            node.children()
                .find(|c| c.tag_name().name() == key)
                .and_then(|n| n.text())
                .unwrap_or_default()
        };
        let title = get("title");
        if title.trim().is_empty() {
            continue;
        }
        let link = node
            .children()
            .find(|c| c.tag_name().name() == "link")
            .and_then(|c| c.attribute("href").or_else(|| c.text()))
            .unwrap_or_default();
        let body = [get("description"), get("summary"), get("content")]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or_default();
        let mut ids: Vec<String> = CVE
            .find_iter(&format!("{title} {body}"))
            .take(64)
            .map(|m| m.as_str().to_string())
            .collect();
        if ids.is_empty() {
            let stable = [get("guid"), get("id"), link, title]
                .into_iter()
                .find(|s| !s.is_empty())
                .unwrap_or(title);
            let hash =
                data_encoding::HEXUPPER.encode(&Sha256::digest(format!("{source}:{stable}")));
            ids.push(format!("ADV-{}", &hash[..24]));
        }
        for id in ids {
            insert(
                out,
                Report {
                    id,
                    title: title.into(),
                    description: body.into(),
                    link: link.into(),
                    published: [get("pubDate"), get("published"), get("updated")]
                        .into_iter()
                        .find(|s| !s.is_empty())
                        .unwrap_or_default()
                        .into(),
                    ..Default::default()
                },
            );
        }
    }
    Ok(())
}
fn euvd(row: &Value, id: &str, out: &mut BTreeMap<String, Report>) {
    let text = |key: &str| row[key].as_str().unwrap_or_default().trim();
    let mut ids: Vec<_> = CVE
        .find_iter(text("aliases"))
        .take(64)
        .map(|m| m.as_str())
        .collect();
    if ids.is_empty() {
        ids.push(id);
    }
    let description = clean(text("description"), 3000);
    // EUVD reports EPSS as a percentage, even for values below 1%.
    let epss = row["epss"]
        .as_f64()
        .filter(|x| (0.0..=100.0).contains(x))
        .map(|x| x / 100.0);
    for alias in ids {
        insert(
            out,
            Report {
                id: alias.into(),
                title: format!("{id} · {}", clean(&description, 120)),
                description: description.clone(),
                published: text("datePublished").into(),
                link: format!("https://euvd.enisa.europa.eu/vulnerability/{id}"),
                cvss: row["baseScore"]
                    .as_f64()
                    .filter(|x| (0.0..=10.0).contains(x)),
                epss,
                kev: !text("exploitedSince").is_empty(),
                ..Default::default()
            },
        );
    }
}

fn json(text: &str, out: &mut BTreeMap<String, Report>) -> Result<()> {
    let v: Value = serde_json::from_str(text)?;
    let rows = v
        .as_array()
        .or_else(|| v["vulnerabilities"].as_array())
        .or_else(|| v["data"].as_array())
        .or_else(|| v["advisories"].as_array());
    for row in rows
        .map(Vec::as_slice)
        .unwrap_or_else(|| std::slice::from_ref(&v))
    {
        if let Some(id) = row["id"].as_str().filter(|id| EUVD.is_match(id)) {
            euvd(row, id, out);
            continue;
        }
        let n = if row["cve"].is_object() {
            &row["cve"]
        } else {
            row
        };
        let field = |fields: &[&str]| {
            fields
                .iter()
                .find_map(|k| n[*k].as_str())
                .unwrap_or_default()
                .to_owned()
        };
        let desc = n["descriptions"]
            .as_array()
            .and_then(|a| a.iter().find(|d| d["lang"] == "en"))
            .and_then(|d| d["value"].as_str());
        let cvss = n["cvss"].as_f64().or_else(|| {
            [
                "cvssMetricV40",
                "cvssMetricV31",
                "cvssMetricV30",
                "cvssMetricV2",
            ]
            .iter()
            .find_map(|key| n["metrics"][*key][0]["cvssData"]["baseScore"].as_f64())
        });
        let epss = n["epss"].as_f64().or_else(|| field(&["epss"]).parse().ok());
        insert(
            out,
            Report {
                id: field(&["cveID", "id", "cve"]),
                title: field(&["vulnerabilityName", "title"]),
                description: desc
                    .map(str::to_owned)
                    .unwrap_or_else(|| field(&["shortDescription", "description"])),
                link: field(&["link", "url"]),
                published: field(&["published", "dateAdded", "date"]),
                product: field(&["product"]),
                version: field(&["version"]),
                patch: field(&["patch"]),
                mitigation: field(&["requiredAction", "mitigation"]),
                kev: n["kev"] == true || (n["cveID"].is_string() && n["dateAdded"].is_string()),
                cvss: cvss.filter(|x| (0.0..=10.0).contains(x)),
                epss: epss.filter(|x| (0.0..=1.0).contains(x)),
            },
        );
    }
    Ok(())
}
pub(super) fn parse(text: &str, source: &str) -> Result<Vec<Report>> {
    let text = text.trim_start_matches('\u{feff}').trim();
    let mut out = BTreeMap::new();
    if text.starts_with('<') {
        xml(text, source, &mut out)?;
    } else {
        json(text, &mut out)?;
    }
    if out.len() > 5000 {
        bail!("More than 5000 records; split the archive");
    }
    if out.is_empty() {
        bail!("No supported advisories");
    }
    Ok(out.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn euvd_correlates_aliases_and_converts_percentages() {
        let records = parse(r#"[{"id":"EUVD-2026-12345","aliases":"GHSA-example\nCVE-2026-12345\nCVE-2026-12346\n","exploitedSince":"Dec 2, 2026","baseScore":9.1,"epss":0.87,"description":"Example"},{"id":"EUVD-2026-12347","epss":74.63}]"#, "enisa").unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].id, "CVE-2026-12345");
        assert!(records[1].kev);
        assert_eq!(records[1].cvss, Some(9.1));
        assert!((records[1].epss.unwrap() - 0.0087).abs() < 1e-10);
        assert_eq!(records[2].id, "EUVD-2026-12347");
        assert!(!records[2].kev);
        assert!((records[2].epss.unwrap() - 0.7463).abs() < 1e-10);
    }
    #[test]
    fn feeds_are_data() {
        let doc = "<rss><item><title>A CVE-2026-1234</title><description>CVE-2026-1234 CVE-2026-5678</description></item></rss>";
        assert_eq!(parse(doc, "example").unwrap().len(), 2);
        assert!(parse("<!DOCTYPE foo [<!ENTITY x 'unsafe'>]><feed><entry><title>&x;</title></entry></feed>","test").is_err());
        assert!(parse("<feed xmlns='http://www.w3.org/2005/Atom'><entry><id>one</id><title>No patch published</title></entry></feed>","test").unwrap()[0].id.starts_with("ADV-"));
        assert!(
            parse(
                r#"{"vulnerabilities":[{"cveID":"CVE-2026-1234","dateAdded":"2026-01-01"}]}"#,
                "kev"
            )
            .unwrap()[0]
                .kev
        );
        assert_eq!(
            parse(
                r#"{"data":[{"cve":"CVE-2026-1234","epss":"0.81"}]}"#,
                "epss"
            )
            .unwrap()[0]
                .epss,
            Some(0.81)
        );
        assert_eq!(parse(r#"{"vulnerabilities":[{"cve":{"id":"CVE-2026-1234","metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8}}]}}}]}"#,"nvd").unwrap()[0].cvss,Some(9.8));
    }
}
