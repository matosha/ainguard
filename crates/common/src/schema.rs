//! Schema for `asset_context.frame` — the per-asset JSON document the LLM
//! builds and grows with merge patches.
//!
//! The frame is not just a description. It is read back as three separate
//! inputs:
//!
//!  1. the planner prompt, which reasons about the host from it,
//!  2. the policy [`EvalContext`](crate::policy::EvalContext), which decides
//!     what may run on the host, and
//!  3. the system-type fingerprint that translates an operator's question into
//!     a shell command (see `ainguard_node::ask_translate::SystemType`).
//!
//! All three are wrong in the same way when a key is the wrong type or means
//! something other than it says. Two frames observed in production, both
//! Ubuntu 22.04, both written by the same model:
//!
//! ```text
//! {"family": "ubuntu", "version": "22.04"}                       // family used as the distro
//! {"distro": "ubuntu", "family": "debian", "version": "22.04"}   // family used correctly
//! ```
//!
//! The first rendered as "Debian 22.04" and invited commands for the wrong
//! release. The root problem is that `family` is *derivable*: it is a fact
//! about `distro`, so asking the model to state both lets it contradict itself.
//! [`normalize`] therefore derives `family` from `distro` and discards what the
//! model claimed, which makes that contradiction unrepresentable rather than
//! merely detectable.
//!
//! Unknown top-level keys are permitted — the frame is designed to grow as the
//! model learns about a host. Only the keys defined here are type- and
//! value-checked.

use serde_json::{Map, Value};
use std::fmt;

/// Distribution names the model may use, each mapped to the lineage it belongs
/// to. `family` is derived from this table and never taken from the model.
pub const DISTROS: &[(&str, &str)] = &[
    // debian lineage
    ("ubuntu", "debian"),
    ("debian", "debian"),
    ("raspbian", "debian"),
    ("linuxmint", "debian"),
    ("mint", "debian"),
    ("kali", "debian"),
    ("pop", "debian"),
    ("elementary", "debian"),
    // red hat lineage
    ("rhel", "rhel"),
    ("redhat", "rhel"),
    ("red-hat", "rhel"),
    ("centos", "rhel"),
    ("rocky", "rhel"),
    ("almalinux", "rhel"),
    ("alma", "rhel"),
    ("fedora", "rhel"),
    ("amazon", "rhel"),
    ("amzn", "rhel"),
    ("ol", "rhel"),
    ("oracle", "rhel"),
    // suse lineage
    ("sles", "suse"),
    ("suse", "suse"),
    ("opensuse", "suse"),
    ("opensuse-leap", "suse"),
    ("opensuse-tumbleweed", "suse"),
    // single-distro lineages
    ("alpine", "alpine"),
    ("arch", "arch"),
    ("manjaro", "arch"),
    ("endeavouros", "arch"),
    ("gentoo", "gentoo"),
    ("void", "void"),
    ("freebsd", "bsd"),
    ("openbsd", "bsd"),
    ("netbsd", "bsd"),
];

/// Package managers the model may name. A value outside this set is a
/// violation: `SystemType` groups agents by it, so an invented spelling splits
/// one real system type into two and costs an extra LLM translation.
pub const PKG_MANAGERS: &[&str] = &[
    "apt", "apt-get", "dnf", "yum", "zypper", "apk", "pacman", "portage", "emerge", "pkg",
    "winget", "unknown",
];

/// Init systems the model may name.
pub const INITS: &[&str] = &[
    "systemd", "openrc", "sysvinit", "upstart", "runit", "s6", "launchd", "unknown",
];

/// The sentinel used wherever a fact is not yet known. Treated as absent.
pub const UNKNOWN: &str = "unknown";

/// One problem found in a frame, addressed by its JSON path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub path: String,
    pub problem: String,
}

impl Violation {
    fn new(path: impl Into<String>, problem: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            problem: problem.into(),
        }
    }

    /// True when [`normalize`] repairs this without operator input — the value
    /// was repairable but still worth reporting.
    pub fn message(&self) -> String {
        format!("{}: {}", self.path, self.problem)
    }
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.problem)
    }
}

/// The lineage a distribution belongs to, or `None` if unrecognised.
pub fn family_for(distro: &str) -> Option<&'static str> {
    let d = normalize_token(distro);
    DISTROS
        .iter()
        .find(|(name, _)| *name == d)
        .map(|(_, fam)| *fam)
}

/// True when `token` names a distribution we can place in a lineage.
pub fn is_known_distro(token: &str) -> bool {
    family_for(token).is_some()
}

/// True when `name` is itself a lineage name, so hearing it in `family` does
/// not tell us which distribution the host runs: `family: "debian"` is equally
/// consistent with Debian, Ubuntu, Mint or Kali.
pub fn is_lineage(name: &str) -> bool {
    let n = normalize_token(name);
    DISTROS.iter().any(|(_, fam)| *fam == n)
}

fn normalize_token(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

fn is_unknown(s: &str) -> bool {
    let t = normalize_token(s);
    t.is_empty() || t == UNKNOWN
}

/// True when `key` is absent, null, or the `unknown` sentinel — i.e. the frame
/// does not actually assert this fact.
fn missing_or_unknown(map: &Map<String, Value>, key: &str) -> bool {
    match map.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => is_unknown(s),
        Some(_) => false,
    }
}

/// Repair a frame in place, returning what could not be repaired.
///
/// Repairs, in order:
///  - a non-object root becomes an empty object (the frame is a JSON object);
///  - `os.distro` is lowercased and trimmed;
///  - `os.family` is **derived** from `os.distro`, overwriting whatever the
///    model claimed;
///  - a frame that named a distribution in `family` with no `distro` at all
///    (the observed `{"family": "ubuntu"}` shape) is promoted: the distro name
///    moves to `distro` and `family` is set from the table;
///  - `pkg_manager` and `init` are lowercased and trimmed.
///
/// Anything returned in the `Vec` is a fact the frame asserts that we cannot
/// stand behind — an unrecognised distribution, or a known key holding the
/// wrong JSON type. Callers should treat a non-empty result as a reason to
/// reject the patch rather than store it.
pub fn normalize(frame: &mut Value) -> Vec<Violation> {
    let mut violations = Vec::new();

    if !frame.is_object() {
        violations.push(Violation::new(
            "$",
            format!("frame must be a JSON object, found {}", type_name(frame)),
        ));
        *frame = Value::Object(Map::new());
        return violations;
    }

    // The model does not always nest OS facts under `os`: one production frame
    // was exactly `{"family": "ubuntu", "version": "22.04"}`. Hoist them rather
    // than let a frame full of real facts read as empty.
    hoist_os_keys(frame);

    // `os` — the object that carries distro/version/codename.
    let os = frame.get_mut("os");
    if let Some(os) = os {
        match os.as_object_mut() {
            Some(map) => {
                normalize_os(map, &mut violations);
            }
            None => violations.push(Violation::new(
                "os",
                format!("must be an object, found {}", type_name(os)),
            )),
        }
    }

    for (key, allowed) in [("pkg_manager", PKG_MANAGERS), ("init", INITS)] {
        let Some(value) = frame.get_mut(key) else {
            continue;
        };
        let Some(s) = value.as_str() else {
            violations.push(Violation::new(
                key,
                format!("must be a string, found {}", type_name(value)),
            ));
            continue;
        };
        let cleaned = normalize_token(s);
        if !allowed.contains(&cleaned.as_str()) {
            violations.push(Violation::new(
                key,
                format!("{s:?} is not one of: {}", allowed.join(", ")),
            ));
        }
        *value = Value::String(cleaned);
    }

    if let Some(value) = frame.get("container")
        && !value.is_boolean()
        && !value.is_null()
    {
        violations.push(Violation::new(
            "container",
            format!("must be a boolean, found {}", type_name(value)),
        ));
    }

    violations
}

/// Keys that describe the OS wherever in the frame the model put them.
const OS_KEYS: &[&str] = &["distro", "family", "version", "codename", "kernel", "arch"];

/// Move OS facts stated at the root down into `os`.
///
/// Only fires when the root actually asserts a distribution — a bare
/// top-level `version` is too ambiguous to rehome on its own.
fn hoist_os_keys(frame: &mut Value) {
    let Some(root) = frame.as_object_mut() else {
        return;
    };

    let asserts_os = root
        .get("distro")
        .or_else(|| root.get("family"))
        .and_then(Value::as_str)
        .map(|s| !is_unknown(s))
        .unwrap_or(false);
    if !asserts_os {
        return;
    }

    // Collect first, then write: `os` is itself a value inside `root`, so
    // removing siblings while holding a reference into it is a double borrow.
    let existing: Vec<String> = root
        .get("os")
        .and_then(Value::as_object)
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();

    let mut moved: Vec<(String, Value)> = Vec::new();
    for key in OS_KEYS {
        if existing.iter().any(|k| k == key) {
            continue; // a real `os` entry wins over the stray root copy
        }
        if let Some(v) = root.remove(*key) {
            moved.push(((*key).to_string(), v));
        }
    }

    let os = root
        .entry("os".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(os) = os.as_object_mut() {
        os.extend(moved);
    }
}

fn normalize_os(map: &mut Map<String, Value>, violations: &mut Vec<Violation>) {
    // Promote a distribution that arrived in `family` with no usable `distro`
    // beside it — but only when the name cannot be a lineage. `family:
    // "ubuntu"` is unambiguously a distro; `family: "debian"` may well mean
    // Ubuntu, and guessing there is precisely the bug this module exists to
    // prevent, so it is reported instead.
    if missing_or_unknown(map, "distro") {
        let promotable = map
            .get("family")
            .and_then(Value::as_str)
            .filter(|f| is_known_distro(f) && !is_lineage(f))
            .map(normalize_token);
        if let Some(distro) = promotable {
            map.insert("distro".to_string(), Value::String(distro));
        }
    }

    // Read the value out before writing: `family` is inserted alongside
    // `distro`, so a live `get_mut` on the map would be a double borrow.
    let distro = map.get("distro").cloned();
    match distro.as_ref().and_then(Value::as_str).map(str::to_string) {
        Some(s) if !is_unknown(&s) => {
            let cleaned = normalize_token(&s);
            match family_for(&cleaned) {
                Some(family) => {
                    // Derive, never trust: this is the whole point.
                    map.insert("family".to_string(), Value::String(family.to_string()));
                    map.insert("distro".to_string(), Value::String(cleaned));
                }
                None => {
                    violations.push(Violation::new(
                        "os.distro",
                        format!(
                            "{s:?} is not a distribution this node recognises; \
                             family cannot be derived"
                        ),
                    ));
                    map.insert("distro".to_string(), Value::String(cleaned));
                }
            }
        }
        // Explicitly "unknown" — leave it, and leave `family` unset.
        Some(_) => {}
        None => {
            if let Some(v) = distro.as_ref()
                && !v.is_null()
            {
                violations.push(Violation::new(
                    "os.distro",
                    format!("must be a string, found {}", type_name(v)),
                ));
            }
        }
    }

    for key in ["version", "codename", "kernel", "arch"] {
        let Some(value) = map.get_mut(key) else {
            continue;
        };
        match value.as_str() {
            Some(s) => *value = Value::String(s.trim().to_string()),
            None if value.is_null() => {}
            None => violations.push(Violation::new(
                format!("os.{key}"),
                format!("must be a string, found {}", type_name(value)),
            )),
        }
    }

    // A `family` left with no `distro` to derive it from could not be promoted
    // (it is a lineage name, or one we don't recognise), so it is a claim we
    // cannot check. Drop it rather than let it drive policy or grouping.
    if missing_or_unknown(map, "distro")
        && let Some(family) = map.get("family").and_then(Value::as_str)
        && !is_unknown(family)
    {
        violations.push(Violation::new(
            "os.family",
            format!(
                "{family:?} given without an os.distro to derive it from; \
                 state os.distro and family will follow"
            ),
        ));
        map.remove("family");
    }
}

/// Report a frame's problems without changing it.
pub fn validate(frame: &Value) -> Vec<Violation> {
    let mut copy = frame.clone();
    normalize(&mut copy)
}

/// Render violations as a correction the planner can hand back to the model.
pub fn correction(violations: &[Violation]) -> String {
    let listed = violations
        .iter()
        .map(|v| format!("  - {v}"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "Your context_update was rejected and has NOT been stored, because it \
         describes the host incorrectly:\n{listed}\n\
         Re-state the frame using the documented keys. Give `os.distro` as the \
         distribution name (for example `ubuntu`); do not state `os.family`, \
         which the node derives."
    )
}

fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The exact production frame that rendered Ubuntu 22.04 as "Debian 22.04".
    #[test]
    fn family_is_derived_from_distro_not_trusted() {
        let mut frame = json!({
            "os": {"distro": "ubuntu", "family": "debian", "version": "22.04"},
            "pkg_manager": "apt",
            "init": "systemd",
            "container": false,
        });
        let v = normalize(&mut frame);
        assert!(v.is_empty(), "well-formed frame reported {v:?}");
        assert_eq!(frame["os"]["family"], "debian");
    }

    /// A model that states the *wrong* family gets corrected, not obeyed.
    #[test]
    fn a_contradictory_family_is_overwritten() {
        let mut frame = json!({"os": {"distro": "ubuntu", "family": "rhel"}});
        assert!(normalize(&mut frame).is_empty());
        assert_eq!(frame["os"]["family"], "debian");
    }

    /// The other observed shape: `family` used as the distro name, no `distro`.
    #[test]
    fn family_used_as_distro_is_promoted() {
        let mut frame = json!({"family": "ubuntu", "version": "22.04"});
        let v = normalize(&mut frame);
        assert!(v.is_empty(), "promotion should not be a violation: {v:?}");
        assert_eq!(frame["os"]["distro"], "ubuntu");
        assert_eq!(frame["os"]["family"], "debian");
    }

    #[test]
    fn an_unknown_distro_is_rejected_not_guessed() {
        let mut frame = json!({"os": {"distro": "plan9"}});
        let v = normalize(&mut frame);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].path, "os.distro");
        // Left as stated, so the operator can see what the model claimed.
        assert_eq!(frame["os"]["distro"], "plan9");
    }

    #[test]
    fn a_family_with_no_distro_is_dropped() {
        let mut frame = json!({"os": {"family": "debian", "version": "12"}});
        let v = normalize(&mut frame);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].path, "os.family");
        assert!(frame["os"].get("family").is_none());
    }

    #[test]
    fn wrong_types_are_reported() {
        let mut frame = json!({"os": {"distro": "ubuntu", "version": 2204}, "container": "no"});
        let v = normalize(&mut frame);
        let paths: Vec<&str> = v.iter().map(|x| x.path.as_str()).collect();
        assert!(paths.contains(&"os.version"), "{v:?}");
        assert!(paths.contains(&"container"), "{v:?}");
    }

    #[test]
    fn unknown_top_level_keys_are_allowed() {
        // The frame is meant to grow; only defined keys are constrained.
        let mut frame = json!({"os": {"distro": "alpine"}, "services": ["nginx"], "role": "edge"});
        assert!(normalize(&mut frame).is_empty());
    }

    #[test]
    fn a_non_object_frame_is_replaced() {
        let mut frame = json!("ubuntu 22.04");
        let v = normalize(&mut frame);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].path, "$");
        assert!(frame.is_object());
    }

    #[test]
    fn tokens_are_lowercased_and_trimmed() {
        let mut frame =
            json!({"os": {"distro": "  Ubuntu "}, "pkg_manager": " APT ", "init": "systemd"});
        assert!(normalize(&mut frame).is_empty());
        assert_eq!(frame["os"]["distro"], "ubuntu");
        assert_eq!(frame["pkg_manager"], "apt");
    }

    #[test]
    fn an_invented_package_manager_is_a_violation() {
        // Grouping by pkg_manager means a typo splits one system type in two.
        let mut frame = json!({"os": {"distro": "ubuntu"}, "pkg_manager": "aptitude"});
        let v = normalize(&mut frame);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].path, "pkg_manager");
    }

    #[test]
    fn validate_does_not_mutate() {
        let frame = json!({"os": {"distro": "ubuntu", "family": "rhel"}});
        let _ = validate(&frame);
        assert_eq!(frame["os"]["family"], "rhel");
    }

    #[test]
    fn correction_names_every_violation() {
        let v = vec![
            Violation::new("os.distro", "nope"),
            Violation::new("init", "also nope"),
        ];
        let text = correction(&v);
        assert!(text.contains("os.distro: nope"));
        assert!(text.contains("init: also nope"));
    }
}
