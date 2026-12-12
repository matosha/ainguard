//! RFC 7386 JSON merge-patch, used to apply the LLM's `context_update`
//! against the asset's stored context frame.

use serde_json::Value;

/// Apply `patch` to `target` per RFC 7386:
/// objects merge recursively, `null` deletes the key, anything else replaces.
pub fn merge_patch(target: &mut Value, patch: &Value) {
    match (target, patch) {
        (Value::Object(t), Value::Object(p)) => {
            for (k, v) in p {
                if v.is_null() {
                    t.remove(k);
                } else {
                    merge_patch(t.entry(k.clone()).or_insert(Value::Null), v);
                }
            }
        }
        (t, p) => {
            *t = p.clone();
        }
    }
}

/// True when applying `patch` to `target` would change anything
/// (used to decide whether to bump the context-frame version).
pub fn patch_changes(target: &Value, patch: &Value) -> bool {
    match (target, patch) {
        (Value::Object(t), Value::Object(p)) => p.iter().any(|(k, v)| {
            if v.is_null() {
                t.contains_key(k)
            } else {
                match t.get(k) {
                    Some(existing) => patch_changes(existing, v),
                    None => true,
                }
            }
        }),
        (t, p) => t != p,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn merges_objects_recursively() {
        let mut t = json!({"os": {"family": "debian", "version": "11"}, "role": "web"});
        merge_patch(&mut t, &json!({"os": {"version": "12"}}));
        assert_eq!(
            t,
            json!({"os": {"family": "debian", "version": "12"}, "role": "web"})
        );
    }

    #[test]
    fn null_deletes_key() {
        let mut t = json!({"a": 1, "b": 2});
        merge_patch(&mut t, &json!({"a": null}));
        assert_eq!(t, json!({"b": 2}));
    }

    #[test]
    fn scalar_replaces_object() {
        let mut t = json!({"os": {"family": "debian"}});
        merge_patch(&mut t, &json!({"os": "unknown"}));
        assert_eq!(t, json!({"os": "unknown"}));
    }

    #[test]
    fn change_detection() {
        let t = json!({"a": {"b": 1}});
        assert!(!patch_changes(&t, &json!({"a": {"b": 1}})));
        assert!(patch_changes(&t, &json!({"a": {"b": 2}})));
        assert!(patch_changes(&t, &json!({"a": {"c": 1}})));
        assert!(patch_changes(&t, &json!({"a": {"b": null}})));
        assert!(!patch_changes(&t, &json!({"a": {"zz": null}})));
    }
}
