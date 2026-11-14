#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)] // test module; SEAM-01 §3.11

use super::super::{LintedDescriptor, linted_descriptor};
use super::*;
use serde_json::json;

const SCOPE: &str = "bucket_binding";

/// pdk-probe's settings schema (WP-D1-08 task 2, with its step) plus one field of each other admitted kind. Written
/// out here, independently of the `#[config]` macro.
const DESCRIPTOR: &str = r#"{
  "descriptor_version": "1", "schema_version": "1",
  "schema_digest": "sha256:abababababababababababababababababababababababababababababababab",
  "package_id": "p", "required_features": [], "fields": [], "callbacks": [], "configless": false,
  "scopes": [{"scope": "bucket_binding", "schema": {
    "additionalProperties": false, "type": "object", "required": ["max_id_len", "mode"],
    "properties": {
      "max_id_len": {"maximum": 256, "minimum": 4, "type": "integer", "x-nv-stx-step": {"base": "4", "size": "4"}},
      "mode": {"enum": ["enforce", "observe"], "maxLength": 7, "type": "string"},
      "probe_key": {"maxLength": 64, "minLength": 1, "type": "string"},
      "verbose": {"type": "boolean"},
      "ratio": {"type": "string", "maxLength": 16,
                "x-nv-stx-exact-number": {"kind": "decimal", "minimum": "0", "maximum": "1"}},
      "tags": {"type": "array", "maxItems": 2, "items": {"type": "string", "maxLength": 4}},
      "limits": {"type": "object", "additionalProperties": false,
                 "properties": {"rows": {"type": "integer", "minimum": 1, "maximum": 10}}}
    }}}]
}"#;

fn descriptor() -> Value {
    serde_json::from_str(DESCRIPTOR).unwrap()
}

fn with<T>(f: impl FnOnce(LintedDescriptor<'_>) -> T) -> T {
    let d = descriptor();
    f(linted_descriptor(100, &d, "p").unwrap())
}

fn validate(v: Value) -> Result<(), Vec<FieldError>> {
    with(|l| l.validate_settings(SCOPE, &v))
}

fn refused(v: Value) -> Vec<(String, &'static str)> {
    validate(v)
        .unwrap_err()
        .into_iter()
        .map(|e| (e.pointer, e.reason.as_str()))
        .collect()
}

fn set(path: &str, value: Value) -> Change {
    Change::Set {
        path: path.into(),
        value,
    }
}

fn unset(path: &str) -> Change {
    Change::Unset { path: path.into() }
}

/// ALLOW: a candidate on the step grid, within every bound, of every admitted kind.
#[test]
fn a_valid_candidate_passes() {
    for n in [4, 8, 128, 252, 256] {
        assert_eq!(
            validate(json!({"max_id_len": n, "mode": "enforce"})),
            Ok(())
        );
    }
    let full = json!({"max_id_len": 4, "mode": "observe", "probe_key": "team", "verbose": true,
                      "ratio": "0.85", "tags": ["a", "bb"], "limits": {"rows": 10}});
    assert_eq!(validate(full), Ok(()));
}

/// DENY: off the step grid, outside the bounds, of the wrong type, an unknown key and a missing required one, each
/// named by its pointer and a stable reason; the value itself is never in the error.
#[test]
fn each_refusal_names_its_field_and_reason() {
    let base = |k: &str, v: Value| {
        let mut o = json!({"max_id_len": 4, "mode": "enforce"});
        o[k] = v;
        o
    };
    assert_eq!(
        refused(base("max_id_len", json!(5))),
        [("/max_id_len".into(), "step")]
    );
    assert_eq!(
        refused(base("max_id_len", json!(260))),
        [("/max_id_len".into(), "maximum")]
    );
    assert_eq!(
        refused(base("max_id_len", json!(0))),
        [("/max_id_len".into(), "minimum")]
    );
    for wrong in [json!(4.5), json!("4"), json!(true), json!(null), json!(4e0)] {
        let e = validate(base("max_id_len", wrong.clone())).unwrap_err();
        assert_eq!(e.len(), 1, "{wrong}");
        assert_eq!(e[0].reason, Reason::NotAnInteger, "{wrong}");
        assert_eq!(e[0].reason.code(), "MGT_FIELD_NOT_INTEGER");
    }
    assert_eq!(
        refused(base("mode", json!("strict"))),
        [("/mode".into(), "not_in_enum")]
    );
    assert_eq!(
        refused(base("mode", json!(1))),
        [("/mode".into(), "wrong_type")]
    );
    assert_eq!(
        refused(base("probe_key", json!("k".repeat(65)))),
        [("/probe_key".into(), "max_length")]
    );
    assert_eq!(
        refused(base("probe_key", json!(""))),
        [("/probe_key".into(), "min_length")]
    );
    assert_eq!(
        refused(base("verbose", json!("yes"))),
        [("/verbose".into(), "wrong_type")]
    );
    assert_eq!(
        refused(base("ratio", json!("1.5"))),
        [("/ratio".into(), "maximum")]
    );
    assert_eq!(
        refused(base("ratio", json!("0.50"))),
        [("/ratio".into(), "non_canonical")]
    );
    assert_eq!(
        refused(base("tags", json!(["a", "b", "c"]))),
        [("/tags".into(), "max_items")]
    );
    assert_eq!(
        refused(base("tags", json!(["a", "toolong"]))),
        [("/tags/1".into(), "max_length")]
    );
    assert_eq!(
        refused(base("limits", json!({"rows": 11, "cols": 1}))),
        [
            ("/limits/cols".into(), "unknown_field"),
            ("/limits/rows".into(), "maximum")
        ]
    );
    assert_eq!(
        refused(base("other", json!("x"))),
        [("/other".into(), "unknown_field")]
    );
    assert_eq!(
        refused(json!({"max_id_len": 4})),
        [("/mode".into(), "required")]
    );
    assert_eq!(refused(json!([])), [("".into(), "wrong_type")]);
    let e = validate(base("max_id_len", json!(5))).unwrap_err();
    assert_eq!(e[0].reason.code(), "MGT_FIELD_INVALID");
    assert!(
        !format!("{e:?}").contains('5'),
        "no value in the error: {e:?}"
    );
}

/// ALLOW: changes merge into the stored values; omitted fields keep theirs, `unset` removes, nested `set` creates
/// its parent object.
#[test]
fn changes_merge_into_the_stored_values() {
    let current = json!({"max_id_len": 8, "mode": "enforce", "probe_key": "team"});
    let out = with(|l| {
        l.apply_changes(
            SCOPE,
            &current,
            &[
                set("/max_id_len", json!(16)),
                unset("/probe_key"),
                unset("/verbose"),
                set("/limits/rows", json!(3)),
            ],
        )
    })
    .unwrap();
    assert_eq!(
        out,
        json!({"max_id_len": 16, "mode": "enforce", "limits": {"rows": 3}})
    );
    assert_eq!(validate(out), Ok(()));
    // a merge is not a validation: an off-grid set merges, then validation refuses it
    let off = with(|l| l.apply_changes(SCOPE, &current, &[set("/max_id_len", json!(6))])).unwrap();
    assert_eq!(refused(off), [("/max_id_len".into(), "step")]);
}

/// DENY: a bad change list is refused as a whole, by pointer, before anything merges.
#[test]
fn a_bad_change_list_is_refused_whole() {
    let current = json!({"max_id_len": 8, "mode": "enforce"});
    let paths = |changes: &[Change]| -> Vec<(String, &'static str)> {
        with(|l| l.apply_changes(SCOPE, &current, changes))
            .unwrap_err()
            .into_iter()
            .map(|e| {
                assert_eq!(e.reason.code(), "MGT_PATCH_PATH_INVALID");
                (e.pointer, e.reason.as_str())
            })
            .collect()
    };
    for bad in [
        "",
        "/",
        "max_id_len",
        "/nope",
        "/tags/0",
        "/mode/x",
        "/limits/cols",
        "/max~0id",
    ] {
        assert_eq!(
            paths(&[set(bad, json!(1))]),
            [(bad.to_owned(), "path_invalid")],
            "{bad}"
        );
    }
    assert_eq!(
        paths(&[set("/mode", json!("observe")), unset("/mode")]),
        [("/mode".into(), "path_duplicate")]
    );
    assert_eq!(
        paths(&[set("/limits", json!({})), set("/limits/rows", json!(1))]),
        [("/limits/rows".into(), "path_overlap")]
    );
    let many: Vec<Change> = (0..=MAX_CHANGES).map(|_| unset("/verbose")).collect();
    assert_eq!(paths(&many), [("".into(), "too_many_changes")]);
    // an undeclared scope, or stored values that are not an object
    let e = with(|l| l.apply_changes("system", &current, &[])).unwrap_err();
    assert_eq!(e[0].reason, Reason::PathInvalid);
    let e = with(|l| l.apply_changes(SCOPE, &json!([]), &[])).unwrap_err();
    assert_eq!(e[0].reason, Reason::PathInvalid);
}

/// Validation stops at [`MAX_FIELD_ERRORS`].
#[test]
fn errors_are_bounded() {
    let mut o = serde_json::Map::new();
    for i in 0..200 {
        o.insert(format!("x{i}"), json!(1));
    }
    o.insert("max_id_len".into(), json!(4));
    o.insert("mode".into(), json!("enforce"));
    assert_eq!(
        validate(Value::Object(o)).unwrap_err().len(),
        MAX_FIELD_ERRORS
    );
}
