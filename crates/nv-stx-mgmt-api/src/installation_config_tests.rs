#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11
use super::*;
use serde_json::json;

/// A packed descriptor with `system` scope `schema` (`configless` when the schema is the empty one).
fn desc(schema: Value, configless: bool) -> Value {
    json!({"descriptor_version": "1", "schema_version": "1", "schema_digest": format!("sha256:{}", "ab".repeat(32)),
           "required_features": [], "scopes": [{"scope": "system", "schema": schema}], "fields": [],
           "callbacks": [], "configless": configless})
}

/// cp-023's shape (`tools/xtask/src/provider_nvx.rs` configless_release_descriptor): the empty `system` schema.
fn configless() -> Value {
    desc(
        json!({"additionalProperties": false, "type": "object"}),
        true,
    )
}

/// The tests-only fixture: one declared `system`-scope setting, `level`, an integer 0..=9, and a long `note`.
fn fixture() -> Value {
    desc(
        json!({"type": "object", "additionalProperties": false, "properties": {
            "level": {"type": "integer", "minimum": 0, "maximum": 9},
            "note": {"type": "string", "maxLength": 65536}}}),
        false,
    )
}

fn set(path: &str, value: Value) -> Change {
    Change::Set {
        path: path.to_owned(),
        value,
    }
}

fn run(
    d: &Value,
    current: Option<&Settings>,
    changes: &[Change],
) -> Result<Configured, ConfigRefusal> {
    configure_system(d, 1024, "fixture", current, changes)
}

fn stored(c: Result<Configured, ConfigRefusal>) -> (Settings, Vec<String>) {
    match c.unwrap() {
        Configured::Settings {
            settings,
            changed_paths,
            truncated,
        } => {
            assert!(!truncated);
            (settings, changed_paths)
        }
        Configured::NoOp => panic!("a no-op"),
    }
}

fn refused(code: ErrorCode, pointer: Option<&str>) -> Result<Configured, ConfigRefusal> {
    Err(ConfigRefusal {
        code,
        pointer: pointer.map(str::to_owned),
    })
}

/// ALLOW (nv-stx6 (f)): a declared setting is accepted as the complete candidate, stored canonical with the
/// descriptor's schema digest, and read back equal; a second change merges into it (omitted fields kept) and an unset
/// removes it. The changed paths name the field, never its value.
#[test]
fn a_declared_setting_is_stored_canonical_and_merges() {
    let (s, paths) = stored(run(&fixture(), None, &[set("/level", json!(3))]));
    assert_eq!(s.json(), r#"{"level":3}"#);
    assert_eq!(s.schema_digest(), [0xab; 32]);
    assert_eq!(paths, ["/level"]);
    let (s2, paths) = stored(run(&fixture(), Some(&s), &[set("/note", json!("hi"))]));
    assert_eq!(s2.json(), r#"{"level":3,"note":"hi"}"#);
    assert_eq!(paths, ["/note"]);
    let (s3, _) = stored(run(
        &fixture(),
        Some(&s2),
        &[Change::Unset {
            path: "/level".into(),
        }],
    ));
    assert_eq!(s3.json(), r#"{"note":"hi"}"#);
}

/// The `{}` decision (XO, 24 November 2026): no change is a no-op on a configless descriptor and on the fixture, and
/// never reads the descriptor (an unreadable one still answers no-op); a change to the value already stored is a no-op
/// too.
#[test]
fn no_change_is_a_no_op() {
    for d in [configless(), fixture(), json!("not a descriptor")] {
        assert_eq!(run(&d, None, &[]), Ok(Configured::NoOp));
    }
    let (s, _) = stored(run(&fixture(), None, &[set("/level", json!(3))]));
    assert_eq!(
        run(&fixture(), Some(&s), &[set("/level", json!(3))]),
        Ok(Configured::NoOp)
    );
}

/// DENY (nv-stx6 (f), nv-stx (6)): an undeclared key is MGT_PATCH_PATH_INVALID naming its path; on a configless
/// descriptor (cp-023's) every key is undeclared; a wrong type is MGT_FIELD_INVALID and a fraction for an integer
/// MGT_FIELD_NOT_INTEGER, naming the field. The refusal names the pointer only, never the value.
#[test]
fn undeclared_keys_and_wrong_types_are_refused_naming_the_path() {
    assert_eq!(
        run(&fixture(), None, &[set("/other", json!(1))]),
        refused(mgt::MGT_PATCH_PATH_INVALID, Some("/other"))
    );
    assert_eq!(
        run(&configless(), None, &[set("/level", json!(1))]),
        refused(mgt::MGT_PATCH_PATH_INVALID, Some("/level"))
    );
    // a string for the integer field is the engine's not-an-integer; a number for the string field a wrong type
    let r = run(&fixture(), None, &[set("/level", json!("SENTINEL-9f3a"))]);
    assert_eq!(r, refused(mgt::MGT_FIELD_NOT_INTEGER, Some("/level")));
    assert!(!format!("{r:?}").contains("SENTINEL"));
    assert_eq!(
        run(&fixture(), None, &[set("/note", json!(7))]),
        refused(mgt::MGT_FIELD_INVALID, Some("/note"))
    );
    assert_eq!(
        run(&fixture(), None, &[set("/level", json!(1.5))]),
        refused(mgt::MGT_FIELD_NOT_INTEGER, Some("/level"))
    );
    assert_eq!(
        run(&fixture(), None, &[set("/level", json!(10))])
            .unwrap_err()
            .code,
        mgt::MGT_FIELD_INVALID
    );
}

/// DENY (nv-stx (3), nv-stx6 (c)): a descriptor declaring a secret-bearing field (a non-plain `fields` entry, a
/// `writeOnly`, the secret-reference `format`, an `x-nv-stx-secret*` keyword in the `system` schema) is refused
/// ERR_FEATURE_PLANNED before any value is merged. PRESERVE: the fixture, a `secret`-named plain field, declares none.
#[test]
fn a_secret_bearing_descriptor_is_refused() {
    let mut fields = fixture();
    fields["fields"] = json!([{"id": "level", "sensitivity": "secret_reference"}]);
    let schema = |extra: Value| {
        let mut s = json!({"type": "object", "additionalProperties": false,
                           "properties": {"level": {"type": "string", "maxLength": 64}}});
        for (k, v) in extra.as_object().unwrap() {
            s["properties"]["level"][k] = v.clone();
        }
        desc(s, false)
    };
    for d in [
        fields,
        schema(json!({"writeOnly": true})),
        schema(json!({"format": "nv-stx-secret-ref"})),
        schema(json!({"x-nv-stx-secret": true})),
    ] {
        assert!(declares_secret(&d), "{d}");
        assert_eq!(
            run(&d, None, &[set("/level", json!("x"))]),
            refused(err::ERR_FEATURE_PLANNED, None)
        );
    }
    let plain = desc(
        json!({"type": "object", "additionalProperties": false,
               "properties": {"secret": {"type": "string", "maxLength": 64}}}),
        false,
    );
    assert!(!declares_secret(&plain));
    assert!(!declares_secret(&fixture()));
    assert!(run(&plain, None, &[set("/secret", json!("x"))]).is_ok());
}

/// DENY (nv-stx3's bound, nv-stx6 (d)): canonical settings past 16 KiB are ERR_LIMIT_EXCEEDED; ALLOW: exactly 16 KiB
/// is stored.
#[test]
fn settings_past_16_kib_are_refused() {
    // {"note":"…"} is 11 bytes of wrapper
    let at = "a".repeat(MAX_SETTINGS_BYTES - 11);
    let (s, _) = stored(run(&fixture(), None, &[set("/note", json!(at))]));
    assert_eq!(s.json().len(), MAX_SETTINGS_BYTES);
    let over = "a".repeat(MAX_SETTINGS_BYTES - 10);
    assert_eq!(
        run(&fixture(), None, &[set("/note", json!(over))]),
        refused(err::ERR_LIMIT_EXCEEDED, None)
    );
}

/// DENY (SEAM-17 INV-MGT-39): a declared `validate` callback for the `system` scope is MGT_VALIDATION_UNAVAILABLE: the
/// agent runs none, so values are never accepted without it.
#[test]
fn a_declared_validate_callback_is_unavailable() {
    let mut d = fixture();
    d["callbacks"] = json!([{"name": "check", "kind": "validate", "scope": "system",
        "input_schema_digest": format!("sha256:{}", "ab".repeat(32)),
        "output_schema_digest": format!("sha256:{}", "cd".repeat(32)), "dependencies": []}]);
    assert_eq!(
        run(&d, None, &[set("/level", json!(1))]),
        refused(mgt::MGT_VALIDATION_UNAVAILABLE, None)
    );
}

/// More than 32 changed paths are cut to 32 with the truncated flag.
#[test]
fn changed_paths_are_capped_at_32() {
    let props: Map<String, Value> = (0..40)
        .map(|i| (format!("b{i:02}"), json!({"type": "boolean"})))
        .collect();
    let d = desc(
        json!({"type": "object", "additionalProperties": false, "properties": props}),
        false,
    );
    let changes: Vec<Change> = (0..40)
        .map(|i| set(&format!("/b{i:02}"), json!(true)))
        .collect();
    let Ok(Configured::Settings {
        changed_paths,
        truncated,
        ..
    }) = run(&d, None, &changes)
    else {
        panic!("not stored")
    };
    assert_eq!(changed_paths.len(), MAX_CHANGED_PATHS);
    assert!(truncated);
    // nv-stx3's SEAM-18 bounds: sorted whatever the request's order, and the first 32 of that order are named
    let reversed: Vec<Change> = changes.into_iter().rev().collect();
    let Ok(Configured::Settings {
        changed_paths: from_reversed,
        truncated,
        ..
    }) = run(&d, None, &reversed)
    else {
        panic!("not stored")
    };
    assert!(truncated);
    assert_eq!(from_reversed, changed_paths);
    let want: Vec<String> = (0..32).map(|i| format!("/b{i:02}")).collect();
    assert_eq!(changed_paths, want);
    // exactly 32 changed: named, not truncated
    let exact: Vec<Change> = (0..32)
        .rev()
        .map(|i| set(&format!("/b{i:02}"), json!(true)))
        .collect();
    let Ok(Configured::Settings {
        changed_paths,
        truncated,
        ..
    }) = run(&d, None, &exact)
    else {
        panic!("not stored")
    };
    assert!(!truncated);
    assert_eq!(changed_paths, want);
}

/// DENY (nv-stx3's SEAM-18 bounds): a changed path over 256 bytes is ERR_LIMIT_EXCEEDED naming it (never cut short in
/// the audit record), and changed paths over 4 KiB in all are ERR_LIMIT_EXCEEDED; ALLOW: a path of exactly 256 bytes.
#[test]
fn changed_paths_past_the_audit_bounds_are_refused() {
    // a nested declared setting whose pointer is 4 segments of 63 or 64 bytes
    let name = |c: char, n: usize| std::iter::repeat_n(c, n).collect::<String>();
    let schema = |leaf: &str| {
        let mut node = json!({"type": "boolean"});
        let mut names = vec![name('a', 63), name('b', 63), name('c', 63), leaf.to_owned()];
        names.reverse();
        for n in names {
            node =
                json!({"type": "object", "additionalProperties": false, "properties": {n: node}});
        }
        node
    };
    let pointer = |leaf: &str| {
        format!(
            "/{}/{}/{}/{leaf}",
            name('a', 63),
            name('b', 63),
            name('c', 63)
        )
    };
    let fits = name('d', 63);
    assert_eq!(pointer(&fits).len(), MAX_CHANGED_PATH_BYTES);
    let d = desc(schema(&fits), false);
    assert!(run(&d, None, &[set(&pointer(&fits), json!(true))]).is_ok());
    let over = name('d', 64);
    assert_eq!(pointer(&over).len(), MAX_CHANGED_PATH_BYTES + 1);
    let d = desc(schema(&over), false);
    assert_eq!(
        run(&d, None, &[set(&pointer(&over), json!(true))]),
        refused(err::ERR_LIMIT_EXCEEDED, Some(&pointer(&over)))
    );
    // 32 paths of 200 bytes: each within the bound, 6.4 KiB in all
    let long: Vec<String> = (0..32)
        .map(|i| format!("{}{i:02}", name('p', 62)))
        .collect();
    let props: Map<String, Value> = long
        .iter()
        .map(|n| {
            (
                n.clone(),
                json!({"type": "object", "additionalProperties": false, "properties": {
                    name('q', 63): {"type": "object", "additionalProperties": false, "properties": {
                        name('r', 63): {"type": "boolean"}}}}}),
            )
        })
        .collect();
    let d = desc(
        json!({"type": "object", "additionalProperties": false, "properties": props}),
        false,
    );
    let changes: Vec<Change> = long
        .iter()
        .map(|n| {
            set(
                &format!("/{n}/{}/{}", name('q', 63), name('r', 63)),
                json!(true),
            )
        })
        .collect();
    assert!(changes.iter().all(|c| match c {
        Change::Set { path, .. } | Change::Unset { path } => path.len() <= MAX_CHANGED_PATH_BYTES,
    }));
    let r = run(&d, None, &changes);
    assert_eq!(r.map_err(|e| e.code), Err(err::ERR_LIMIT_EXCEEDED));
}

/// The wire: `{}` and `{"changes":[]}` are no change; set and unset read; an op of any other shape (a set without a
/// value, an unset with one, an extra member, an unknown op) is refused; an unknown top-level member does not read.
#[test]
fn the_config_changes_wire() {
    let p = |s: &str| serde_json::from_str::<ConfigChanges>(s);
    assert_eq!(p("{}").unwrap().to_changes(), Some(vec![]));
    assert_eq!(p(r#"{"changes":[]}"#).unwrap().to_changes(), Some(vec![]));
    assert_eq!(
        p(r#"{"changes":[{"op":"set","path":"/level","value":3},{"op":"unset","path":"/note"}]}"#)
            .unwrap()
            .to_changes(),
        Some(vec![
            set("/level", json!(3)),
            Change::Unset {
                path: "/note".into()
            }
        ])
    );
    for bad in [
        r#"{"changes":[{"op":"set","path":"/level"}]}"#,
        r#"{"changes":[{"op":"unset","path":"/level","value":1}]}"#,
        r#"{"changes":[{"op":"set","path":"/level","value":1,"x":1}]}"#,
        r#"{"changes":[{"op":"replace","path":"/level","value":1}]}"#,
        r#"{"changes":[{"op":"set","path":7,"value":1}]}"#,
    ] {
        assert_eq!(p(bad).unwrap().to_changes(), None, "{bad}");
    }
    assert!(p(r#"{"changes":[],"settings":{}}"#).is_err());
}

/// Release change (nv-stx (4), nv-stx6 (a)). ALLOW: stored settings the new descriptor declares pass, and empty
/// settings pass a configless one. DENY: a key the new descriptor does not declare refuses the change, naming it
/// (never dropped); a secret-bearing new descriptor is refused.
#[test]
fn a_release_change_revalidates_the_stored_settings() {
    let (s, _) = stored(run(&fixture(), None, &[set("/level", json!(3))]));
    assert_eq!(revalidate(&fixture(), 1024, "fixture", &s), Ok(()));
    let empty = Settings::new("{}".into(), [0xab; 32]).unwrap();
    assert_eq!(revalidate(&configless(), 1024, "fixture", &empty), Ok(()));
    let r = revalidate(&configless(), 1024, "fixture", &s);
    assert_eq!(
        r,
        Err(ConfigRefusal {
            code: mgt::MGT_FIELD_INVALID,
            pointer: Some("/level".into())
        })
    );
    let mut secret = fixture();
    secret["fields"] = json!([{"id": "level", "sensitivity": "secret_reference"}]);
    assert_eq!(
        revalidate(&secret, 1024, "fixture", &s).unwrap_err().code,
        err::ERR_FEATURE_PLANNED
    );
}

/// DENY (review M1; nv-stx3's SEAM-17 field term (a)): a key the caller put INSIDE a set value (an undeclared member
/// of a declared object property) is never echoed: the refusal names the request's own `set` path, so the problem field
/// and the refusal log carry no key taken from a value. A pointer outside every set path (an unset, or the set path
/// itself) is unchanged.
#[test]
fn a_key_inside_a_set_value_is_never_the_refusals_pointer() {
    let d = desc(
        json!({"type": "object", "additionalProperties": false, "properties": {
            "obj": {"type": "object", "additionalProperties": false,
                    "properties": {"a": {"type": "integer", "minimum": 0, "maximum": 9}}}}}),
        false,
    );
    let r = run(&d, None, &[set("/obj", json!({"LEAKKEY-7c1": 1}))]);
    let p = r.as_ref().unwrap_err().pointer.clone();
    assert_eq!(p.as_deref(), Some("/obj"), "{r:?}");
    assert!(!format!("{r:?}").contains("LEAKKEY"));
    // a declared member with a wrong type is also named by the set path, never deeper
    let r = run(&d, None, &[set("/obj", json!({"a": "x"}))]);
    assert_eq!(r.unwrap_err().pointer.as_deref(), Some("/obj"));
    // the set path itself undeclared: named as before
    assert_eq!(
        run(&d, None, &[set("/other", json!(1))])
            .unwrap_err()
            .pointer
            .as_deref(),
        Some("/other")
    );
    // a deeper set path is the caller's own: kept whole
    assert_eq!(
        run(&d, None, &[set("/obj/zz", json!(1))])
            .unwrap_err()
            .pointer
            .as_deref(),
        Some("/obj/zz")
    );
}
