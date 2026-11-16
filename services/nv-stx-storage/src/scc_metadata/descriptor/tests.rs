#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11

use super::*;
use serde_json::json;

/// The SHA-256 of the JCS bytes of [`scopes`], computed outside Rust (Python `json.dumps(sort_keys=True,
/// separators=(",", ":"))` + `hashlib.sha256`), so the admit's own digest is checked against an independent oracle.
const SCOPES_DIGEST: &str = "5bf3bef28ad41bb7fb5a3bf2f6709eb5ad659bd780ef6ca2fe0d67586be76140";

/// A probe-like `bucket_binding` schema: `mode` required, `max_id_len` optional.
fn scopes() -> Value {
    json!([{"scope": "bucket_binding", "schema": {
    "additionalProperties": false, "type": "object", "required": ["mode"],
    "properties": {
        "max_id_len": {"maximum": 256, "minimum": 4, "type": "integer"},
        "mode": {"enum": ["enforce", "observe"], "maxLength": 7, "type": "string"}
    }}}])
}

fn descriptor_bytes(scopes: &Value, digest: &str, configless: bool) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "descriptor_version": "1", "schema_version": "1", "schema_digest": format!("sha256:{digest}"),
        "package_id": "pdk-probe", "required_features": [], "fields": [], "callbacks": [],
        "configless": configless, "scopes": scopes,
    }))
    .unwrap()
}

fn staged() -> StagedDescriptor {
    StagedDescriptor::admit(&descriptor_bytes(&scopes(), SCOPES_DIGEST, false)).unwrap()
}

fn hex(d: [u8; 32]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// ALLOW: a descriptor whose digest is its scopes' JCS digest is admitted and pins that digest. The configless
/// release descriptor admits with the configless scopes digest MD names (`nv-stx-package`'s JCS, another oracle).
#[test]
fn s27_a_descriptor_whose_digest_is_its_scopes_is_admitted() {
    assert_eq!(hex(staged().schema_digest()), SCOPES_DIGEST);
    let configless_scopes = json!([{"scope": "bucket_binding",
        "schema": {"additionalProperties": false, "type": "object"}}]);
    let cfg = hex(nv_stx_metadata::records::binding_settings::CONFIGLESS_SCOPES_SHA256);
    let d = StagedDescriptor::admit(&descriptor_bytes(&configless_scopes, &cfg, true)).unwrap();
    assert_eq!(hex(d.schema_digest()), cfg);
}

/// DENY: a digest that is not the scopes' digest, a descriptor outside the lint subset and bytes that are not JSON are
/// start errors.
#[test]
fn s27_a_wrong_digest_a_callback_or_not_json_is_refused() {
    let wrong = "ab".repeat(32);
    let e = StagedDescriptor::admit(&descriptor_bytes(&scopes(), &wrong, false)).unwrap_err();
    assert!(e.starts_with("schema_digest_mismatch"), "{e}");
    let mut v: Value =
        serde_json::from_slice(&descriptor_bytes(&scopes(), SCOPES_DIGEST, false)).unwrap();
    v["callbacks"] = json!([{"name": "x"}]);
    assert!(StagedDescriptor::admit(&serde_json::to_vec(&v).unwrap()).is_err());
    assert!(StagedDescriptor::admit(b"{not json").is_err());
}

/// ALLOW: valid settings are stored canonical (keys sorted, no spaces) under the descriptor's digest, and MD's own
/// canonical check accepts the bytes.
#[test]
fn s27_valid_settings_are_stored_canonical_under_the_descriptors_digest() {
    let d = staged();
    let sent = json!({"mode": "observe", "max_id_len": 16});
    let (digest, settings) = binding_settings(Some(&d), Some(sent)).unwrap();
    assert_eq!(hex(digest), SCOPES_DIGEST);
    let bytes = settings.unwrap();
    assert_eq!(bytes, br#"{"max_id_len":16,"mode":"observe"}"#);
    nv_stx_metadata::records::binding_settings::check_settings(&bytes, &digest).unwrap();
}

/// DENY: a value outside the schema, an undeclared field, a non-integer and missing required settings are refused,
/// each with its SEAM-17 code.
#[test]
fn s27_settings_the_schema_refuses_are_refused() {
    let d = staged();
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let refused = |v: Option<Value>| binding_settings(Some(&d), v).unwrap_err();
    assert_eq!(refused(Some(json!({"mode": "loud"}))), invalid);
    assert_eq!(
        refused(Some(json!({"mode": "observe", "extra": 1}))),
        invalid
    );
    assert_eq!(
        refused(Some(json!({"mode": "observe", "max_id_len": 2}))),
        invalid
    );
    assert_eq!(
        refused(Some(json!({"mode": "observe", "max_id_len": "16"}))),
        nv_stx_errors::mgt::MGT_FIELD_NOT_INTEGER
    );
    // absent settings are the empty object: the required `mode` refuses them
    assert_eq!(refused(None), invalid);
    assert_eq!(refused(Some(json!(["mode"]))), invalid);
}

/// DENY: a release that declares a `validate` callback for the binding scope gets no settings stored, valid ones
/// included, until the broker can run the callback (SEAM-17 INV-MGT-39, CT-MGT-39's refusal half). ALLOW: the same
/// write under the same schema without the callback is accepted.
#[test]
fn s27_a_declared_validate_callback_refuses_the_settings_write() {
    let mut v: Value =
        serde_json::from_slice(&descriptor_bytes(&scopes(), SCOPES_DIGEST, false)).unwrap();
    v["callbacks"] = json!([{"name": "check_mode", "kind": "validate", "scope": "bucket_binding",
        "input_schema_digest": format!("sha256:{}", "ab".repeat(32)),
        "output_schema_digest": format!("sha256:{}", "cd".repeat(32)), "dependencies": []}]);
    // the callbacks are not in the scopes digest (SEAM-17 R1): the same digest admits
    let with_cb = StagedDescriptor::admit(&serde_json::to_vec(&v).unwrap()).unwrap();
    let write = || Some(json!({"mode": "observe"}));
    assert_eq!(
        binding_settings(Some(&with_cb), write()),
        Err(nv_stx_errors::mgt::MGT_VALIDATION_UNAVAILABLE)
    );
    assert_eq!(
        binding_settings(Some(&with_cb), None),
        Err(nv_stx_errors::mgt::MGT_VALIDATION_UNAVAILABLE)
    );
    let (_, stored) = binding_settings(Some(&staged()), write()).unwrap();
    assert_eq!(stored.as_deref(), Some(&br#"{"mode":"observe"}"#[..]));
}

/// DENY + ALLOW: with no descriptor (a configless release) or a configless one, a binding carries no settings and a
/// request that sends some is refused.
#[test]
fn s27_a_configless_release_takes_no_settings() {
    assert_eq!(binding_settings(None, None), Ok(([0; 32], None)));
    assert_eq!(
        binding_settings(None, Some(json!({}))),
        Err(nv_stx_errors::mgt::MGT_FIELD_INVALID)
    );
    let configless_scopes = json!([{"scope": "bucket_binding",
        "schema": {"additionalProperties": false, "type": "object"}}]);
    let cfg = nv_stx_metadata::records::binding_settings::CONFIGLESS_SCOPES_SHA256;
    let d =
        StagedDescriptor::admit(&descriptor_bytes(&configless_scopes, &hex(cfg), true)).unwrap();
    assert_eq!(binding_settings(Some(&d), None), Ok((cfg, None)));
    assert_eq!(
        binding_settings(Some(&d), Some(json!({"mode": "observe"}))),
        Err(nv_stx_errors::mgt::MGT_FIELD_INVALID)
    );
}

use nv_stx_mgmt_api::pcfg::settings::Change;

fn set(path: &str, value: Value) -> Change {
    Change::Set {
        path: path.into(),
        value,
    }
}

fn unset(path: &str) -> Change {
    Change::Unset { path: path.into() }
}

/// S2.7 task 3 slice 4, ALLOW: a set merges into the stored values and the candidate is stored canonical, counting one
/// changed path; an unset removes the field again; a set to the stored value is the same bytes with no changed path (so
/// CP-019 writes no generation); MD's canonical check accepts every result.
#[test]
fn s27g_a_patch_merges_validates_and_counts_changed_values() {
    let d = staged();
    let digest = d.schema_digest();
    let stored = br#"{"mode":"observe"}"#;
    let (a, n) = binding_patch(
        Some(&d),
        &digest,
        Some(stored),
        &[set("/max_id_len", json!(16))],
    )
    .unwrap();
    let a = a.unwrap();
    assert_eq!(a, br#"{"max_id_len":16,"mode":"observe"}"#);
    assert_eq!(n, 1);
    nv_stx_metadata::records::binding_settings::check_settings(&a, &digest).unwrap();
    let (b, n) = binding_patch(Some(&d), &digest, Some(&a), &[unset("/max_id_len")]).unwrap();
    assert_eq!(b.as_deref(), Some(&stored[..]));
    assert_eq!(n, 1);
    let (c, n) = binding_patch(
        Some(&d),
        &digest,
        Some(stored),
        &[set("/mode", json!("observe")), unset("/max_id_len")],
    )
    .unwrap();
    assert_eq!((c.as_deref(), n), (Some(&stored[..]), 0));
    // the stored values are read, never replaced: an omitted field keeps its value
    let (e, n) = binding_patch(
        Some(&d),
        &digest,
        Some(&a),
        &[set("/mode", json!("enforce"))],
    )
    .unwrap();
    assert_eq!(e.unwrap(), br#"{"max_id_len":16,"mode":"enforce"}"#);
    assert_eq!(n, 1);
}

/// S2.7 task 3 slice 4, DENY: a value the schema refuses (`MGT_FIELD_INVALID`), a non-integer (`MGT_FIELD_NOT_INTEGER`),
/// an unset of a required field, a path naming nothing or the root, a duplicate (`MGT_PATCH_PATH_INVALID`), a change
/// of a configless binding, a pinned schema whose descriptor this node does not hold (`EXT_PROVIDER_MISSING`), and a
/// release declaring a validate callback (`MGT_VALIDATION_UNAVAILABLE`). ALLOW pair: a configless binding's empty change
/// list changes nothing.
#[test]
fn s27g_a_patch_the_descriptor_refuses_is_refused() {
    use nv_stx_errors::{ext, mgt};
    let d = staged();
    let digest = d.schema_digest();
    let stored = Some(&br#"{"mode":"observe"}"#[..]);
    let refused =
        |changes: &[Change]| binding_patch(Some(&d), &digest, stored, changes).unwrap_err();
    assert_eq!(
        refused(&[set("/mode", json!("turbo"))]),
        mgt::MGT_FIELD_INVALID
    );
    assert_eq!(
        refused(&[set("/max_id_len", json!(3.5))]),
        mgt::MGT_FIELD_NOT_INTEGER
    );
    assert_eq!(refused(&[unset("/mode")]), mgt::MGT_FIELD_INVALID);
    for bad in [
        vec![set("/nope", json!(1))],
        vec![set("", json!({}))],
        vec![unset("/mode"), unset("/mode")],
    ] {
        assert_eq!(refused(&bad), mgt::MGT_PATCH_PATH_INVALID, "{bad:?}");
    }
    let cfg = nv_stx_metadata::records::binding_settings::CONFIGLESS_SCOPES_SHA256;
    assert_eq!(
        binding_patch(Some(&d), &cfg, None, &[set("/mode", json!("observe"))]),
        Err(mgt::MGT_FIELD_INVALID)
    );
    assert_eq!(binding_patch(Some(&d), &cfg, None, &[]), Ok((None, 0)));
    // a binding pinning another schema, or a node with no descriptor
    let other = [0xab; 32];
    for desc in [Some(&d), None] {
        assert_eq!(
            binding_patch(desc, &other, stored, &[set("/mode", json!("observe"))]),
            Err(ext::EXT_PROVIDER_MISSING)
        );
    }
    let mut v: Value =
        serde_json::from_slice(&descriptor_bytes(&scopes(), SCOPES_DIGEST, false)).unwrap();
    v["callbacks"] = json!([{"name": "check_mode", "kind": "validate", "scope": "bucket_binding",
        "input_schema_digest": format!("sha256:{}", "ab".repeat(32)),
        "output_schema_digest": format!("sha256:{}", "cd".repeat(32)), "dependencies": []}]);
    let with_cb = StagedDescriptor::admit(&serde_json::to_vec(&v).unwrap()).unwrap();
    assert_eq!(
        binding_patch(
            Some(&with_cb),
            &digest,
            stored,
            &[set("/mode", json!("enforce"))]
        ),
        Err(mgt::MGT_VALIDATION_UNAVAILABLE)
    );
}

/// The staged descriptor built from `value` directly, skipping admission: the lint refuses every secret form today,
/// so the fail-closed check behind it is reachable only so (ruling R27 item 5).
fn unadmitted(value: Value) -> StagedDescriptor {
    let byte_len = serde_json::to_vec(&value).unwrap().len();
    StagedDescriptor {
        value,
        byte_len,
        package: "pdk-probe".to_owned(),
        schema_digest: hex_digest(SCOPES_DIGEST),
    }
}

fn hex_digest(text: &str) -> [u8; 32] {
    super::super::plugin_binding::sha256_text(&format!("sha256:{text}")).unwrap()
}

/// DENY (ruling R27 item 5): a pinned descriptor with a secret field refuses every PATCH `ERR_FEATURE_PLANNED` before
/// any value is merged, even an empty change list: a non-plain `fields` entry (or one with no sensitivity), and in the
/// `bucket_binding` schema a `writeOnly`, a `format` of `nv-stx-secret-ref` or an `x-nv-stx-secret*` keyword.
/// PRESERVE: the same descriptor without them still patches, and a property merely named `format` is no secret.
#[test]
fn s27g_a_descriptor_with_a_secret_field_refuses_the_patch() {
    let base: Value =
        serde_json::from_slice(&descriptor_bytes(&scopes(), SCOPES_DIGEST, false)).unwrap();
    let digest = hex_digest(SCOPES_DIGEST);
    let stored = Some(&br#"{"mode":"observe"}"#[..]);
    let change = [set("/mode", json!("enforce"))];
    let mode = "/scopes/0/schema/properties/mode";
    let mut variants: Vec<Value> = Vec::new();
    for fields in [
        json!([{"field_id": "token", "sensitivity": "secret_reference"}]),
        json!([{"field_id": "token"}]),
    ] {
        let mut v = base.clone();
        v["fields"] = fields;
        variants.push(v);
    }
    for (key, value) in [
        ("writeOnly", json!(true)),
        ("format", json!("nv-stx-secret-ref")),
        ("x-nv-stx-secret", json!(true)),
    ] {
        let mut v = base.clone();
        v.pointer_mut(mode).unwrap()[key] = value;
        variants.push(v);
    }
    for v in variants {
        let d = unadmitted(v.clone());
        assert!(d.has_secret_field(), "{v}");
        for changes in [&change[..], &[]] {
            assert_eq!(
                binding_patch(Some(&d), &digest, stored, changes),
                Err(nv_stx_errors::err::ERR_FEATURE_PLANNED),
                "{v}"
            );
        }
    }
    // PRESERVE: plain fields and a property named `format` are no secret; the patch proceeds
    let mut plain = base.clone();
    plain["fields"] = json!([{"field_id": "mode", "sensitivity": "plain"}]);
    assert!(!unadmitted(plain).has_secret_field());
    let mut named = base.clone();
    named.pointer_mut("/scopes/0/schema/properties").unwrap()["format"] =
        json!({"type": "string", "maxLength": 8});
    assert!(!unadmitted(named).has_secret_field());
    let d = unadmitted(base);
    assert!(!d.has_secret_field());
    let (next, count) = binding_patch(Some(&d), &digest, stored, &change).unwrap();
    assert_eq!(
        (next.as_deref(), count),
        (Some(&br#"{"mode":"enforce"}"#[..]), 1)
    );
}
