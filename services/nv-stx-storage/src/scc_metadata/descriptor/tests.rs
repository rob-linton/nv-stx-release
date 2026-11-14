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
