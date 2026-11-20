#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11

use super::*;
use serde_json::json;

const NS: [u8; 16] = [0x22; 16];
const BUCKET: [u8; 16] = [0x91; 16];
const RELEASE: [u8; 32] = [0xab; 32];

/// The verified chain a create names.
fn chain() -> nv_stx_types::NamespaceScope {
    nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes(NS).unwrap(),
    }
}

/// A site with no callback runner (a bed `[dev_gate]` start).
fn bed() -> CallbackSite<'static> {
    CallbackSite {
        runner: None,
        release: RELEASE,
        scope: chain(),
        bucket: BUCKET,
        policy_generation: 7,
    }
}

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
    let (digest, settings) = binding_settings(Some(&d), Some(sent), &bed()).unwrap();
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
    let refused = |v: Option<Value>| binding_settings(Some(&d), v, &bed()).unwrap_err();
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
/// included, where this build has no runner for it (a bed start; SEAM-17 INV-MGT-39). ALLOW: the same write under the
/// same schema without the callback is accepted.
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
        binding_settings(Some(&with_cb), write(), &bed()),
        Err(nv_stx_errors::mgt::MGT_VALIDATION_UNAVAILABLE)
    );
    // (S2.8) the schema runs first: a candidate it refuses never reaches the callback
    assert_eq!(
        binding_settings(Some(&with_cb), None, &bed()),
        Err(nv_stx_errors::mgt::MGT_FIELD_INVALID)
    );
    let (_, stored) = binding_settings(Some(&staged()), write(), &bed()).unwrap();
    assert_eq!(stored.as_deref(), Some(&br#"{"mode":"observe"}"#[..]));
}

/// The probe-like descriptor declaring a `validate` callback `check_mode` for the binding scope.
fn with_callback() -> StagedDescriptor {
    let mut v: Value =
        serde_json::from_slice(&descriptor_bytes(&scopes(), SCOPES_DIGEST, false)).unwrap();
    v["callbacks"] = json!([{"name": "check_mode", "kind": "validate", "scope": "bucket_binding",
        "input_schema_digest": format!("sha256:{}", "ab".repeat(32)),
        "output_schema_digest": format!("sha256:{}", "cd".repeat(32)), "dependencies": []}]);
    StagedDescriptor::admit(&serde_json::to_vec(&v).unwrap()).unwrap()
}

/// One question a runner was asked: the release, the namespace and the candidate's fields.
type Asked = ([u8; 32], [u8; 16], Vec<String>);

/// A callback runner answering `answer`, recording each question it was asked.
struct Stub {
    answer: Result<ValidateVerdict, ExtError>,
    asked: std::sync::Mutex<Vec<Asked>>,
}

impl Stub {
    fn new(answer: Result<ValidateVerdict, ExtError>) -> Self {
        Self {
            answer,
            asked: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl SettingsCallback for Stub {
    fn validate(
        &self,
        release: [u8; 32],
        namespace: [u8; 16],
        query: &ValidateQuery,
    ) -> Result<ValidateVerdict, ExtError> {
        self.asked.lock().unwrap().push((
            release,
            namespace,
            query.fields().map(str::to_owned).collect(),
        ));
        self.answer.clone()
    }
}

fn site(runner: &Stub) -> CallbackSite<'_> {
    CallbackSite {
        runner: Some(runner),
        ..bed()
    }
}

/// S2.8 (SEAM-17 §3.16.6 step 8, INV-MGT-39). ALLOW: a declared `validate` callback that answers VALID lets the
/// schema-valid settings be stored canonical; it was asked once, for the pinned release in the create's namespace,
/// with the candidate's fields. DENY: an INVALID verdict refuses the write `MGT_FIELD_INVALID`; a callback that fails
/// (a timeout, a crash, no worker) refuses it `MGT_VALIDATION_UNAVAILABLE`; a candidate the schema refuses never
/// reaches the callback.
#[test]
fn s28_a_declared_validate_callback_decides_the_settings_write() {
    let d = with_callback();
    let write = || Some(json!({"max_id_len": 8, "mode": "observe"}));
    // ALLOW
    let valid = Stub::new(Ok(ValidateVerdict::Valid));
    let (digest, stored) = binding_settings(Some(&d), write(), &site(&valid)).unwrap();
    assert_eq!(digest, d.schema_digest());
    assert_eq!(
        stored.as_deref(),
        Some(&br#"{"max_id_len":8,"mode":"observe"}"#[..])
    );
    assert_eq!(
        *valid.asked.lock().unwrap(),
        vec![(
            RELEASE,
            NS,
            vec!["max_id_len".to_owned(), "mode".to_owned()]
        )]
    );
    // DENY: the callback's own refusal
    let invalid = Stub::new(Ok(ValidateVerdict::Invalid(vec![
        nv_stx_extension::rpc::callback::Finding {
            field_id: "mode".into(),
            code: "NOT_FOR_THIS_BUCKET".into(),
            message: "observe is not allowed here".into(),
        },
    ])));
    assert_eq!(
        binding_settings(Some(&d), write(), &site(&invalid)),
        Err(nv_stx_errors::mgt::MGT_FIELD_INVALID)
    );
    // DENY: a callback that does not answer is never a pass
    for e in [
        ExtError::HookTimeout,
        ExtError::ProviderUnavailable,
        ExtError::HookError,
    ] {
        let failed = Stub::new(Err(e));
        assert_eq!(
            binding_settings(Some(&d), write(), &site(&failed)),
            Err(nv_stx_errors::mgt::MGT_VALIDATION_UNAVAILABLE),
            "{e:?}"
        );
    }
    // the schema runs first: a refused candidate never reaches the callback
    let unasked = Stub::new(Ok(ValidateVerdict::Valid));
    assert_eq!(
        binding_settings(
            Some(&d),
            Some(json!({"mode": "observe", "extra": 1})),
            &site(&unasked)
        ),
        Err(nv_stx_errors::mgt::MGT_FIELD_INVALID)
    );
    assert!(unasked.asked.lock().unwrap().is_empty());
}

/// S2.8, review H1 (XO ordering test, `plugin_binding::grant_then_settings`, the step `create_binding` runs). DENY:
/// a create with no grant on its namespace (the live view holds no Active namespace of that scope; another tenant's
/// scope over a live namespace; this instance not admitted) is refused concealed, `ERR_CONCEALED_NOT_FOUND`, before
/// the release's validate callback is asked: the runner, the resolver's only way to start a preview worker, is never
/// called. ALLOW: with the grant, the callback is asked once, for the pinned release in the granted namespace, and
/// its VALID verdict stores the settings under the grant's scope and the live policy generation.
#[test]
fn s28_h1_a_create_without_a_grant_is_refused_before_any_callback_runs() {
    use crate::scc_metadata::plugin_binding::{create_input, grant_then_settings};
    use crate::scc_metadata::tests::{
        admitted_live, binding_body, binding_request, grant_local, grant_scope,
    };
    let d = with_callback();
    let local = grant_local();
    let body = binding_body(r#"[{"hook":"put.admit","mode":"sync","deadline_ms":5}]"#).replace(
        r#""subscriptions""#,
        r#""settings":{"mode":"observe"},"subscriptions""#,
    );
    let input = || create_input(&binding_request(&body)).unwrap();
    assert_eq!(input().scope, grant_scope());
    let deadline = || {
        nv_stx_errors::Deadline::after(std::time::Instant::now(), std::time::Duration::from_secs(2))
    };
    let runner = Stub::new(Ok(ValidateVerdict::Valid));
    let run = |live: &crate::scc_metadata::ProfileLive,
               i: &mut crate::scc_metadata::plugin_binding::CreateInput| {
        grant_then_settings(
            live,
            &local,
            i,
            deadline(),
            Some(&d),
            Some(&runner),
            RELEASE,
        )
    };
    // DENY: a namespace the live view does not hold (unknown, another tenant's or not Active)
    let mut other_ns = input();
    other_ns.scope.namespace = nv_stx_types::id::NamespaceId::from_bytes([0x82; 16]).unwrap();
    // DENY: another tenant's scope, over the live namespace (the kernel's grant refuses the mismatch)
    let mut other_tenant = input();
    other_tenant.scope.tenant = nv_stx_types::id::TenantId::from_bytes([0x62; 16]).unwrap();
    let denied = [
        (admitted_live(other_ns.scope), other_ns),
        (admitted_live(grant_scope()), other_tenant),
        (
            crate::scc_metadata::ProfileLive {
                admission: None,
                ..admitted_live(grant_scope())
            },
            input(),
        ),
    ];
    for (i, (live, mut create)) in denied.into_iter().enumerate() {
        assert_eq!(
            run(&live, &mut create).err(),
            Some(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND),
            "case {i}"
        );
    }
    assert!(
        runner.asked.lock().unwrap().is_empty(),
        "a callback ran without a grant"
    );
    // ALLOW: the granted create asks the callback once and stores its settings
    let a = run(&admitted_live(grant_scope()), &mut input()).unwrap();
    assert_eq!(a.grant.scope(), grant_scope());
    assert_eq!(a.policy_generation, 5);
    assert_eq!(a.schema_digest, d.schema_digest());
    assert_eq!(a.settings.as_deref(), Some(&br#"{"mode":"observe"}"#[..]));
    assert_eq!(
        *runner.asked.lock().unwrap(),
        vec![(RELEASE, [0x81; 16], vec!["mode".to_owned()])]
    );
}

/// DENY + ALLOW: with no descriptor (a configless release) or a configless one, a binding carries no settings and a
/// request that sends some is refused.
#[test]
fn s27_a_configless_release_takes_no_settings() {
    assert_eq!(binding_settings(None, None, &bed()), Ok(([0; 32], None)));
    assert_eq!(
        binding_settings(None, Some(json!({})), &bed()),
        Err(nv_stx_errors::mgt::MGT_FIELD_INVALID)
    );
    let configless_scopes = json!([{"scope": "bucket_binding",
        "schema": {"additionalProperties": false, "type": "object"}}]);
    let cfg = nv_stx_metadata::records::binding_settings::CONFIGLESS_SCOPES_SHA256;
    let d =
        StagedDescriptor::admit(&descriptor_bytes(&configless_scopes, &hex(cfg), true)).unwrap();
    assert_eq!(binding_settings(Some(&d), None, &bed()), Ok((cfg, None)));
    assert_eq!(
        binding_settings(Some(&d), Some(json!({"mode": "observe"})), &bed()),
        Err(nv_stx_errors::mgt::MGT_FIELD_INVALID)
    );
}
