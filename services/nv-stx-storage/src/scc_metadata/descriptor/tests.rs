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

/// (S2.9 G3) One options question a runner was asked: the release, the namespace and the query.
type AskedOptions = ([u8; 32], [u8; 16], OptionsQuery);

/// A callback runner answering `answer` to a validate query and `page` to an options query, recording each question
/// it was asked.
struct Stub {
    answer: Result<ValidateVerdict, ExtError>,
    asked: std::sync::Mutex<Vec<Asked>>,
    page: Result<OptionsPage, ExtError>,
    asked_options: std::sync::Mutex<Vec<AskedOptions>>,
}

impl Stub {
    fn new(answer: Result<ValidateVerdict, ExtError>) -> Self {
        Self {
            answer,
            asked: std::sync::Mutex::new(Vec::new()),
            page: Err(ExtError::ProviderUnavailable),
            asked_options: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// (S2.9 G3) A runner answering `page` to an options query (and no validate verdict).
    fn options(page: Result<OptionsPage, ExtError>) -> Self {
        Self {
            page,
            ..Self::new(Err(ExtError::ProviderUnavailable))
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

    fn options(
        &self,
        release: [u8; 32],
        namespace: [u8; 16],
        query: &OptionsQuery,
    ) -> Result<OptionsPage, ExtError> {
        self.asked_options
            .lock()
            .unwrap()
            .push((release, namespace, query.clone()));
        self.page.clone()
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

/// [`binding_patch`] at a site with no callback runner.
fn patch(
    descriptor: Option<&StagedDescriptor>,
    pinned: &[u8],
    current: Option<&[u8]>,
    changes: &[Change],
) -> Result<(Option<Vec<u8>>, u32), ErrorCode> {
    binding_patch(descriptor, pinned, current, changes, &bed())
}

/// S2.9 G2 (SEAM-17 §3.16.6 step 8, INV-MGT-39, as on create): a PATCH under a declared `validate` callback runs it on
/// the schema-valid merged candidate. ALLOW: a VALID verdict stores the merged settings; the runner was asked once,
/// for the pinned release in the binding's namespace, with every field of the candidate (the stored one included).
/// DENY: INVALID is `MGT_FIELD_INVALID`; a runner that fails is `MGT_VALIDATION_UNAVAILABLE`, as is no runner; a
/// candidate the schema refuses never reaches the callback.
#[test]
fn s29_g2_a_patch_runs_the_declared_validate_callback() {
    let d = with_callback();
    let digest = d.schema_digest();
    let stored = Some(&br#"{"mode":"observe"}"#[..]);
    let change = [set("/max_id_len", json!(8))];
    // ALLOW
    let valid = Stub::new(Ok(ValidateVerdict::Valid));
    let (next, n) = binding_patch(Some(&d), &digest, stored, &change, &site(&valid)).unwrap();
    assert_eq!(
        (next.as_deref(), n),
        (Some(&br#"{"max_id_len":8,"mode":"observe"}"#[..]), 1)
    );
    assert_eq!(
        *valid.asked.lock().unwrap(),
        vec![(
            RELEASE,
            NS,
            vec!["max_id_len".to_owned(), "mode".to_owned()]
        )]
    );
    // DENY: the callback's refusal, a failed callback, no runner
    let invalid = Stub::new(Ok(ValidateVerdict::Invalid(vec![
        nv_stx_extension::rpc::callback::Finding {
            field_id: "max_id_len".into(),
            code: "TOO_SHORT_HERE".into(),
            message: "8 is too short for this bucket".into(),
        },
    ])));
    assert_eq!(
        binding_patch(Some(&d), &digest, stored, &change, &site(&invalid)),
        Err(nv_stx_errors::mgt::MGT_FIELD_INVALID)
    );
    let failed = Stub::new(Err(ExtError::HookTimeout));
    assert_eq!(
        binding_patch(Some(&d), &digest, stored, &change, &site(&failed)),
        Err(nv_stx_errors::mgt::MGT_VALIDATION_UNAVAILABLE)
    );
    assert_eq!(
        patch(Some(&d), &digest, stored, &change),
        Err(nv_stx_errors::mgt::MGT_VALIDATION_UNAVAILABLE)
    );
    // the schema runs first: a refused candidate never reaches the callback
    let unasked = Stub::new(Ok(ValidateVerdict::Valid));
    assert_eq!(
        binding_patch(
            Some(&d),
            &digest,
            stored,
            &[set("/max_id_len", json!(2))],
            &site(&unasked)
        ),
        Err(nv_stx_errors::mgt::MGT_FIELD_INVALID)
    );
    assert!(unasked.asked.lock().unwrap().is_empty());
}

/// S2.7 task 3 slice 4, ALLOW: a set merges into the stored values and the candidate is stored canonical, counting one
/// changed path; an unset removes the field again; a set to the stored value is the same bytes with no changed path (so
/// CP-019 writes no generation); MD's canonical check accepts every result.
#[test]
fn s27g_a_patch_merges_validates_and_counts_changed_values() {
    let d = staged();
    let digest = d.schema_digest();
    let stored = br#"{"mode":"observe"}"#;
    let (a, n) = patch(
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
    let (b, n) = patch(Some(&d), &digest, Some(&a), &[unset("/max_id_len")]).unwrap();
    assert_eq!(b.as_deref(), Some(&stored[..]));
    assert_eq!(n, 1);
    let (c, n) = patch(
        Some(&d),
        &digest,
        Some(stored),
        &[set("/mode", json!("observe")), unset("/max_id_len")],
    )
    .unwrap();
    assert_eq!((c.as_deref(), n), (Some(&stored[..]), 0));
    // the stored values are read, never replaced: an omitted field keeps its value
    let (e, n) = patch(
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
    let refused = |changes: &[Change]| patch(Some(&d), &digest, stored, changes).unwrap_err();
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
        patch(Some(&d), &cfg, None, &[set("/mode", json!("observe"))]),
        Err(mgt::MGT_FIELD_INVALID)
    );
    assert_eq!(patch(Some(&d), &cfg, None, &[]), Ok((None, 0)));
    // a binding pinning another schema, or a node with no descriptor
    let other = [0xab; 32];
    for desc in [Some(&d), None] {
        assert_eq!(
            patch(desc, &other, stored, &[set("/mode", json!("observe"))]),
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
        patch(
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
                patch(Some(&d), &digest, stored, changes),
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
    let (next, count) = patch(Some(&d), &digest, stored, &change).unwrap();
    assert_eq!(
        (next.as_deref(), count),
        (Some(&br#"{"mode":"enforce"}"#[..]), 1)
    );
}

/// (S2.9 G3) The probe-like descriptor declaring a `validate` callback `check_mode` and an `options` callback
/// `mode_choices` for the binding scope.
fn with_options_callback() -> StagedDescriptor {
    let mut v: Value =
        serde_json::from_slice(&descriptor_bytes(&scopes(), SCOPES_DIGEST, false)).unwrap();
    let decl = |name: &str, kind: &str| {
        json!({"name": name, "kind": kind, "scope": "bucket_binding",
            "input_schema_digest": format!("sha256:{}", "ab".repeat(32)),
            "output_schema_digest": format!("sha256:{}", "cd".repeat(32)), "dependencies": []})
    };
    v["callbacks"] = json!([
        decl("check_mode", "validate"),
        decl("mode_choices", "options")
    ]);
    StagedDescriptor::admit(&serde_json::to_vec(&v).unwrap()).unwrap()
}

/// (S2.9 G3) A page of two choices, the second unavailable, with a next cursor.
fn two_choices() -> OptionsPage {
    let choice = |value: &str, label: &str, available: bool, reason: &str| {
        nv_stx_extension::rpc::callback::Choice {
            value: value.into(),
            label: label.into(),
            available,
            reason: reason.into(),
        }
    };
    OptionsPage {
        options: vec![
            choice("enforce", "Enforce", true, ""),
            choice("observe", "Observe only", false, "not on this bucket"),
        ],
        next_cursor: Some("p2".into()),
        options_revision: Some(5),
    }
}

/// (S2.9 G3; SEAM-17 §3.16.7, INV-MGT-39) ALLOW: the declared `options` callback answers the page for a declared field
/// of the binding scope; the runner was asked once, for the pinned release in the binding's namespace, with the
/// broker's scope (the verified chain, the binding's bucket, the pinned schema digest, the live policy generation) and
/// the query as sent. DENY: a field the scope does not declare and a descriptor declaring no options callback are
/// `MGT_FIELD_INVALID` and never reach the runner; a configless binding is `MGT_FIELD_INVALID`; another schema's
/// descriptor or none is `EXT_PROVIDER_MISSING`; no runner and a runner that fails are `MGT_VALIDATION_UNAVAILABLE`,
/// never an empty page.
#[test]
fn s29_g3_a_declared_options_callback_answers_the_fields_choices() {
    let d = with_options_callback();
    let digest = d.schema_digest();
    let query = || OptionsQuery::new("mode", 20).unwrap().search("o").unwrap();
    // ALLOW
    let runner = Stub::options(Ok(two_choices()));
    let page = binding_options(Some(&d), &digest, query(), &site(&runner)).unwrap();
    assert_eq!(page, two_choices());
    let expected = query().scope(CallbackScope {
        authority: 0,
        tenant_id: Some([0x11; 16]),
        namespace_id: Some(NS),
        bucket_id: Some(BUCKET),
        schema_digest: Some(digest),
        policy_generation: 7,
        development_epoch: 0,
    });
    assert_eq!(
        *runner.asked_options.lock().unwrap(),
        vec![(RELEASE, NS, expected)]
    );
    assert!(runner.asked.lock().unwrap().is_empty());
    // DENY: no options for the field; the runner is never asked
    let unasked = Stub::options(Ok(two_choices()));
    for (descriptor, field) in [
        (&d, "level"),
        (&with_callback(), "mode"),
        (&staged(), "mode"),
    ] {
        let q = OptionsQuery::new(field, 20).unwrap();
        assert_eq!(
            binding_options(
                Some(descriptor),
                &descriptor.schema_digest(),
                q,
                &site(&unasked)
            ),
            Err(nv_stx_errors::mgt::MGT_FIELD_INVALID),
            "{field}"
        );
    }
    assert_eq!(
        binding_options(Some(&d), &[0; 32], query(), &site(&unasked)),
        Err(nv_stx_errors::mgt::MGT_FIELD_INVALID)
    );
    // DENY: this node holds no descriptor of the pinned schema
    for descriptor in [None, Some(&d)] {
        assert_eq!(
            binding_options(descriptor, &[0xcd; 32], query(), &site(&unasked)),
            Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING)
        );
    }
    assert!(unasked.asked_options.lock().unwrap().is_empty());
    // DENY: no runner, or a runner that does not answer
    assert_eq!(
        binding_options(Some(&d), &digest, query(), &bed()),
        Err(nv_stx_errors::mgt::MGT_VALIDATION_UNAVAILABLE)
    );
    for e in [
        ExtError::HookTimeout,
        ExtError::HookError,
        ExtError::ProviderUnavailable,
        ExtError::WorkerCrashed,
    ] {
        let failed = Stub::options(Err(e));
        assert_eq!(
            binding_options(Some(&d), &digest, query(), &site(&failed)),
            Err(nv_stx_errors::mgt::MGT_VALIDATION_UNAVAILABLE),
            "{e:?}"
        );
        assert_eq!(failed.asked_options.lock().unwrap().len(), 1, "{e:?}");
    }
    // DENY (G3 condition (c)): one choice whose value the field's schema refuses ("off" is not in `mode`'s enum)
    // refuses the whole page, never a filtered list
    let mut bad = two_choices();
    bad.options[1].value = "off".into();
    let wrong = Stub::options(Ok(bad));
    assert_eq!(
        binding_options(Some(&d), &digest, query(), &site(&wrong)),
        Err(nv_stx_errors::mgt::MGT_VALIDATION_UNAVAILABLE)
    );
}

/// S2.6 run 14 (`nv-stx-plugin dev --session`'s binding, MAJOR): the create body `dev --session` sends for the
/// `plugins/pdk-probe` release, through the steps `create_binding` runs (`create_input`, then `grant_then_settings`),
/// against the exact `config/descriptor.json` that `nv-stx-plugin pack` wrote into run 14's kit probe (591 bytes,
/// release `sha256:142d44b7…`; the probe's `#[config] Settings` require `mode` and `max_id_len` and declare no default).
/// DENY: without `settings` (absent settings are `{}`) the create is refused `MGT_FIELD_INVALID`, a 422 whose
/// `detail_code` is the one `dev --session` reads to name `--config`. ALLOW: the same body with the settings
/// `--config` carries (`nv-stx-plugin`'s `a_config_file_carries_the_bindings_settings_in_the_create_body`) is admitted
/// and stored canonical under the descriptor's digest.
#[test]
fn s26_a_dev_session_bind_body_is_admitted_with_its_settings() {
    use crate::scc_metadata::plugin_binding::{create_input, grant_then_settings, refuse};
    use crate::scc_metadata::tests::{
        RID, admitted_live, binding_request, grant_local, grant_scope,
    };
    const PROBE_DESCRIPTOR: &str = r#"{"callbacks":[],"configless":false,"descriptor_version":"1","fields":[],"package_id":"nv-stx-pdk-probe","required_features":[],"schema_digest":"sha256:b776f36331abffdb797e35a4dd09fb17ac021167dc421f41f7344cc0b7344d50","schema_version":"1","scopes":[{"schema":{"additionalProperties":false,"properties":{"max_id_len":{"maximum":256,"minimum":4,"type":"integer","x-nv-stx-step":{"base":"4","size":"4"}},"mode":{"enum":["enforce","observe"],"maxLength":7,"type":"string"},"probe_key":{"maxLength":64,"type":"string"}},"required":["max_id_len","mode"],"type":"object"},"scope":"bucket_binding"}]}"#;
    const PROBE_RELEASE: &str = "142d44b74a7707d4629d6305b3ef12c7275722fc18549a3c5959c1cc1e786f01";
    let body = |settings: &str| {
        format!(
            r#"{{"installation_id":"in_4hz8hn4f6qm7mfrndrwjr0y87c","release_digest":"sha256:{PROBE_RELEASE}",{settings}"subscriptions":[{{"deadline_ms":2000,"hook":"put.admit","mode":"sync","required":true}},{{"hook":"object.committed","mode":"async","required":false}}]}}"#
        )
    };
    assert_eq!(PROBE_DESCRIPTOR.len(), 591);
    let d = StagedDescriptor::admit(PROBE_DESCRIPTOR.as_bytes()).unwrap();
    let release = hex_digest(PROBE_RELEASE);
    let (live, local) = (admitted_live(grant_scope()), grant_local());
    let admit = |text: &str| {
        let mut input = create_input(&binding_request(text)).unwrap();
        let deadline = nv_stx_errors::Deadline::after(
            std::time::Instant::now(),
            std::time::Duration::from_secs(2),
        );
        grant_then_settings(&live, &local, &mut input, deadline, Some(&d), None, release)
    };
    // DENY: the body without settings
    let code = admit(&body("")).err().unwrap();
    assert_eq!(code, nv_stx_errors::mgt::MGT_FIELD_INVALID);
    let answer = refuse(code, &RID);
    let problem: Value = serde_json::from_slice(&answer.body).unwrap();
    assert_eq!(
        (answer.status, &problem["detail_code"]),
        (422, &json!("MGT_FIELD_INVALID"))
    );
    // ALLOW: the body with the settings `--config` carries
    let a = admit(&body(r#""settings":{"max_id_len":256,"mode":"enforce"},"#))
        .ok()
        .unwrap();
    assert_eq!(
        hex(a.schema_digest),
        "b776f36331abffdb797e35a4dd09fb17ac021167dc421f41f7344cc0b7344d50"
    );
    assert_eq!(
        a.settings.as_deref(),
        Some(&br#"{"max_id_len":256,"mode":"enforce"}"#[..])
    );
}
