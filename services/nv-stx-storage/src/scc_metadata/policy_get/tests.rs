//! S4.18 B3a: storage's `metadata.backup_policy.get` over CP-019's in-memory store and the backup-read world of
//! `test_doubles::backup_read` (nv-stx's CP-005 verify-ids ruling (A), conditions 1 and 2). ALLOW: the tenant's root
//! gets its own policy's IDs, and the answer names exactly `dest_id`, `repository_id` and the public destination
//! profile (the field-list test). DENY: another namespace's policy is the same concealed answer, byte for byte, as a
//! missing policy ID, a non-root member, a stale session and a node-authority principal; a bad request is
//! `ERR_MALFORMED_MESSAGE`; a refused own admission `ERR_DEPENDENCY_UNAVAILABLE`; quorum loss `MD_QUORUM_UNAVAILABLE`.
//! The allowlist names cp-005 under 0x0101 only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::task::{Context, Poll, Waker};

use nv_stx_backup::destination::DestinationProfile;
use nv_stx_cp_019_tikv_metadata::test_doubles::MemPolicyStore;
use nv_stx_cp_019_tikv_metadata::test_doubles::backup_read::{
    BUCKET_NAME, DEST, DEST_B, OTHER, OWNER, POLICY, PSG, fixture, ns_a, ns_b, policy_id,
    put_policy, repository, store,
};
use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};
use nv_stx_mgmt_api::scc::{HOST_METHOD_METADATA_DISPATCH, HOST_METHOD_REPOSITORY_GET, Origin};
use nv_stx_types::id::EgressGrantId;
use nv_stx_types::name::BucketName;

use super::*;
use crate::scc_metadata::tests::clock;

const NOW: i128 = 1_800_000_000_000;
const PREFIX: &str = "backups/a";
const ID: [u8; 16] = [0x41; 16];
/// A policy only namespace B holds.
const POLICY_B: u8 = 0xB3;

fn run<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("an in-memory read waited"),
    }
}

fn profile() -> Vec<u8> {
    nv_stx_backup::destination_codec::encode(&DestinationProfile::development_loopback_v1(
        EgressGrantId::from_bytes([0x49; 16]).unwrap(),
        BucketName::new(BUCKET_NAME).unwrap(),
        PREFIX,
    ))
}

fn world() -> MemPolicyStore {
    let mut m = store(profile(), profile());
    put_policy(&mut m, &ns_b(), POLICY_B, DEST_B, 0xB2);
    m
}

fn principal_of(who: u8, authority: dispatch::AuthorityKind) -> dispatch::PrincipalContext {
    dispatch::PrincipalContext {
        principal_id: vec![who; 16],
        kind: dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: ns_a().tenant.as_bytes().to_vec(),
        credential_id: vec![0x6c; 16],
        credential_generation: 3,
        authority: Some(dispatch::AuthorityScope {
            kind: authority as i32,
            id: vec![0x0c; 16],
        }),
    }
}

/// The get CP-005 sends for `policy` as `who`, as the agent relays it (fields 4 and 14, no field 9).
fn request_for(who: u8, policy: u8) -> DispatchRequest {
    DispatchRequest {
        request_id: ID.to_vec(),
        operation: dispatch::OPERATION_BACKUP_POLICY_GET.into(),
        target_chain: vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: ns_a().tenant.as_bytes().to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: ns_a().namespace.as_bytes().to_vec(),
            },
        ],
        body: format!(r#"{{"policy_id":"{}"}}"#, policy_id(policy).to_text()).into_bytes(),
        deadline_unix_ms: u64::try_from(NOW).unwrap() + 2_000,
        principal: Some(principal_of(who, dispatch::AuthorityKind::Cluster)),
        principal_state_generation: PSG,
        ..Default::default()
    }
}

fn serve_on(m: &MemPolicyStore, admitted: bool, r: &DispatchRequest) -> DispatchResponse {
    let fx = fixture(None, true);
    let deps = Deps {
        store: m,
        stand_ins: &&fx,
        admitted,
    };
    answer(run(serve(&deps, r, clock(NOW, 0))), &ID)
}

fn detail(r: &DispatchResponse) -> String {
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    v["detail_code"].as_str().unwrap_or("").to_owned()
}

/// Condition 1, the field-list test. ALLOW: the root's own policy answers 200 with exactly `dest_id`, `repository_id`
/// and `destination` {`kind`, `bucket`, `prefix`}, the stored values; no credential, account, endpoint, egress grant,
/// path prefix or profile byte is named, and nothing is written (no ETag, no audit reference).
#[test]
fn allow_the_root_gets_exactly_the_ids_and_the_public_profile() {
    let r = serve_on(&world(), true, &request_for(OWNER, POLICY));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.etag_revision, None);
    assert!(r.audit_ref.is_empty());
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    // the ruling's list, spelled out here (never read back from the handler)
    let mut top: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    top.sort_unstable();
    assert_eq!(top, ["dest_id", "destination", "repository_id"]);
    let mut dest: Vec<&str> = v["destination"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    dest.sort_unstable();
    assert_eq!(dest, ["bucket", "kind", "prefix"]);
    let hex: String = DEST.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(v["dest_id"], hex.as_str());
    assert_eq!(v["repository_id"], repository().to_text().as_str());
    assert_eq!(v["destination"]["kind"], "development_loopback");
    assert_eq!(v["destination"]["bucket"], BUCKET_NAME);
    assert_eq!(v["destination"]["prefix"], PREFIX);
    let text = String::from_utf8(r.body.clone()).unwrap();
    for never in [
        "credential",
        "account",
        "endpoint",
        "egress",
        "grant",
        "path_prefix",
        "secret",
        "key",
    ] {
        assert!(!text.contains(never), "{never} in {text}");
    }
}

/// S4.18 B5 (the XO's addition; SEAM-24 INV-BAK-10). DENY a leak: a policy whose stored Destination names a credential
/// (a namespace SecretRef) under `credential_mode` Injected answers exactly the public members, and neither the
/// SecretRef's `ref_id` (as hex in either case, or as its raw bytes) nor its version nor any credential member name
/// appears in the body. ALLOW: the answer is still the 200 with the stored public profile.
#[test]
fn deny_a_destination_credential_never_reaches_the_answer() {
    use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
    use nv_stx_cp_019_tikv_metadata::test_doubles::backup_read::{destination, destination_key};
    use nv_stx_metadata::records::destination::{
        CREDENTIAL_INJECTED, SECRET_SCOPE_NAMESPACE, SecretRef,
    };
    const REF_ID: [u8; 16] = [
        0x5e, 0xc7, 0xe7, 0x01, 0x9a, 0x3b, 0x4c, 0x5d, 0x6e, 0x7f, 0x80, 0x91, 0xa2, 0xb3, 0xc4,
        0xd5,
    ];
    const VERSION: u64 = 424_242;
    let mut m = world();
    let mut dest = destination(DEST, profile());
    dest.credential = Some(SecretRef {
        scope: SECRET_SCOPE_NAMESPACE,
        ref_id: REF_ID.to_vec(),
        version: VERSION,
    });
    dest.credential_mode = CREDENTIAL_INJECTED;
    let key = destination_key(&ns_a(), DEST);
    let value = encode_owned(&ns_a(), &key, &dest).unwrap();
    m.insert(key, value);
    let r = serve_on(&m, true, &request_for(OWNER, POLICY));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let mut top: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    top.sort_unstable();
    assert_eq!(top, ["dest_id", "destination", "repository_id"]);
    let mut inner: Vec<&str> = v["destination"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    inner.sort_unstable();
    assert_eq!(inner, ["bucket", "kind", "prefix"]);
    assert_eq!(v["destination"]["prefix"], PREFIX);
    let text = String::from_utf8(r.body.clone()).unwrap();
    let lower: String = REF_ID.iter().map(|b| format!("{b:02x}")).collect();
    for never in [
        lower.clone(),
        lower.to_uppercase(),
        VERSION.to_string(),
        "credential".to_owned(),
        "secret".to_owned(),
        "ref_id".to_owned(),
        "mode".to_owned(),
    ] {
        assert!(!text.contains(&never), "{never} in {text}");
    }
    assert!(
        !r.body.windows(REF_ID.len()).any(|w| w == REF_ID),
        "the SecretRef's raw bytes"
    );
}

/// Condition 2. DENY: another namespace's policy ID gets exactly the answer of a policy ID nobody holds, the same
/// status, code and body bytes; so do a non-root member, a stale session generation and a node-authority principal.
#[test]
fn deny_another_namespaces_policy_reads_exactly_like_a_missing_one() {
    let m = world();
    let missing = serve_on(&m, true, &request_for(OWNER, 0xB4));
    assert_eq!(missing.status, 404);
    let other_ns = serve_on(&m, true, &request_for(OWNER, POLICY_B));
    assert_eq!(other_ns, missing, "another namespace's policy is concealed");
    let non_owner = serve_on(&m, true, &request_for(OTHER, POLICY));
    assert_eq!(non_owner, missing, "a non-owner is concealed");
    let mut stale = request_for(OWNER, POLICY);
    stale.principal_state_generation = PSG + 1;
    assert_eq!(serve_on(&m, true, &stale), missing);
    let mut node = request_for(OWNER, POLICY);
    node.principal = Some(principal_of(OWNER, dispatch::AuthorityKind::Node));
    assert_eq!(serve_on(&m, true, &node), missing);
}

/// DENY `ERR_MALFORMED_MESSAGE` before any read: an unknown body member, a policy ID that is not a `BackupPolicyId`,
/// a chain that is not `[tenant, namespace]`, field 14 of 0, no field 4.
#[test]
fn deny_a_bad_request_is_malformed_before_any_read() {
    let m = world();
    let good = request_for(OWNER, POLICY);
    let mut unknown = good.clone();
    unknown.body = format!(
        r#"{{"policy_id":"{}","dest_id":"x"}}"#,
        policy_id(POLICY).to_text()
    )
    .into_bytes();
    let mut bad_id = good.clone();
    bad_id.body = format!(
        r#"{{"policy_id":"{}"}}"#,
        repository().to_text() // a RepositoryId text, not a BackupPolicyId
    )
    .into_bytes();
    let mut chain = good.clone();
    chain.target_chain.truncate(1);
    let mut no_generation = good.clone();
    no_generation.principal_state_generation = 0;
    let mut no_principal = good;
    no_principal.principal = None;
    for (why, r) in [
        ("unknown member", unknown),
        ("not a policy ID", bad_id),
        ("chain", chain),
        ("field 14", no_generation),
        ("field 4", no_principal),
    ] {
        let a = serve_on(&m, true, &r);
        assert_eq!(
            (a.status, detail(&a).as_str()),
            (400, "ERR_MALFORMED_MESSAGE"),
            "{why}"
        );
    }
}

/// FAIL CLOSED: a refused own admission is `ERR_DEPENDENCY_UNAVAILABLE` and quorum loss `MD_QUORUM_UNAVAILABLE`;
/// neither reads as a missing policy.
#[test]
fn fail_closed_without_admission_or_quorum() {
    let a = serve_on(&world(), false, &request_for(OWNER, POLICY));
    assert_eq!(detail(&a), "ERR_DEPENDENCY_UNAVAILABLE");
    let mut m = world();
    m.set_down(true);
    let a = serve_on(&m, true, &request_for(OWNER, POLICY));
    assert_eq!(detail(&a), "MD_QUORUM_UNAVAILABLE");
}

/// The allowlist row: ALLOW cp-005 under 0x0101. DENY cp-005 under 0x0102, cp-023 under 0x0101 and the host.
#[test]
fn only_cp005_names_the_policy_get_and_only_under_0x0101() {
    let o = |code, name: &str| Origin::Provider {
        code,
        provider: name.into(),
        release_digest: [0xc2; 32],
    };
    let op = dispatch::OPERATION_BACKUP_POLICY_GET;
    assert!(crate::scc_metadata::allowed(
        &o(HOST_METHOD_METADATA_DISPATCH, "cp-005"),
        op
    ));
    assert!(!crate::scc_metadata::allowed(
        &o(HOST_METHOD_REPOSITORY_GET, "cp-005"),
        op
    ));
    assert!(!crate::scc_metadata::allowed(
        &o(HOST_METHOD_METADATA_DISPATCH, "cp-023"),
        op
    ));
    assert!(!crate::scc_metadata::allowed(&Origin::Host, op));
}
