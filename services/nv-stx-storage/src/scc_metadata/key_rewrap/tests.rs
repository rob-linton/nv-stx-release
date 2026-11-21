//! S4.3 slices (a)+(b): storage's key-rewrap dispatch. ALLOW: CP-023's inner operation is allowlisted; a request of
//! the `[tenant, namespace]` chain, fields 4, 9 and 14 and the 24-byte body is admitted, its key and version decoded;
//! the admit's audit event passes the SEAM-18 codec in this namespace's T1 stream with the key as its target and no
//! key or object bytes; a 200 carries an AuditRef CP-023 accepts for this namespace; the answer is the JSON CP-023
//! checks. DENY: the host origin, CP-005 and any other operation; another chain, a missing principal or binding, an
//! `If-Match`, a body of any other length, a zero key or version 0; a handler with no step refuses
//! `ERR_FEATURE_DISABLED` before any grant or read.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};
use nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH;

use super::super::{Origin, allowed};
use super::*;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const NS: [u8; 16] = [0x81; 16];
const KEY: [u8; 16] = [0x6b; 16];

fn scope() -> nv_stx_types::NamespaceScope {
    nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes(TENANT).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes(NS).unwrap(),
    }
}

fn body(key: [u8; 16], to: u64) -> Vec<u8> {
    let mut b = key.to_vec();
    b.extend_from_slice(&to.to_be_bytes());
    b
}

fn request(body: Vec<u8>) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OP_KEY_REWRAP.into(),
        target_chain: vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: TENANT.to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: NS.to_vec(),
            },
        ],
        principal: Some(dispatch::PrincipalContext {
            principal_id: vec![0x5a; 16],
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: TENANT.to_vec(),
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: vec![0x0c; 16],
            }),
        }),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: vec![0xa1; 8],
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        body,
        deadline_unix_ms: 1_800_000_002_000,
        principal_state_generation: 7,
        ..DispatchRequest::default()
    }
}

/// ALLOW CP-023 naming the inner operation; DENY the host origin, CP-005, and a near name.
#[test]
fn s43_cp023s_inner_rewrap_is_allowlisted_and_nothing_else() {
    let origin = |provider: &str| Origin::Provider {
        code: HOST_METHOD_METADATA_DISPATCH,
        provider: provider.into(),
        release_digest: [0xc2; 32],
    };
    assert_eq!(OP_KEY_REWRAP, "metadata.namespace_key.rewrap");
    assert!(allowed(&origin("cp-023"), OP_KEY_REWRAP));
    assert!(!allowed(&origin("cp-005"), OP_KEY_REWRAP));
    assert!(!allowed(&Origin::Host, OP_KEY_REWRAP));
    assert!(!allowed(
        &origin("cp-023"),
        "metadata.namespace_key.rewrap.x"
    ));
}

/// ALLOW the well-formed request (the namespace is the chain's, the key and version the body's); DENY every other
/// shape `ERR_MALFORMED_MESSAGE`, before any grant.
#[test]
fn s43_a_request_of_exactly_the_chain_and_the_24_byte_body_is_admitted() {
    let i = rewrap_input(&request(body(KEY, 2))).unwrap();
    assert_eq!(i.scope, scope());
    assert_eq!(i.key_id.as_bytes(), &KEY);
    assert_eq!(i.to_version, 2);
    assert_eq!(i.caller.principal_state_generation, 7);
    assert_eq!(i.principal.principal.as_bytes(), &[0x5a; 16]);
    let malformed = err::ERR_MALFORMED_MESSAGE;
    let mut cases: Vec<(&str, DispatchRequest)> = vec![
        ("23 bytes", request(body(KEY, 2)[..23].to_vec())),
        ("25 bytes", request([body(KEY, 2), vec![0]].concat())),
        ("empty", request(Vec::new())),
        ("zero key", request(body([0; 16], 2))),
        ("version 0", request(body(KEY, 0))),
        (
            "a JSON body",
            request(br#"{"to_version":2,"key":"0123"}"#.to_vec()),
        ),
    ];
    let mut r = request(body(KEY, 2));
    r.if_match = Some(1);
    cases.push(("If-Match", r));
    let mut r = request(body(KEY, 2));
    r.principal = None;
    cases.push(("no principal", r));
    let mut r = request(body(KEY, 2));
    r.idempotency = None;
    cases.push(("no binding", r));
    let mut r = request(body(KEY, 2));
    r.principal_state_generation = 0;
    cases.push(("no state generation", r));
    let mut r = request(body(KEY, 2));
    r.target_chain.truncate(1);
    cases.push(("tenant chain", r));
    for (name, r) in cases {
        assert_eq!(rewrap_input(&r).unwrap_err(), malformed, "{name}");
    }
}

fn event() -> RewrapEvent {
    RewrapEvent {
        event_id: [0xae; 16],
        outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0xe1; 16]).unwrap(),
        commit: nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap(),
        policy_generation: 5,
        node: [0x1e; 16],
        boot_epoch: 2,
        scope: scope(),
        actor: [0x5a; 16],
        key_id: KeyId::from_bytes(KEY).unwrap(),
        to_version: 2,
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xa7; 32]),
    }
}

/// Condition 7: the admit's ONE T1 event names the namespace, the key and the target version only.
#[test]
fn s43_the_admits_event_passes_the_codec_in_this_namespaces_t1_stream() {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let (draft, id) = event().draft().unwrap();
    assert_eq!(id, [0xae; 16]);
    assert_eq!(draft.partition, 0);
    let d = nv_stx_telemetry::audit::decode(&draft.data).unwrap();
    assert_eq!(d.kind().to_string(), "mgt.namespace.key_rewrap_step");
    let ev = d.event();
    assert_eq!(ev.action, 139);
    let t = ev.target.as_ref().unwrap();
    assert_eq!(
        (t.resource_kind.as_str(), t.resource_id.as_slice()),
        ("key", &KEY[..])
    );
    let Some(Details::MgtNamespaceKeyRewrapStep(m)) =
        ev.details.as_ref().and_then(|d| d.details.clone())
    else {
        panic!("no details");
    };
    assert_eq!(
        (m.namespace_id.as_slice(), m.key_id.as_slice(), m.to_version),
        (&NS[..], &KEY[..], 2)
    );
}

/// The route's operation and `audit_code` are the registry row's.
#[test]
fn s43_operation_and_action_are_the_registrys() {
    let row = nv_stx_mgmt_api::generated::routes::ROUTES
        .iter()
        .find(|r| r.operation.0 == OPERATION)
        .unwrap();
    assert_eq!(row.audit_code.map(u32::from), Some(ACTION));
}

/// Condition 8 and INV-MGT-12: a 200 carries the answer JSON CP-023 checks and an AuditRef for this namespace only;
/// `complete` is nothing outstanding and nothing refused; reasons past the bound fold into `OTHER`, so the stored
/// answer stays within the record's 512 bytes.
#[test]
fn s43_the_answer_is_the_json_and_carries_this_namespaces_audit_ref() {
    use nv_stx_cp_019_tikv_metadata::key_rewrap::RewrapAudit;
    use nv_stx_metadata::authority::OutboxPosition;
    let key = KeyId::from_bytes(KEY).unwrap();
    let mut a = StepAnswer {
        rewrapped: 3,
        outstanding: 0,
        ..StepAnswer::default()
    };
    assert!(a.complete());
    let v: serde_json::Value = serde_json::from_slice(&answer_json(&key, 2, &a)).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"key_id": key.to_text(), "to_version": 2, "rewrapped": 3, "refused": {},
            "outstanding": 0, "complete": true})
    );
    a.refuse("KEY_REVOKED", 1);
    assert!(!a.complete());
    // reasons of 32 characters (longer than any KMS status name or error code) with u32-sized counts
    for i in 0..20 {
        a.refuse(&format!("ERR_A_REASON_OF_THIRTY_TWO_CH_{i:02}"), 2);
    }
    a.refuse("KEY_REVOKED", 1);
    assert_eq!(a.refused.len(), MAX_REASONS);
    assert_eq!(a.refused["KEY_REVOKED"], 2);
    assert_eq!(
        a.refused[OTHER_REASON],
        2 * 20 - 2 * (MAX_REASONS as u64 - 2)
    );
    for n in a.refused.values_mut() {
        *n = u64::from(u32::MAX);
    }
    a.outstanding = u64::from(u32::MAX);
    a.rewrapped = u64::from(u32::MAX);
    let json = answer_json(&key, u64::MAX, &a);
    assert!(
        json.len() <= nv_stx_metadata::records::idempotency::MAX_ANSWER_BYTES,
        "{} bytes",
        json.len()
    );
    let audit = RewrapAudit {
        at: OutboxPosition {
            partition: 0,
            commit_order: 9,
        },
        event_id: [0xae; 16],
    };
    let r = answered(scope(), json.clone(), &audit);
    assert_eq!((r.status, r.body.as_slice()), (200, json.as_slice()));
    dispatch::check_route_audit(&r, &TENANT, &NS).unwrap();
    assert!(dispatch::check_route_audit(&r, &TENANT, &[0x82; 16]).is_err());
}
