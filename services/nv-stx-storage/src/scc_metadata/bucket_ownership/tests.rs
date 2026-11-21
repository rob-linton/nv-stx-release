//! S4.19 T3: the bucket ownership transfer's checks ahead of any grant, read or write (the metering gate first), the
//! T1 event its transaction commits, and its 2xx answer. Security-relevant (who may move a bucket, tenancy, a live
//! meter): each refusal is paired with its allowed case. CP-019's transaction itself is tested over its in-memory double
//! (`nv_stx_cp_019_tikv_metadata::bucket_ownership`, `s419_t3_*`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::Cell;

use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};
use nv_stx_mgmt_api::scc::Origin;

use super::*;
use crate::scc_metadata::allowed;

const RID: [u8; 16] = [0x41; 16];
const PRINCIPAL: [u8; 16] = [0x5a; 16];
const BUCKET: [u8; 16] = [0x3b; 16];
const TARGET: [u8; 16] = [0x5b; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];

fn sref(kind: ScopeKind, b: u8) -> ScopeRef {
    ScopeRef {
        kind: kind as i32,
        id: vec![b; 16],
    }
}

fn bucket() -> BucketId {
    BucketId::from_bytes(BUCKET).unwrap()
}

fn target() -> PrincipalId {
    PrincipalId::from_bytes(TARGET).unwrap()
}

/// A transfer as CP-023 sends it: `[tenant, namespace]`, `bucket_id` as field 6, If-Match 1, the one-member body,
/// fields 4, 9 and 14 filled.
fn transfer_request() -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OP_BUCKET_OWNERSHIP_TRANSFER.into(),
        target_chain: vec![
            sref(ScopeKind::Tenant, 0x61),
            sref(ScopeKind::Namespace, 0x81),
        ],
        path_params: vec![dispatch::PathParam {
            name: "bucket_id".into(),
            value: bucket().to_text(),
        }],
        if_match: Some(1),
        body: format!("{{\"new_owner_principal_id\":\"{}\"}}", target().to_text()).into_bytes(),
        deadline_unix_ms: 1,
        principal: Some(dispatch::PrincipalContext {
            principal_id: PRINCIPAL.to_vec(),
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: vec![0x61; 16],
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: vec![0x0c; 16],
            }),
        }),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: FP.to_vec(),
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: 3,
        ..Default::default()
    }
}

/// DENY by default: only cp-023 under host method 0x0101 reaches the transfer; the agent's own dispatch and another
/// provider do not, nor any near name. ALLOW: cp-023's row.
#[test]
fn s419_t3_the_allowlist_names_the_transfer_for_cp023_only() {
    let cp = Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    };
    let other = Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-005".into(),
        release_digest: [0xc2; 32],
    };
    assert!(allowed(&cp, OP_BUCKET_OWNERSHIP_TRANSFER));
    assert!(!allowed(&other, OP_BUCKET_OWNERSHIP_TRANSFER));
    assert!(!allowed(&Origin::Host, OP_BUCKET_OWNERSHIP_TRANSFER));
    for op in [
        "metadata.bucket_ownership.accept",
        "metadata.bucket_ownership.transfer.x",
        "metadata.bucket.transfer",
    ] {
        assert!(!allowed(&cp, op), "{op}");
    }
}

/// (S4.19 PR-B, nv-stx8's SEAM-21 condition (5): the T3 metering refusal is lifted) DENY while this host's metering
/// switch was never handed over: `ERR_FEATURE_PLANNED`, and CP-019 is never called, so no owner can move without the
/// evidence a metering host owes. ALLOW: with it `Enabled` (CP-019 then needs the bucket's counted history and writes
/// the `AttributionTransfer`) and with it `Disabled`, the same request reaches CP-019 with its bucket, target, revision
/// and the switch itself.
#[test]
fn s419_prb_an_unknown_metering_switch_is_refused_and_a_known_one_reaches_cp019() {
    let called = Cell::new(false);
    let r = admit_transfer(None, &transfer_request(), |_, _| called.set(true));
    assert_eq!(r, Err(err::ERR_FEATURE_PLANNED));
    assert!(!called.get(), "CP-019 is never reached");
    // the gate comes before the request is read: a malformed request with an unknown switch is still its refusal
    let mut bad = transfer_request();
    bad.body = b"not json".to_vec();
    assert_eq!(
        admit_transfer(None, &bad, |_, _| ()),
        Err(err::ERR_FEATURE_PLANNED)
    );
    for m in [Metering::Enabled, Metering::Disabled] {
        let seen = admit_transfer(Some(m), &transfer_request(), |i, metering| {
            (
                i.bucket,
                i.target,
                i.if_match,
                i.caller.principal_state_generation,
                metering,
            )
        })
        .unwrap();
        assert_eq!(seen, (bucket(), target(), 1, 3, m), "{m:?}");
    }
}

/// (S4.19 PR-B, nv-stx3's SEAM-25 condition 1) A metered transfer's evidence IDs: a fresh kernel-drawn `OutboxEventId`
/// per call (two calls never share one), and `transfer_operation` the route's own `RequestId`, never a body value.
#[test]
fn s419_prb_the_metered_transfer_carries_the_request_id_and_a_fresh_event_id() {
    let mut e = crate::exec::entropy::OsEntropy::new();
    let a = metered_transfer(&mut e, &RID, 7).unwrap();
    let b = metered_transfer(&mut e, &RID, 7).unwrap();
    assert_eq!(a.transfer_operation, RID);
    assert_eq!(a.trace_id, Some(RID));
    assert_eq!(a.time_ns, 7);
    assert_ne!(
        a.event_id, b.event_id,
        "every transfer draws its own event ID"
    );
}

/// ALLOW: the request CP-023 sends is admitted with its scope, bucket, target, revision and caller. DENY, each before
/// any grant, read or write: another chain, no field 4, 9 or 14, no If-Match (428), If-Match 0, no or another field 6,
/// a body with any other shape; a `bucket_id` that is no BucketId is the concealed not-found.
#[test]
fn s419_t3_a_transfer_request_is_checked_before_any_grant() {
    let i = transfer_input(&transfer_request()).unwrap();
    assert_eq!(
        i.scope,
        nv_stx_types::NamespaceScope {
            tenant: nv_stx_types::id::TenantId::from_bytes([0x61; 16]).unwrap(),
            namespace: nv_stx_types::id::NamespaceId::from_bytes([0x81; 16]).unwrap(),
        }
    );
    assert_eq!((i.bucket, i.target, i.if_match), (bucket(), target(), 1));
    assert_eq!(i.caller.fingerprint, FP);
    type Mutation = fn(&mut DispatchRequest);
    let malformed: [(&str, Mutation); 11] = [
        ("tenant-only chain", |r| r.target_chain.truncate(1)),
        ("no principal", |r| r.principal = None),
        ("no idempotency", |r| r.idempotency = None),
        ("no principal state generation", |r| {
            r.principal_state_generation = 0;
        }),
        ("If-Match 0", |r| r.if_match = Some(0)),
        ("no field 6", |r| r.path_params.clear()),
        ("another field 6", |r| {
            r.path_params[0].name = "policy_id".into()
        }),
        ("empty body", |r| r.body.clear()),
        ("another member", |r| {
            r.body = br#"{"owner":"x"}"#.to_vec();
        }),
        ("an extra member", |r| {
            let t = target().to_text();
            r.body = format!("{{\"new_owner_principal_id\":\"{t}\",\"accept\":true}}").into_bytes();
        }),
        ("no principal ID", |r| {
            r.body = br#"{"new_owner_principal_id":"bk_x"}"#.to_vec();
        }),
    ];
    for (why, f) in malformed {
        let mut r = transfer_request();
        f(&mut r);
        assert_eq!(
            transfer_input(&r).err(),
            Some(err::ERR_MALFORMED_MESSAGE),
            "{why}"
        );
    }
    let mut r = transfer_request();
    r.if_match = None;
    assert_eq!(
        transfer_input(&r).err(),
        Some(err::ERR_PRECONDITION_REQUIRED)
    );
    let mut r = transfer_request();
    r.path_params[0].value = "bk_not-an-id".into();
    assert_eq!(transfer_input(&r).err(), Some(err::ERR_CONCEALED_NOT_FOUND));
}

fn event() -> TransferEvent {
    TransferEvent {
        event_id: [0xae; 16],
        outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0xe1; 16]).unwrap(),
        commit: nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap(),
        policy_generation: 5,
        node: [0x1e; 16],
        boot_epoch: 2,
        scope: nv_stx_types::NamespaceScope {
            tenant: nv_stx_types::id::TenantId::from_bytes([0x61; 16]).unwrap(),
            namespace: nv_stx_types::id::NamespaceId::from_bytes([0x81; 16]).unwrap(),
        },
        actor: PRINCIPAL,
        bucket: BUCKET,
        to: TARGET,
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xa7; 32]),
    }
}

/// The T1 row CP-019 commits: an `audit.required` draft in partition 0 carrying a `mgt.bucket.ownership_transferred`
/// event the SEAM-18 codec accepts, action 120, in this namespace's T1 stream, its target the bucket, its details the
/// bucket and the two principals only.
#[test]
fn s419_t3_the_audit_draft_carries_this_namespaces_t1_transfer_event() {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let from = PrincipalId::from_bytes([0x5c; 16]).unwrap();
    let (draft, event_id) = event().draft(&from).unwrap();
    assert_eq!(event_id, [0xae; 16]);
    assert_eq!(
        draft.class,
        nv_stx_metadata::outbox::EventClass::AuditRequired
    );
    assert_eq!(draft.partition, 0);
    let d = nv_stx_telemetry::audit::decode(&draft.data).unwrap();
    assert_eq!(d.kind().to_string(), "mgt.bucket.ownership_transferred");
    let ev = d.event();
    assert_eq!(ev.kind_code, 0x0007_001A);
    assert_eq!(ev.action, 120);
    let scope = ev.stream.as_ref().unwrap().scope.as_ref().unwrap();
    assert_eq!(
        (scope.tenant_id.as_slice(), scope.namespace_id.as_slice()),
        (&[0x61; 16][..], &[0x81; 16][..])
    );
    let t = ev.target.as_ref().unwrap();
    assert_eq!(
        (t.resource_kind.as_str(), t.resource_id.as_slice()),
        ("bucket", &BUCKET[..])
    );
    let Some(Details::MgtBucketOwnershipTransferred(m)) =
        ev.details.as_ref().and_then(|x| x.details.as_ref())
    else {
        panic!("details")
    };
    assert_eq!(m.bucket_id, BUCKET);
    assert_eq!(m.from_principal_id, [0x5c; 16]);
    assert_eq!(m.to_principal_id, TARGET);
}

/// The 2xx of a committed transfer: the bucket, its new owner and the policy generation as revision and ETag, with an
/// AuditRef CP-023's `check_route_audit` accepts for this namespace only; a replay answers byte-identical bytes; a
/// refusal is its problem document, never a 2xx.
#[test]
fn s419_t3_the_2xx_carries_the_generation_and_this_namespaces_audit_ref() {
    let w = nv_stx_cp_019_tikv_metadata::bucket_ownership::OwnershipTransferred {
        generation: 2,
        audit: (
            nv_stx_metadata::authority::OutboxPosition {
                partition: 0,
                commit_order: 9,
            },
            [0xae; 16],
        ),
        replayed: false,
    };
    let input = transfer_input(&transfer_request()).unwrap();
    let commit = nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap();
    let r = transfer_answer(Ok(w), &input, &RID, commit);
    assert_eq!((r.status, r.etag_revision), (200, Some(2)));
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(body["bucket_id"], bucket().to_text());
    assert_eq!(body["owner_principal_id"], target().to_text());
    assert_eq!(body["etag"], "\"r2\"");
    assert_eq!(
        dispatch::check_route_audit(&r, &[0x61; 16], &[0x81; 16]),
        Ok(())
    );
    assert_eq!(
        dispatch::check_route_audit(&r, &[0x61; 16], &[0x82; 16]),
        Err(dispatch::AuditRefusal::Scope)
    );
    let replayed = nv_stx_cp_019_tikv_metadata::bucket_ownership::OwnershipTransferred {
        replayed: true,
        ..w
    };
    let replay = transfer_answer(Ok(replayed), &input, &RID, commit);
    assert_eq!((replay.body, replay.audit_ref), (r.body, r.audit_ref));
    for code in [
        nv_stx_errors::auz::AUZ_DENIED,
        nv_stx_errors::err::ERR_REVISION_CONFLICT,
        nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND,
    ] {
        let refused = transfer_answer(
            Err(nv_stx_errors::NvStxError::builder(code).build()),
            &input,
            &RID,
            commit,
        );
        assert_ne!(refused.status, 200, "{code}");
        assert!(refused.audit_ref.is_empty(), "{code}");
    }
}

/// The route's constants are the registry's (SEAM-17 generated route table): its operation, audit code 120 and the
/// `mgmt:` action.
#[test]
fn s419_t3_transfer_operation_and_action_are_the_registrys() {
    let row = nv_stx_mgmt_api::generated::routes::ROUTES
        .iter()
        .find(|r| r.operation.0 == TRANSFER_OPERATION)
        .unwrap();
    assert_eq!(row.audit_code.map(u32::from), Some(TRANSFER_ACTION));
}
