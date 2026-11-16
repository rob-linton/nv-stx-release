//! q143 PR 3: the bucket-integrity operations' checks ahead of any grant, read or write, the T1 event the update
//! commits, and its 2xx answer. Security-relevant (who may change a bucket's integrity setting, tenancy): each refusal
//! is paired with its allowed case.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};
use nv_stx_mgmt_api::scc::Origin;

use super::*;
use crate::scc_metadata::allowed;

const RID: [u8; 16] = [0x41; 16];
const PRINCIPAL: [u8; 16] = [0x5a; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];
const BUCKET: [u8; 16] = [0x30; 16];

fn sref(kind: ScopeKind, b: u8) -> ScopeRef {
    ScopeRef {
        kind: kind as i32,
        id: vec![b; 16],
    }
}

fn body(flag: bool) -> Vec<u8> {
    BucketRecord {
        bucket_id: BUCKET.to_vec(),
        require_whole_sha256: flag,
        ..BucketRecord::default()
    }
    .encode_to_vec()
}

/// An update as CP-023 sends it: `[tenant, namespace]`, If-Match 4, the set flag, fields 4, 9 and 14 filled.
fn update_request() -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OP_BUCKET_INTEGRITY_UPDATE.into(),
        target_chain: vec![
            sref(ScopeKind::Tenant, 0x61),
            sref(ScopeKind::Namespace, 0x81),
        ],
        if_match: Some(4),
        body: body(true),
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

/// DENY by default: cp-023 under host method 0x0101 reaches the two integrity operations; the agent's own dispatch and
/// another provider reach neither, and nothing near them is admitted. ALLOW: the two rows for cp-023.
#[test]
fn q143_the_allowlist_names_the_two_integrity_operations_for_cp023_only() {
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
    for op in [OP_BUCKET_INTEGRITY_GET, OP_BUCKET_INTEGRITY_UPDATE] {
        assert!(allowed(&cp, op), "{op}");
        assert!(!allowed(&other, op), "{op}");
        assert!(!allowed(&Origin::Host, op), "{op}");
    }
    for op in [
        "metadata.bucket_integrity.delete",
        "metadata.bucket_integrity.update.x",
        "metadata.bucket_record.update",
    ] {
        assert!(!allowed(&cp, op), "{op}");
    }
}

/// ALLOW: the update CP-023 sends is admitted with its scope, If-Match, caller, bucket and flag (no role: CP-019's
/// owner check decides it), and a clear is the bare bucket ID. DENY, each before any grant, read or write: another
/// chain, no field 4, 9 or 14, no If-Match, a body naming another field or no 16-byte bucket.
#[test]
fn q143_an_update_is_checked_before_any_grant() {
    let i = update_input(&update_request()).unwrap();
    assert_eq!(
        i.scope,
        nv_stx_types::NamespaceScope {
            tenant: nv_stx_types::id::TenantId::from_bytes([0x61; 16]).unwrap(),
            namespace: nv_stx_types::id::NamespaceId::from_bytes([0x81; 16]).unwrap(),
        }
    );
    assert_eq!(
        (i.if_match, i.bucket.as_bytes(), i.require_whole_sha256),
        (4, &BUCKET, true)
    );
    assert_eq!(
        (i.caller.fingerprint, i.caller.principal_state_generation),
        (FP, 3)
    );
    let mut clear = update_request();
    clear.body = body(false);
    assert!(!update_input(&clear).unwrap().require_whole_sha256);
    type Mutation = fn(&mut DispatchRequest);
    let malformed: [(&str, Mutation); 7] = [
        ("tenant-only chain", |r| r.target_chain.truncate(1)),
        ("no principal", |r| r.principal = None),
        ("no idempotency", |r| r.idempotency = None),
        ("no principal state generation", |r| {
            r.principal_state_generation = 0;
        }),
        ("another field", |r| {
            r.body = BucketRecord {
                bucket_id: BUCKET.to_vec(),
                bucket_policy_generation: 9,
                ..BucketRecord::default()
            }
            .encode_to_vec();
        }),
        ("a short bucket", |r| {
            r.body = BucketRecord {
                bucket_id: vec![0x30; 15],
                ..BucketRecord::default()
            }
            .encode_to_vec();
        }),
        ("not a record", |r| r.body = vec![0xff, 0xff]),
    ];
    for (why, f) in malformed {
        let mut r = update_request();
        f(&mut r);
        assert_eq!(
            update_input(&r).err(),
            Some(err::ERR_MALFORMED_MESSAGE),
            "{why}"
        );
    }
    let mut r = update_request();
    r.if_match = None;
    assert_eq!(update_input(&r).err(), Some(err::ERR_PRECONDITION_REQUIRED));
    // a read's body names the bucket only
    assert_eq!(body_of(&body(false), false).unwrap().0.as_bytes(), &BUCKET);
    assert_eq!(
        body_of(&body(true), false).err(),
        Some(err::ERR_MALFORMED_MESSAGE)
    );
}

fn event() -> IntegrityEvent {
    IntegrityEvent {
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
        bucket: BucketId::from_bytes(BUCKET).unwrap(),
        require_whole_sha256: true,
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        key_fingerprint: FP,
        idempotency_digest: Some([0xa7; 32]),
    }
}

/// The T1 row CP-019 commits: an `audit.required` draft in partition 0 carrying a `mgt.bucket.integrity_updated` event
/// the SEAM-18 codec accepts, action 118, in this namespace's T1 stream, target the bucket, with the generations, the
/// asked setting and the key's fingerprint; a no-op's equal generations are accepted, a skipped one is refused.
#[test]
fn q143_the_audit_draft_carries_this_namespaces_t1_integrity_event() {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let (draft, event_id) = event().draft(1, 2).unwrap();
    assert_eq!(event_id, [0xae; 16]);
    assert_eq!(
        draft.class,
        nv_stx_metadata::outbox::EventClass::AuditRequired
    );
    assert_eq!(draft.partition, 0);
    let d = nv_stx_telemetry::audit::decode(&draft.data).unwrap();
    assert_eq!(d.kind().to_string(), "mgt.bucket.integrity_updated");
    let ev = d.event();
    assert_eq!(ev.action, 118);
    let target = ev.target.as_ref().unwrap();
    assert_eq!(
        (target.resource_kind.as_str(), target.resource_id.as_slice()),
        ("bucket", &BUCKET[..])
    );
    let scope = ev.stream.as_ref().unwrap().scope.as_ref().unwrap();
    assert_eq!(
        (scope.tenant_id.as_slice(), scope.namespace_id.as_slice()),
        (&[0x61; 16][..], &[0x81; 16][..])
    );
    let Some(Details::MgtBucketIntegrityUpdated(m)) =
        ev.details.as_ref().and_then(|x| x.details.as_ref())
    else {
        panic!("details")
    };
    assert_eq!((m.from_generation, m.to_generation), (1, 2));
    assert!(m.require_whole_sha256);
    assert_eq!(m.key_fingerprint, FP);
    // the no-op's event: nothing advanced
    assert!(event().draft(3, 3).is_ok());
    // a generation step the codec refuses commits nothing
    assert!(event().draft(1, 3).is_err());
}

/// The 2xx of a committed update: the bucket and flag in the request's own form, the generation as the revision and an
/// AuditRef CP-023's `check_route_audit` accepts for this namespace only; a replay answers the same bytes; a refusal is
/// its problem document.
#[test]
fn q143_the_2xx_carries_the_generation_and_this_namespaces_audit_ref() {
    let w = BucketIntegrityWritten {
        view: BucketIntegrity {
            bucket: BucketId::from_bytes(BUCKET).unwrap(),
            require_whole_sha256: true,
            generation: 5,
        },
        audit: nv_stx_metadata::authority::OutboxPosition {
            partition: 0,
            commit_order: 9,
        },
        audit_event_id: [0xae; 16],
        replayed: false,
        changed: true,
    };
    let commit = nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap();
    let r = update_answer(Ok(w), event().scope, &RID, commit);
    assert_eq!((r.status, r.etag_revision), (200, Some(5)));
    assert_eq!(body_of(&r.body, true).unwrap(), (w.view.bucket, true));
    assert_eq!(
        dispatch::check_route_audit(&r, &[0x61; 16], &[0x81; 16]),
        Ok(())
    );
    assert_eq!(
        dispatch::check_route_audit(&r, &[0x61; 16], &[0x82; 16]),
        Err(dispatch::AuditRefusal::Scope)
    );
    let replay = update_answer(
        Ok(BucketIntegrityWritten {
            replayed: true,
            changed: false,
            ..w
        }),
        event().scope,
        &RID,
        commit,
    );
    assert_eq!((replay.body, replay.audit_ref), (r.body, r.audit_ref));
    let refused = update_answer(
        Err(nv_stx_errors::NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build()),
        event().scope,
        &RID,
        commit,
    );
    assert_eq!(refused.status, 404);
    assert!(refused.audit_ref.is_empty());
}

/// The route's constants are the registry's (SEAM-17 generated route table).
#[test]
fn q143_integrity_operation_and_action_are_the_registrys() {
    let row = nv_stx_mgmt_api::generated::routes::ROUTES
        .iter()
        .find(|r| r.operation.0 == INTEGRITY_OPERATION)
        .unwrap();
    assert_eq!(row.audit_code.map(u32::from), Some(INTEGRITY_ACTION));
}
