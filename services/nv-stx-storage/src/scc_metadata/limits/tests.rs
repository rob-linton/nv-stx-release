//! WP-D3-19 task 2: the limits operations' checks ahead of any grant, read or write, the T1 event the namespace change
//! commits, and its 2xx answer. Security-relevant (who may change a limit, tenancy): each refusal is paired with its
//! allowed case.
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
const PATCH: &[u8] = br#"{"set":[{"dimension":"logical_total_bytes","ceiling":{"mode":"max","value":"1024"},"guaranteed":"0","burst":{"mode":"none"}}]}"#;

fn sref(kind: ScopeKind, b: u8) -> ScopeRef {
    ScopeRef {
        kind: kind as i32,
        id: vec![b; 16],
    }
}

/// A namespace limits change as CP-023 sends it: `[tenant, namespace]`, If-Match 0, the PATCH JSON, fields 4, 9 and
/// 14 filled.
fn update_request() -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OP_NAMESPACE_LIMITS_UPDATE.into(),
        target_chain: vec![
            sref(ScopeKind::Tenant, 0x61),
            sref(ScopeKind::Namespace, 0x81),
        ],
        if_match: Some(0),
        body: PATCH.to_vec(),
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

/// DENY by default: cp-023 under host method 0x0101 reaches the three limits operations and nothing near them; a
/// tenant's change is not served (ruling R(2)); the agent's own dispatch and another provider reach none. ALLOW: the
/// three rows, and (S4.19 slice (c)) the namespace and tenant usage reads.
#[test]
fn s419b_the_allowlist_names_the_three_limits_operations_for_cp023_only() {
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
    for op in [
        OP_TENANT_LIMITS_GET,
        OP_NAMESPACE_LIMITS_GET,
        OP_NAMESPACE_LIMITS_UPDATE,
        OP_NAMESPACE_USAGE_GET,
        OP_TENANT_USAGE_GET,
    ] {
        assert!(allowed(&cp, op), "{op}");
        assert!(!allowed(&other, op), "{op}");
        assert!(!allowed(&Origin::Host, op), "{op}");
    }
    for op in [
        "metadata.tenant_usage.update",
        "metadata.tenant_limits.update",
        "metadata.namespace_limits.update.x",
        "metadata.bucket_limits.update",
    ] {
        assert!(!allowed(&cp, op), "{op}");
    }
}

/// ALLOW: the change CP-023 sends is admitted with its scope, If-Match, caller and patch (no role: CP-019's owner
/// check decides it). DENY, each before any grant, read or write: another chain, no field 4, 9 or 14, no If-Match, a
/// PATCH body the admission codec refuses (an empty one included).
#[test]
fn s419b_a_namespace_change_is_checked_before_any_grant() {
    let i = update_input(&update_request()).unwrap();
    assert_eq!(
        i.scope,
        nv_stx_types::NamespaceScope {
            tenant: nv_stx_types::id::TenantId::from_bytes([0x61; 16]).unwrap(),
            namespace: nv_stx_types::id::NamespaceId::from_bytes([0x81; 16]).unwrap(),
        }
    );
    assert_eq!(i.if_match, 0);
    assert_eq!(
        (i.caller.fingerprint, i.caller.principal_state_generation),
        (FP, 3)
    );
    assert_eq!(i.patch.set.len(), 1);
    type Mutation = fn(&mut DispatchRequest);
    let malformed: [(&str, Mutation); 4] = [
        ("tenant-only chain", |r| r.target_chain.truncate(1)),
        ("no principal", |r| r.principal = None),
        ("no idempotency", |r| r.idempotency = None),
        ("no principal state generation", |r| {
            r.principal_state_generation = 0;
        }),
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
    for body in [&b""[..], b"{}", br#"{"set":[],"unset":[]}"#, b"not json"] {
        let mut r = update_request();
        r.body = body.to_vec();
        assert_eq!(
            update_input(&r).err(),
            Some(nv_stx_errors::adm::ADM_LIMIT_ENCODING_INVALID)
        );
    }
}

/// ALLOW: a read's chain is `[tenant]` for a tenant and `[tenant, namespace]` for a namespace. DENY: anything else.
#[test]
fn s419b_a_tenant_reads_chain_is_exactly_its_tenant() {
    assert!(tenant_of(&[sref(ScopeKind::Tenant, 0x61)]).is_some());
    for chain in [
        vec![],
        vec![sref(ScopeKind::Namespace, 0x61)],
        vec![
            sref(ScopeKind::Tenant, 0x61),
            sref(ScopeKind::Namespace, 0x81),
        ],
        vec![sref(ScopeKind::Tenant, 0)],
    ] {
        assert!(tenant_of(&chain).is_none(), "{chain:?}");
    }
}

fn event() -> LimitsEvent {
    LimitsEvent {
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
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        key_fingerprint: FP,
        idempotency_digest: Some([0xa7; 32]),
    }
}

/// The T1 row CP-019 commits: an `audit.required` draft in partition 0 carrying a `mgt.namespace.limits_updated` event
/// the SEAM-18 codec accepts, action 101, in this namespace's T1 stream, with the generations and the key's fingerprint.
#[test]
fn s419b_the_audit_draft_carries_this_namespaces_t1_limits_event() {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let (draft, event_id) = event().draft(0, 1).unwrap();
    assert_eq!(event_id, [0xae; 16]);
    assert_eq!(
        draft.class,
        nv_stx_metadata::outbox::EventClass::AuditRequired
    );
    assert_eq!(draft.partition, 0);
    let d = nv_stx_telemetry::audit::decode(&draft.data).unwrap();
    assert_eq!(d.kind().to_string(), "mgt.namespace.limits_updated");
    let ev = d.event();
    assert_eq!(ev.action, 101);
    let scope = ev.stream.as_ref().unwrap().scope.as_ref().unwrap();
    assert_eq!(
        (scope.tenant_id.as_slice(), scope.namespace_id.as_slice()),
        (&[0x61; 16][..], &[0x81; 16][..])
    );
    let Some(Details::MgtNamespaceLimitsUpdated(m)) =
        ev.details.as_ref().and_then(|x| x.details.as_ref())
    else {
        panic!("details")
    };
    assert_eq!((m.from_generation, m.to_generation), (0, 1));
    assert_eq!(m.key_fingerprint, FP);
}

/// The 2xx of a committed change: the generation pair (enforced "0", "pending", OD-ADM-10) and an AuditRef CP-023's
/// `check_route_audit` accepts for this namespace only; a replay answers byte-identical bytes.
#[test]
fn s419b_the_2xx_carries_the_generation_and_this_namespaces_audit_ref() {
    let w = NamespaceLimitsWritten {
        generation: 3,
        audit: nv_stx_metadata::authority::OutboxPosition {
            partition: 0,
            commit_order: 9,
        },
        audit_event_id: [0xae; 16],
        replayed: false,
    };
    let commit = nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap();
    let r = limits_answer(Ok(w), event().scope, &RID, commit);
    assert_eq!((r.status, r.etag_revision), (200, Some(3)));
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(body["configured_generation"], "3");
    assert_eq!(body["enforced_generation"], "0");
    assert_eq!(body["apply_state"], "pending");
    assert_eq!(body["etag"], "\"lim-3\"");
    assert_eq!(
        dispatch::check_route_audit(&r, &[0x61; 16], &[0x81; 16]),
        Ok(())
    );
    assert_eq!(
        dispatch::check_route_audit(&r, &[0x61; 16], &[0x82; 16]),
        Err(dispatch::AuditRefusal::Scope)
    );
    let replay = limits_answer(
        Ok(NamespaceLimitsWritten {
            replayed: true,
            ..w
        }),
        event().scope,
        &RID,
        commit,
    );
    assert_eq!((replay.body, replay.audit_ref), (r.body, r.audit_ref));
    // a refusal is its problem document, never a 2xx
    let refused = limits_answer(
        Err(nv_stx_errors::NvStxError::builder(nv_stx_errors::adm::ADM_PARENT_LIMIT).build()),
        event().scope,
        &RID,
        commit,
    );
    assert_eq!(refused.status, 409);
    assert!(refused.audit_ref.is_empty());
}

/// The route's constants are the registry's (SEAM-17 generated route table).
#[test]
fn s419b_limits_operation_and_action_are_the_registrys() {
    let row = nv_stx_mgmt_api::generated::routes::ROUTES
        .iter()
        .find(|r| r.operation.0 == LIMITS_OPERATION)
        .unwrap();
    assert_eq!(row.audit_code.map(u32::from), Some(LIMITS_ACTION));
}

fn ns_usage(committed: u64, reserved: u64, buckets: u64, uncounted: u64) -> NamespaceUsage {
    NamespaceUsage {
        buckets,
        uncounted_buckets: uncounted,
        committed,
        reserved,
        owners: Vec::new(),
    }
}

/// S4.19 slice (c), the SEAM-21 owner's ruling (B) condition 4 as nv-stx8 ruled it for #2348: a tenant's usage sums its
/// namespaces'. ALLOW (record fault): a namespace whose records do not decode is counted unreadable (never skipped as if
/// empty) and an uncounted bucket stays uncounted, so the sum is partial. DENY (condition 3): a store, dependency or
/// deadline failure on namespace 2 of 3, and an owner refusal, refuse the whole read with that error, never a partial
/// sum. ALLOW: no namespace (an owner-checked empty tenant) and namespaces that are all whole sum exactly.
#[test]
fn s419c_a_tenants_usage_sums_its_namespaces_and_never_skips_one() {
    let t = sum_tenant([
        Ok(ns_usage(100, 5, 2, 2)),
        Err(nv_stx_errors::md::MD_VALUE_MALFORMED),
        Ok(ns_usage(7, 0, 0, 0)),
    ])
    .unwrap();
    assert_eq!(
        t,
        TenantUsage {
            committed: 107,
            reserved: 5,
            uncounted_buckets: 2,
            unreadable_namespaces: 1,
        }
    );
    assert_eq!(
        sum_tenant([
            Ok(ns_usage(1, 1, 1, 1)),
            Err(nv_stx_errors::auz::AUZ_DENIED)
        ]),
        Err(nv_stx_errors::auz::AUZ_DENIED)
    );
    for failure in [
        nv_stx_errors::md::MD_QUORUM_UNAVAILABLE,
        nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE,
        nv_stx_errors::err::ERR_DEADLINE_EXCEEDED,
    ] {
        assert_eq!(
            sum_tenant([
                Ok(ns_usage(1, 0, 0, 0)),
                Err(failure),
                Ok(ns_usage(2, 0, 0, 0))
            ]),
            Err(failure),
            "{failure:?}"
        );
    }
    let owned = sum_tenant([
        Ok(ns_usage(0, 0, 0, 0)),
        Err(nv_stx_errors::md::MD_OWNERSHIP_MISMATCH),
    ])
    .unwrap();
    assert_eq!(owned.unreadable_namespaces, 1);
    // (nv-stx8's ruling) a catalog-listed namespace that is not Active answers the concealed not-found: counted
    // unreadable, the view partial, never a refusal of the whole read and never left out
    let inactive = sum_tenant([
        Ok(ns_usage(5, 0, 0, 0)),
        Err(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND),
    ])
    .unwrap();
    assert_eq!((inactive.committed, inactive.unreadable_namespaces), (5, 1));
    assert_eq!(
        sum_tenant([Ok(ns_usage(u64::MAX, 0, 0, 0)), Ok(ns_usage(1, 0, 0, 0))]),
        Err(nv_stx_errors::err::ERR_INTERNAL)
    );
    let empty = sum_tenant([]).unwrap();
    assert_eq!(
        (
            empty.committed,
            empty.uncounted_buckets,
            empty.unreadable_namespaces
        ),
        (0, 0, 0)
    );
    let whole = sum_tenant([Ok(ns_usage(3, 1, 0, 0)), Ok(ns_usage(4, 2, 0, 0))]).unwrap();
    assert_eq!(
        (
            whole.committed,
            whole.reserved,
            whole.uncounted_buckets,
            whole.unreadable_namespaces
        ),
        (7, 3, 0, 0)
    );
}
