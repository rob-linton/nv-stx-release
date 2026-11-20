//! S3.6 slice 2: storage's tenant user create, before CP-019 (the end-to-end create, its evaluation and its namespace
//! check run over the System evaluate's store, `scc_session::evaluate_system_tests::tenant_user`). Security-relevant:
//! each refusal beside its allowed case.
//!
//! - ALLOW: CP-023 under 0x0101 names the create; a well-formed request is admitted with its tenant, namespace and
//!   caller; the event the create commits encodes under the SEAM-18 codec as `auz.principal.created` on the namespace's
//!   T1 stream, naming the IDs and the access key ID only.
//! - DENY (before anything is granted or read): another provider and the host, refused by the allowlist; a target that
//!   is not exactly `[Tenant]`; a body that is not one non-zero 16-byte namespace ID; no field 4, 9 or 14.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_mgmt_api::dispatch::ScopeRef;

use super::*;
use crate::scc_metadata::allowed;

const TENANT: [u8; 16] = [0x7A; 16];
const NS: [u8; 16] = [0x3C; 16];
const PRINCIPAL: [u8; 16] = [0x50; 16];

fn cp023() -> Origin {
    Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    }
}

/// The create as CP-023 sends it: `[Tenant(TENANT)]`, the namespace's 16 bytes, fields 4, 9 and 14 filled.
fn create_request() -> DispatchRequest {
    DispatchRequest {
        request_id: vec![0x11; 16],
        operation: OP_TENANT_USER_CREATE.into(),
        target_chain: vec![ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: TENANT.to_vec(),
        }],
        body: NS.to_vec(),
        deadline_unix_ms: 1_800_000_002_000,
        principal: Some(dispatch::PrincipalContext {
            principal_id: PRINCIPAL.to_vec(),
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: Vec::new(),
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: vec![0x09; 16],
            }),
        }),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: vec![0xf1; 8],
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: 3,
        ..Default::default()
    }
}

/// DENY by default: CP-023 under 0x0101 names the create; another provider, another host method and the agent's own
/// dispatch name none.
#[test]
fn s36u_the_allowlist_names_the_tenant_user_create_for_cp023_only() {
    assert!(allowed(&cp023(), OP_TENANT_USER_CREATE));
    for provider in ["cp-018", "cp-019", "cp-005", "cp-0230"] {
        let o = Origin::Provider {
            code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
            provider: provider.into(),
            release_digest: [0xc2; 32],
        };
        assert!(!allowed(&o, OP_TENANT_USER_CREATE), "{provider}");
    }
    let other_code = Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH + 1,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    };
    assert!(!allowed(&other_code, OP_TENANT_USER_CREATE));
    assert!(!allowed(&Origin::Host, OP_TENANT_USER_CREATE));
}

/// ALLOW: a well-formed create is admitted with its tenant, namespace and caller. DENY before anything is granted: every
/// other target, a body that is not one non-zero namespace ID, and an absent field 4, 9 or 14.
#[test]
fn s36u_a_create_is_checked_before_any_grant() {
    let i = create_input(&create_request()).unwrap();
    assert_eq!(
        (i.scope.tenant.as_bytes(), i.scope.namespace.as_bytes()),
        (&TENANT, &NS)
    );
    assert_eq!(i.caller.principal.as_bytes(), &PRINCIPAL);
    type Mutation = fn(&mut DispatchRequest);
    let malformed: [(&str, Mutation); 9] = [
        ("a System target", |r| {
            r.target_chain[0].kind = ScopeKind::System as i32;
        }),
        ("a namespace target", |r| {
            r.target_chain[0].kind = ScopeKind::Namespace as i32;
        }),
        ("two targets", |r| {
            let t = r.target_chain[0].clone();
            r.target_chain.push(t);
        }),
        ("no target", |r| r.target_chain.clear()),
        ("a short body", |r| r.body = vec![0x3C; 15]),
        ("a zero namespace", |r| r.body = vec![0; 16]),
        ("no principal", |r| r.principal = None),
        ("no idempotency", |r| r.idempotency = None),
        ("no principal state generation", |r| {
            r.principal_state_generation = 0;
        }),
    ];
    for (why, f) in malformed {
        let mut r = create_request();
        f(&mut r);
        assert_eq!(
            create_input(&r).err(),
            Some(err::ERR_MALFORMED_MESSAGE),
            "{why}"
        );
    }
}

/// The committed event: `auz.principal.created` (0x00010007) on the namespace's T1 stream at action 146, accepted by
/// the SEAM-18 codec, its details the principal, the credential and the access key ID; a malformed access key ID is
/// refused by the codec (so nothing would commit).
#[test]
fn s36u_the_event_encodes_as_auz_principal_created_with_the_ids_only() {
    let scope = NamespaceScope {
        tenant: TenantId::from_bytes(TENANT).unwrap(),
        namespace: NamespaceId::from_bytes(NS).unwrap(),
    };
    let event = || TenantUserEvent {
        event_id: [0xE1; 16],
        outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0xE2; 16]).unwrap(),
        commit: nv_stx_types::id::CommitId::from_bytes([0xC1; 16]).unwrap(),
        node: [0x1E; 16],
        boot_epoch: 2,
        scope,
        actor: PRINCIPAL,
        request_id: [0x11; 16],
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xa7; 32]),
    };
    let ids = CreatedIds {
        principal: nv_stx_types::id::PrincipalId::from_bytes([0x62; 16]).unwrap(),
        credential: nv_stx_types::id::CredentialId::from_bytes([0x72; 16]).unwrap(),
        access_key_id: "NXABCDEFGHIJKLMNOP27",
    };
    let (draft, event_id) = event().draft(&ids).unwrap();
    assert_eq!(event_id, [0xE1; 16]);
    assert_eq!(draft.partition, PROFILE_PARTITION);
    assert_eq!(
        draft.class,
        nv_stx_metadata::outbox::EventClass::AuditRequired
    );
    let d = nv_stx_telemetry::audit::decode(&draft.data).unwrap();
    let ev = d.event();
    assert_eq!(
        ev.kind_code,
        nv_stx_telemetry::audit::kinds::AUZ_PRINCIPAL_CREATED
    );
    assert_eq!(ev.action, ACTION);
    assert_eq!(
        ev.stream.as_ref().unwrap().stream_kind,
        nv_stx_telemetry::audit::proto::StreamKind::T1 as i32
    );
    let Some(nv_stx_telemetry::audit::proto::audit_details::Details::AuzPrincipalCreated(m)) =
        ev.details.as_ref().and_then(|x| x.details.as_ref())
    else {
        panic!("not the tenant user's details");
    };
    assert_eq!(
        (
            m.principal_id.as_slice(),
            m.credential_id.as_slice(),
            m.access_key_id.as_str()
        ),
        (
            [0x62; 16].as_slice(),
            [0x72; 16].as_slice(),
            "NXABCDEFGHIJKLMNOP27"
        )
    );
    // DENY: an access key ID off its shape never encodes
    let bad = CreatedIds {
        access_key_id: "nxabcdefghijklmnop27",
        ..ids
    };
    assert_eq!(event().draft(&bad).unwrap_err().code(), err::ERR_INTERNAL);
}
