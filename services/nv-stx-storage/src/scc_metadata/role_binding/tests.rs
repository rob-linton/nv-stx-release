//! S4.7 slice 5: storage's role-binding dispatch. ALLOW: CP-023's two inner operations are allowlisted; a create
//! body of exactly the subject and role and a revoke body of exactly the binding ID are admitted; each write's audit
//! event passes the SEAM-18 codec in this namespace's T1 stream; a write's answer carries the binding, its generation
//! and an AuditRef CP-023 accepts for this namespace. DENY: the host origin and any other operation; a body with any
//! other field set (an ID, condition, expiry, grant option, scope or state), a group subject, an `If-Match`, a missing
//! principal; a revoke of a revoked binding carries no AuditRef.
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
const SUBJECT: [u8; 16] = [0x5b; 16];
const ROLE: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x0D];

fn scope() -> nv_stx_types::NamespaceScope {
    nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes(TENANT).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes(NS).unwrap(),
    }
}

fn request(op: &str, body: &NamespaceRoleBinding) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: op.into(),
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
        body: body.encode_to_vec(),
        deadline_unix_ms: 1_800_000_002_000,
        principal_state_generation: 7,
        ..DispatchRequest::default()
    }
}

fn create_body() -> NamespaceRoleBinding {
    NamespaceRoleBinding {
        subject: Some(Subject::PrincipalId(SUBJECT.to_vec())),
        role_id: ROLE.to_vec(),
        ..NamespaceRoleBinding::default()
    }
}

fn revoke_body() -> NamespaceRoleBinding {
    NamespaceRoleBinding {
        binding_id: vec![0xb1; 16],
        ..NamespaceRoleBinding::default()
    }
}

#[test]
fn s47_5_cp023s_two_inner_operations_are_allowlisted_and_nothing_else() {
    let cp = Origin::Provider {
        code: HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    };
    assert!(allowed(&cp, OP_ROLE_BINDING_CREATE));
    assert!(allowed(&cp, OP_ROLE_BINDING_REVOKE));
    assert!(!allowed(&Origin::Host, OP_ROLE_BINDING_CREATE));
    assert!(!allowed(&cp, "metadata.namespace_role_binding.delete"));
    let other = Origin::Provider {
        code: HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-021".into(),
        release_digest: [0xc2; 32],
    };
    assert!(!allowed(&other, OP_ROLE_BINDING_REVOKE));
}

#[test]
fn s47_5_a_body_of_exactly_the_named_fields_is_admitted_and_nothing_more() {
    // ALLOW
    let c = binding_input(&request(OP_ROLE_BINDING_CREATE, &create_body()), true).unwrap();
    assert_eq!(
        c.ask,
        Ask::Create {
            subject: PrincipalId::from_bytes(SUBJECT).unwrap(),
            role: RoleId::from_bytes(ROLE).unwrap(),
        }
    );
    assert_eq!(c.scope, scope());
    let r = binding_input(&request(OP_ROLE_BINDING_REVOKE, &revoke_body()), false).unwrap();
    assert_eq!(
        r.ask,
        Ask::Revoke {
            binding: RoleBindingId::from_bytes([0xb1; 16]).unwrap()
        }
    );
    // DENY: any other field the caller could smuggle in
    let mut extra = Vec::new();
    let smuggled: [fn(&mut NamespaceRoleBinding); 8] = [
        |b: &mut NamespaceRoleBinding| b.binding_id = vec![0xb1; 16],
        |b: &mut NamespaceRoleBinding| b.delegable = true,
        |b: &mut NamespaceRoleBinding| b.not_after_ns = Some(9),
        |b: &mut NamespaceRoleBinding| b.generation = 1,
        |b: &mut NamespaceRoleBinding| b.state = 1,
        |b: &mut NamespaceRoleBinding| b.granted_by = vec![0x5a; 16],
        |b: &mut NamespaceRoleBinding| b.subject = Some(Subject::GroupId(vec![0x6b; 16])),
        |b: &mut NamespaceRoleBinding| b.role_id = vec![1; 15],
    ];
    for f in smuggled {
        let mut b = create_body();
        f(&mut b);
        extra.push(b);
    }
    for b in &extra {
        assert_eq!(
            binding_input(&request(OP_ROLE_BINDING_CREATE, b), true).unwrap_err(),
            err::ERR_MALFORMED_MESSAGE,
            "{b:?}"
        );
    }
    let mut rv = revoke_body();
    rv.role_id = ROLE.to_vec();
    assert_eq!(
        binding_input(&request(OP_ROLE_BINDING_REVOKE, &rv), false).unwrap_err(),
        err::ERR_MALFORMED_MESSAGE
    );
    // DENY: an If-Match, or no principal
    let mut m = request(OP_ROLE_BINDING_CREATE, &create_body());
    m.if_match = Some(1);
    assert_eq!(
        binding_input(&m, true).unwrap_err(),
        err::ERR_MALFORMED_MESSAGE
    );
    let mut m = request(OP_ROLE_BINDING_CREATE, &create_body());
    m.principal = None;
    assert_eq!(
        binding_input(&m, true).unwrap_err(),
        err::ERR_MALFORMED_MESSAGE
    );
}

fn event(created: bool) -> BindingEvent {
    BindingEvent {
        created,
        event_id: [0xae; 16],
        outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0xe1; 16]).unwrap(),
        commit: nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap(),
        policy_generation: 5,
        node: [0x1e; 16],
        boot_epoch: 2,
        scope: scope(),
        actor: [0x5a; 16],
        binding: [0xb1; 16],
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xa7; 32]),
    }
}

#[test]
fn s47_5_each_writes_event_passes_the_codec_in_this_namespaces_t1_stream() {
    for (created, name, action) in [
        (true, "mgt.namespace.role_binding_created", 95),
        (false, "mgt.namespace.role_binding_revoked", 96),
    ] {
        let (draft, id) = event(created).draft().unwrap();
        assert_eq!(id, [0xae; 16]);
        assert_eq!(draft.partition, 0);
        let d = nv_stx_telemetry::audit::decode(&draft.data).unwrap();
        assert_eq!(d.kind().to_string(), name);
        let ev = d.event();
        assert_eq!(ev.action, action);
        let t = ev.target.as_ref().unwrap();
        assert_eq!(
            (t.resource_kind.as_str(), t.resource_id.as_slice()),
            ("role_binding", &[0xb1; 16][..])
        );
    }
}

#[test]
fn s47_5_operations_and_actions_are_the_registrys() {
    for (op, action) in [
        (CREATE_OPERATION, CREATE_ACTION),
        (REVOKE_OPERATION, REVOKE_ACTION),
    ] {
        let row = nv_stx_mgmt_api::generated::routes::ROUTES
            .iter()
            .find(|r| r.operation.0 == op)
            .unwrap();
        assert_eq!(row.audit_code.map(u32::from), Some(action));
    }
}

#[test]
fn s47_5_a_writes_answer_carries_its_audit_ref_and_a_noop_revoke_none() {
    use nv_stx_cp_019_tikv_metadata::role_binding_admin::BindingWritten;
    use nv_stx_metadata::authority::OutboxPosition;
    let commit = nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap();
    let binding = RoleBindingId::from_bytes([0xb1; 16]).unwrap();
    let w = BindingWritten {
        binding,
        generation: 1,
        audit: Some((
            OutboxPosition {
                partition: 0,
                commit_order: 9,
            },
            [0xae; 16],
        )),
        replayed: false,
    };
    let r = binding_answer(Ok(w), true, scope(), &RID, commit);
    assert_eq!((r.status, r.etag_revision), (201, Some(1)));
    assert_eq!(r.body, [0xb1; 16]);
    dispatch::check_route_audit(&r, &TENANT, &NS).unwrap();
    assert!(dispatch::check_route_audit(&r, &TENANT, &[0x82; 16]).is_err());
    let noop = BindingWritten {
        generation: 2,
        audit: None,
        ..w
    };
    let r = binding_answer(Ok(noop), false, scope(), &RID, commit);
    assert_eq!((r.status, r.etag_revision), (200, Some(2)));
    assert!(r.audit_ref.is_empty());
    // a refusal is its problem document, never a 2xx
    let denied = binding_answer(
        Err(nv_stx_errors::NvStxError::builder(nv_stx_errors::auz::AUZ_DENIED).build()),
        true,
        scope(),
        &RID,
        commit,
    );
    assert_eq!(denied.status, 403);
}
