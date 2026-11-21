//! S3.6 slice 1b: the namespace create's checks ahead of any mint, read or write, its SEAM-14 decision over CP-019's
//! locked facts (`decide_timed` for `mgmt:tenants.namespaces.create`, exactly as the handler builds it), the T2 event it
//! commits and its 2xx answer. Security-relevant: each DENY is paired with its ALLOW.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_auth::catalogue::{
    ROLE_NAMESPACE_ADMIN, ROLE_SYSTEM_INFRASTRUCTURE_ADMIN, ROLE_SYSTEM_SUPER_ADMIN,
};
use nv_stx_errors::auz;
use nv_stx_metadata::authority::Versioned;
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::role_binding::{
    BindingScope, BindingScopeKind, RoleBinding, binding_subject::Subject,
};
use nv_stx_mgmt_api::dispatch::ScopeRef;
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::id::{NamespaceId, PrincipalId};

use super::*;
use crate::scc_metadata::allowed;

const RID: [u8; 16] = [0x41; 16];
const ME: [u8; 16] = [0x5a; 16];
const TENANT: [u8; 16] = [0x61; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];
const ACTIVE: i32 = 1;
const READ_ONLY: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x02];

fn body(name: &str) -> Vec<u8> {
    NamespaceCreateRequest { name: name.into() }.encode_to_vec()
}
/// The create CP-023 sends: `[Tenant(t)]` (the path's), no If-Match, the name-only body, fields 4, 9 and 14 filled.
fn request() -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OP_NAMESPACE_CREATE.into(),
        target_chain: vec![ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: TENANT.to_vec(),
        }],
        body: body("analytics"),
        deadline_unix_ms: 1,
        principal: Some(dispatch::PrincipalContext {
            principal_id: ME.to_vec(),
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: Vec::new(),
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: CLUSTER.to_vec(),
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

/// ALLOW: cp-023 under host method 0x0101 reaches the create. DENY: the agent's own dispatch, another provider, and
/// names near it.
#[test]
fn s36b_the_allowlist_names_the_namespace_create_for_cp023_only() {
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
    assert!(allowed(&cp, OP_NAMESPACE_CREATE));
    assert!(!allowed(&other, OP_NAMESPACE_CREATE));
    assert!(!allowed(&Origin::Host, OP_NAMESPACE_CREATE));
    for op in [
        "metadata.tenant.namespace.delete",
        "metadata.tenant.namespace.create.x",
        "metadata.namespace.create",
    ] {
        assert!(!allowed(&cp, op), "{op}");
    }
}

/// A named change to a well-formed request.
type Mutation = (&'static str, fn(&mut DispatchRequest));

/// ALLOW: the request parses with its caller, the chain's tenant and the name. DENY before any mint
/// (`ERR_MALFORMED_MESSAGE`): a System chain, two scopes, a zero or short tenant ID, If-Match, a path parameter, a body
/// naming a tenant or a namespace beside the name (an unknown field prost alone would skip), an empty, uppercase or
/// over-long name, no field 4 or 14.
#[test]
fn s36b_a_create_request_is_checked_before_any_mint() {
    let i = create_input(&request()).unwrap();
    assert_eq!(i.caller.principal.as_bytes(), &ME);
    assert_eq!(i.tenant.as_bytes(), &TENANT);
    assert_eq!(i.name.as_str(), "analytics");
    let malformed: [Mutation; 13] = [
        ("system chain", |r| {
            r.target_chain[0].kind = ScopeKind::System as i32;
        }),
        ("two scopes", |r| {
            r.target_chain.push(r.target_chain[0].clone());
        }),
        ("zero tenant", |r| r.target_chain[0].id = vec![0; 16]),
        ("short tenant", |r| r.target_chain[0].id = vec![0x61; 15]),
        ("if-match", |r| r.if_match = Some(0)),
        ("path parameter", |r| {
            r.path_params.push(dispatch::PathParam {
                name: "tenant_id".into(),
                value: "y".into(),
            });
        }),
        ("body tenant field", |r| {
            // field 2, length-delimited, 16 bytes: a tenant the body must never name
            r.body.extend_from_slice(&[0x12, 0x10]);
            r.body.extend_from_slice(&[0x62; 16]);
        }),
        ("body namespace field", |r| {
            r.body.extend_from_slice(&[0x1a, 0x10]);
            r.body.extend_from_slice(&[0x71; 16]);
        }),
        ("empty name", |r| r.body = body("")),
        ("uppercase name", |r| r.body = body("Analytics")),
        ("long name", |r| r.body = body(&"a".repeat(64))),
        ("no principal", |r| r.principal = None),
        ("no generation", |r| r.principal_state_generation = 0),
    ];
    for (why, f) in malformed {
        let mut r = request();
        f(&mut r);
        assert_eq!(
            create_input(&r).err(),
            Some(err::ERR_MALFORMED_MESSAGE),
            "{why}"
        );
    }
}

/// The facts CP-019 hands the decision: `ME`'s system-home `0x04` at generation 3 (`None`: a tenant-home principal)
/// and one Active System binding of `ME` to each of `roles`.
fn facts(home: bool, roles: &[[u8; 16]]) -> SystemAuthzFacts {
    SystemAuthzFacts {
        principal: home.then(|| Versioned {
            record: PrincipalRecord {
                principal_id: ME.to_vec(),
                kind: 1,
                home_tenant_id: Vec::new(),
                state: PRINCIPAL_ACTIVE,
                state_generation: 3,
            },
            revision: 1,
        }),
        bindings: roles
            .iter()
            .enumerate()
            .map(|(i, role)| Versioned {
                record: RoleBinding {
                    binding_id: vec![0xb0 + i as u8; 16],
                    subject: Some(Subject::PrincipalId(ME.to_vec())),
                    role_id: role.to_vec(),
                    scope: Some(BindingScope {
                        kind: BindingScopeKind::System as i32,
                        ..Default::default()
                    }),
                    generation: 1,
                    state: ACTIVE,
                    ..Default::default()
                },
                revision: 1,
            })
            .collect(),
        snapshot_ts: 7,
        digest: [0; 32],
    }
}
/// The handler's decision for `ME` (session at generation 3) on `mgmt:tenants.namespaces.create`; `root` names `ME`
/// the system root.
fn decided(f: &SystemAuthzFacts, root: bool) -> Result<(), ErrorCode> {
    let rq = SystemEvaluateRequest {
        request_id: RID,
        principal: PrincipalId::from_bytes(ME).unwrap(),
        principal_state_generation: nv_stx_types::generation::PrincipalStateGeneration::new(3)
            .unwrap(),
        action: nv_stx_auth::catalogue::ACTION_TENANTS_NAMESPACES_CREATE
            .parse()
            .unwrap(),
        cluster: nv_stx_types::id::ClusterId::from_bytes(CLUSTER).unwrap(),
    };
    let root = root.then(|| PrincipalId::from_bytes(ME).unwrap());
    super::super::tenant_create::decide(&rq, f, None, root)
}

/// ALLOW: an Active System super-admin binding. DENY (`AUZ_DENIED`): a System principal holding only
/// `system.infrastructure-admin`, only the read-only System role, only a namespace role, or no binding; the system root
/// by its implicit role alone; a principal with no system-home row (a tenant's root or admin, its own tenant's too).
#[test]
fn s36b_only_a_super_admin_binding_creates_a_namespace() {
    assert_eq!(
        decided(&facts(true, &[ROLE_SYSTEM_SUPER_ADMIN]), false),
        Ok(())
    );
    for (why, f, root) in [
        (
            "infra-admin",
            facts(true, &[ROLE_SYSTEM_INFRASTRUCTURE_ADMIN]),
            false,
        ),
        ("read-only", facts(true, &[READ_ONLY]), false),
        ("no binding", facts(true, &[]), false),
        ("the root, no binding", facts(true, &[]), true),
        (
            "namespace.admin",
            facts(true, &[ROLE_NAMESPACE_ADMIN]),
            false,
        ),
        (
            "tenant-home",
            facts(false, &[ROLE_SYSTEM_SUPER_ADMIN]),
            false,
        ),
    ] {
        assert_eq!(decided(&f, root), Err(auz::AUZ_DENIED), "{why}");
    }
}

fn create_event() -> CreateEvent {
    CreateEvent {
        event_id: [0xae; 16],
        node: [0x0e; 16],
        boot_epoch: 2,
        actor: ME,
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xa7; 32]),
    }
}
fn audit_of() -> NamespaceCreateAudit {
    NamespaceCreateAudit {
        tenant: TenantId::from_bytes(TENANT).unwrap(),
        namespace: NamespaceId::from_bytes([0x71; 16]).unwrap(),
    }
}

/// The T2 event (SEAM-18 kind `0x00070021`): the System stream's T2 partition 0, actor the creator, target the new
/// namespace in its namespace scope, action 142, field 15 the actor key digest (never the key), details the tenant and
/// the namespace; it passes the SEAM-18 codec, and one naming no namespace does not.
#[test]
fn s36b_the_t2_event_names_actor_tenant_and_namespace() {
    use nv_stx_telemetry::audit::proto::{
        ScopeKind as TelScope, StreamKind, audit_details::Details,
    };
    let e = create_event().event(&audit_of());
    assert_eq!(
        e.kind_code,
        nv_stx_telemetry::audit::kinds::MGT_TENANT_NAMESPACE_CREATED
    );
    let stream = e.stream.as_ref().unwrap();
    assert_eq!(stream.stream_kind, StreamKind::T2 as i32);
    assert_eq!(stream.partition, vec![0, 0]);
    assert_eq!(stream.scope.as_ref().unwrap().kind, TelScope::System as i32);
    let target = e.target.as_ref().unwrap();
    let scope = target.scope.as_ref().unwrap();
    assert_eq!(
        (
            scope.kind,
            scope.tenant_id.as_slice(),
            scope.namespace_id.as_slice()
        ),
        (TelScope::Namespace as i32, &TENANT[..], &[0x71; 16][..])
    );
    assert_eq!(
        (target.resource_kind.as_str(), target.resource_id.as_slice()),
        ("namespace", &[0x71; 16][..])
    );
    assert_eq!(e.action, 142);
    assert_eq!(e.idempotency_digest, vec![0xa7; 32]);
    let Some(Details::MgtTenantNamespaceCreated(d)) = e.details.as_ref().unwrap().details.as_ref()
    else {
        panic!("details");
    };
    assert_eq!(
        (d.tenant_id.as_slice(), d.namespace_id.as_slice()),
        (&TENANT[..], &[0x71; 16][..])
    );
    assert!(nv_stx_telemetry::audit::encode(&e).is_ok());
    let mut bad = e.clone();
    if let Some(Details::MgtTenantNamespaceCreated(d)) =
        bad.details.as_mut().and_then(|d| d.details.as_mut())
    {
        d.namespace_id.clear();
    }
    assert!(nv_stx_telemetry::audit::encode(&bad).is_err());
}

/// The 2xx: 201, the new NamespaceOwnership as body (namespace, the path's tenant, created at, Active), revision 1 and
/// a T2 `AuditRef` the agent's system-route check accepts; a replay answers the same; a taken name is 409, an unknown
/// tenant the concealed 404, a refused actor 403, each with no `AuditRef`.
#[test]
fn s36b_the_2xx_carries_the_namespace_its_tenant_and_the_system_t2_audit_ref() {
    let w = NamespaceWritten {
        namespace: NamespaceId::from_bytes([0x71; 16]).unwrap(),
        created_unix_ms: 1_800_000_000_000,
        audit_seq: 4,
        audit_event_id: [0xae; 16],
        replayed: false,
    };
    let tenant = TenantId::from_bytes(TENANT).unwrap();
    let commit = nv_stx_types::id::CommitId::from_bytes([0xb9; 16]).unwrap();
    let r = create_answer(Ok(w), tenant, &RID, commit);
    assert_eq!((r.status, r.etag_revision), (201, Some(1)));
    let o = NamespaceOwnership::decode(r.body.as_slice()).unwrap();
    assert_eq!(
        (o.namespace_id, o.tenant_id, o.created_unix_ms, o.state),
        (
            vec![0x71; 16],
            TENANT.to_vec(),
            1_800_000_000_000,
            NAMESPACE_OWNERSHIP_ACTIVE
        )
    );
    assert_eq!(dispatch::check_system_audit(&r), Ok(()));
    let replay = create_answer(
        Ok(NamespaceWritten {
            replayed: true,
            ..w
        }),
        tenant,
        &RID,
        commit,
    );
    assert_eq!((replay.status, &replay.body), (201, &r.body));
    assert_eq!(replay.audit_ref, r.audit_ref);
    for (code, status) in [
        (nv_stx_errors::md::MD_NAMESPACE_NAME_TAKEN, 409),
        (err::ERR_CONCEALED_NOT_FOUND, 404),
        (auz::AUZ_DENIED, 403),
    ] {
        let a = create_answer(
            Err(nv_stx_errors::NvStxError::builder(code).build()),
            tenant,
            &RID,
            commit,
        );
        assert_eq!(a.status, status, "{code}");
        assert!(a.audit_ref.is_empty());
    }
}

/// The route's constants are the registry's.
#[test]
fn s36b_operation_and_action_are_the_registrys() {
    let row = nv_stx_mgmt_api::generated::routes::ROUTES
        .iter()
        .find(|r| r.operation.0 == OPERATION)
        .unwrap();
    assert_eq!(row.audit_code.map(u32::from), Some(ACTION));
    assert_eq!(row.path_template, "/v1/tenants/{tenant_id}/namespaces");
}
