//! S3.6 slice 1a: the tenant create's checks ahead of any mint, read or write, its SEAM-14 decision over CP-019's locked
//! facts (`decide_timed`, exactly as the handler builds it), the T2 event it commits and its 2xx answer.
//! Security-relevant: each DENY is paired with its ALLOW.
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
use nv_stx_types::id::{PrincipalId, TenantId};

use super::*;
use crate::scc_metadata::allowed;

const RID: [u8; 16] = [0x41; 16];
const ME: [u8; 16] = [0x5a; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];
const ACTIVE: i32 = 1;
const READ_ONLY: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x02];

fn cluster() -> nv_stx_types::id::ClusterId {
    nv_stx_types::id::ClusterId::from_bytes(CLUSTER).unwrap()
}
fn body(f: impl FnOnce(&mut TenantRecord)) -> Vec<u8> {
    let mut t = TenantRecord {
        name: "acme".into(),
        ..TenantRecord::default()
    };
    f(&mut t);
    t.encode_to_vec()
}
/// The create CP-023 sends: `[System(cluster)]`, no If-Match, the name-only body, fields 4, 9 and 14 filled.
fn request() -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OP_TENANT_CREATE.into(),
        target_chain: vec![ScopeRef {
            kind: ScopeKind::System as i32,
            id: CLUSTER.to_vec(),
        }],
        body: body(|_| {}),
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
/// names near it (slice 1b's `metadata.tenant.namespace.create` is its own operation, held by its own test).
#[test]
fn s36_the_allowlist_names_the_tenant_create_for_cp023_only() {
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
    assert!(allowed(&cp, OP_TENANT_CREATE));
    assert!(!allowed(&other, OP_TENANT_CREATE));
    assert!(!allowed(&Origin::Host, OP_TENANT_CREATE));
    for op in [
        "metadata.tenant.delete",
        "metadata.tenant.create.x",
        "metadata.namespace.create",
    ] {
        assert!(!allowed(&cp, op), "{op}");
    }
}

/// A named change to a well-formed request.
type Mutation = (&'static str, fn(&mut DispatchRequest));

/// ALLOW: the request parses with its caller and name. DENY before any mint: another chain, If-Match, a path parameter,
/// a client-chosen tenant ID or root, a state or generation, an empty, uppercase or punycode name, no field 4 or 14
/// (`ERR_MALFORMED_MESSAGE`); another cluster (`ERR_CONCEALED_NOT_FOUND`); no verified cluster
/// (`ERR_DEPENDENCY_UNAVAILABLE`).
#[test]
fn s36_a_create_request_is_checked_before_any_mint() {
    let i = create_input(&request(), Some(cluster())).unwrap();
    assert_eq!(i.caller.principal.as_bytes(), &ME);
    assert_eq!(i.name.as_str(), "acme");
    let malformed: [Mutation; 12] = [
        ("tenant chain", |r| {
            r.target_chain[0].kind = ScopeKind::Tenant as i32;
        }),
        ("two scopes", |r| {
            r.target_chain.push(r.target_chain[0].clone());
        }),
        ("if-match", |r| r.if_match = Some(0)),
        ("path parameter", |r| {
            r.path_params.push(dispatch::PathParam {
                name: "x".into(),
                value: "y".into(),
            });
        }),
        ("client tenant id", |r| {
            r.body = body(|t| t.tenant_id = vec![0x61; 16])
        }),
        ("client root", |r| {
            r.body = body(|t| t.root_principal = vec![0x62; 16])
        }),
        ("state", |r| r.body = body(|t| t.state = 1)),
        ("generation", |r| r.body = body(|t| t.state_generation = 1)),
        ("empty name", |r| r.body = body(|t| t.name = String::new())),
        ("uppercase name", |r| {
            r.body = body(|t| t.name = "Acme".into())
        }),
        ("no principal", |r| r.principal = None),
        ("no generation", |r| r.principal_state_generation = 0),
    ];
    for (why, f) in malformed {
        let mut r = request();
        f(&mut r);
        assert_eq!(
            create_input(&r, Some(cluster())).err(),
            Some(err::ERR_MALFORMED_MESSAGE),
            "{why}"
        );
    }
    let mut r = request();
    r.target_chain[0].id = vec![0x0d; 16];
    assert_eq!(
        create_input(&r, Some(cluster())).err(),
        Some(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert_eq!(
        create_input(&request(), None).err(),
        Some(err::ERR_DEPENDENCY_UNAVAILABLE)
    );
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
/// The handler's decision for `ME` (session at generation 3); `root` names `ME` the system root.
fn decided(f: &SystemAuthzFacts, root: bool) -> Result<(), ErrorCode> {
    let rq = SystemEvaluateRequest {
        request_id: RID,
        principal: PrincipalId::from_bytes(ME).unwrap(),
        principal_state_generation: nv_stx_types::generation::PrincipalStateGeneration::new(3)
            .unwrap(),
        action: nv_stx_auth::catalogue::ACTION_TENANTS_CREATE
            .parse()
            .unwrap(),
        cluster: cluster(),
    };
    let root = root.then(|| PrincipalId::from_bytes(ME).unwrap());
    decide(&rq, f, None, root)
}

/// ALLOW: an Active System super-admin binding. DENY (`AUZ_DENIED`): a System principal holding only
/// `system.infrastructure-admin`, only the read-only System role, only a namespace role, or no binding; the system root
/// by its implicit role alone (it never holds the action); a principal with no system-home row (a tenant's root).
#[test]
fn s36_only_a_super_admin_binding_creates_a_tenant() {
    assert_eq!(
        decided(&facts(true, &[ROLE_SYSTEM_SUPER_ADMIN]), false),
        Ok(())
    );
    assert_eq!(
        decided(
            &facts(
                true,
                &[ROLE_SYSTEM_INFRASTRUCTURE_ADMIN, ROLE_SYSTEM_SUPER_ADMIN]
            ),
            false
        ),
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
fn audit_of() -> TenantCreateAudit {
    TenantCreateAudit {
        tenant: TenantId::from_bytes([0x61; 16]).unwrap(),
        root: PrincipalId::from_bytes([0x62; 16]).unwrap(),
    }
}

/// The T2 event (SEAM-18 kind `0x00070020`): the System stream's T2 partition 0, actor the creator, target the new
/// tenant in its tenant scope, action 141, field 15 the actor key digest (never the key), details the tenant and its
/// root; it passes the SEAM-18 codec, and one naming no root does not.
#[test]
fn s36_the_t2_event_names_actor_tenant_and_root() {
    use nv_stx_telemetry::audit::proto::{
        ScopeKind as TelScope, StreamKind, audit_details::Details,
    };
    let e = create_event().event(&audit_of());
    assert_eq!(
        e.kind_code,
        nv_stx_telemetry::audit::kinds::MGT_TENANT_CREATED
    );
    let stream = e.stream.as_ref().unwrap();
    assert_eq!(stream.stream_kind, StreamKind::T2 as i32);
    assert_eq!(stream.partition, vec![0, 0]);
    assert_eq!(stream.scope.as_ref().unwrap().kind, TelScope::System as i32);
    let target = e.target.as_ref().unwrap();
    let scope = target.scope.as_ref().unwrap();
    assert_eq!(
        (scope.kind, scope.tenant_id.as_slice()),
        (TelScope::Tenant as i32, &[0x61; 16][..])
    );
    assert_eq!(
        (target.resource_kind.as_str(), target.resource_id.as_slice()),
        ("tenant", &[0x61; 16][..])
    );
    assert_eq!(e.action, 141);
    assert_eq!(e.idempotency_digest, vec![0xa7; 32]);
    let Some(Details::MgtTenantCreated(d)) = e.details.as_ref().unwrap().details.as_ref() else {
        panic!("details");
    };
    assert_eq!(
        (d.tenant_id.as_slice(), d.root_principal_id.as_slice()),
        (&[0x61; 16][..], &[0x62; 16][..])
    );
    assert!(nv_stx_telemetry::audit::encode(&e).is_ok());
    let mut bad = e.clone();
    if let Some(Details::MgtTenantCreated(d)) =
        bad.details.as_mut().and_then(|d| d.details.as_mut())
    {
        d.root_principal_id.clear();
    }
    assert!(nv_stx_telemetry::audit::encode(&bad).is_err());
}

/// The 2xx: 201, the new TenantRecord as body (ID, root, Active, generation 1, name), revision 1 and a T2 `AuditRef`
/// the agent's system-route check accepts; a replay answers the tenant without its root; a taken name is 409 with no
/// `AuditRef`.
#[test]
fn s36_the_2xx_carries_the_tenant_its_root_and_the_system_t2_audit_ref() {
    let w = TenantWritten {
        tenant: TenantId::from_bytes([0x61; 16]).unwrap(),
        root: Some(PrincipalId::from_bytes([0x62; 16]).unwrap()),
        audit_seq: 4,
        audit_event_id: [0xae; 16],
        replayed: false,
    };
    let commit = nv_stx_types::id::CommitId::from_bytes([0xb9; 16]).unwrap();
    let name = TenantName::parse("acme").unwrap();
    let r = create_answer(Ok(w), &name, &RID, commit);
    assert_eq!((r.status, r.etag_revision), (201, Some(1)));
    let t = TenantRecord::decode(r.body.as_slice()).unwrap();
    assert_eq!(
        (
            t.tenant_id,
            t.root_principal,
            t.state,
            t.state_generation,
            t.name.as_str()
        ),
        (vec![0x61; 16], vec![0x62; 16], TENANT_ACTIVE, 1, "acme")
    );
    assert_eq!(dispatch::check_system_audit(&r), Ok(()));
    let replay = create_answer(
        Ok(TenantWritten {
            replayed: true,
            root: None,
            ..w
        }),
        &name,
        &RID,
        commit,
    );
    assert_eq!(replay.status, 201);
    let t = TenantRecord::decode(replay.body.as_slice()).unwrap();
    assert!(t.root_principal.is_empty());
    assert_eq!(replay.audit_ref, r.audit_ref);
    let taken = create_answer(
        Err(nv_stx_errors::NvStxError::builder(nv_stx_errors::md::MD_TENANT_NAME_TAKEN).build()),
        &name,
        &RID,
        commit,
    );
    assert_eq!(taken.status, 409);
    assert!(taken.audit_ref.is_empty());
    let denied = create_answer(
        Err(nv_stx_errors::NvStxError::builder(auz::AUZ_DENIED).build()),
        &name,
        &RID,
        commit,
    );
    assert_eq!(denied.status, 403);
}

/// The route's constants are the registry's.
#[test]
fn s36_operation_and_action_are_the_registrys() {
    let row = nv_stx_mgmt_api::generated::routes::ROUTES
        .iter()
        .find(|r| r.operation.0 == OPERATION)
        .unwrap();
    assert_eq!(row.audit_code.map(u32::from), Some(ACTION));
    assert_eq!(row.path_template, "/v1/tenants");
}
