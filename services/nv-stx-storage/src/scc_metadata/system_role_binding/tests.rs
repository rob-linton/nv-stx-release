//! S4.2-C: the System grant's checks ahead of any grant, read or write, its SEAM-14 decision over CP-019's locked facts
//! (`decide_timed` and `may_grant`, exactly as the handler builds them), the T2 event it commits and its 2xx answer.
//! Security-relevant (nv-stx7's SEAM-14 ruling of 18 November 2026, item 5): each DENY is paired with its ALLOW.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_auth::catalogue::{ROLE_SYSTEM_INFRASTRUCTURE_ADMIN, ROLE_SYSTEM_SUPER_ADMIN};
use nv_stx_metadata::authority::Versioned;
use nv_stx_metadata::records::cluster_session::PrincipalRecord;
use nv_stx_metadata::records::role_binding::{BindingScope, BindingScopeKind};
use nv_stx_mgmt_api::dispatch::ScopeRef;
use nv_stx_mgmt_api::scc::Origin;

use super::*;
use crate::scc_metadata::allowed;

const RID: [u8; 16] = [0x41; 16];
const ME: [u8; 16] = [0x5a; 16];
const SUBJECT: [u8; 16] = [0x5c; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];
const ACTIVE: i32 = 1;
const T: u64 = 1_800_000_000_000; // ms

fn cluster() -> nv_stx_types::id::ClusterId {
    nv_stx_types::id::ClusterId::from_bytes(CLUSTER).unwrap()
}
fn system_binding_scope() -> BindingScope {
    BindingScope {
        kind: BindingScopeKind::System as i32,
        ..Default::default()
    }
}
fn body(f: impl FnOnce(&mut RoleBinding)) -> Vec<u8> {
    let mut b = RoleBinding {
        subject: Some(Subject::PrincipalId(SUBJECT.to_vec())),
        role_id: ROLE_SYSTEM_SUPER_ADMIN.to_vec(),
        scope: Some(system_binding_scope()),
        ..RoleBinding::default()
    };
    f(&mut b);
    b.encode_to_vec()
}
/// The grant CP-023 sends: `[System(cluster)]`, no If-Match, the binding body, fields 4, 9 and 14 filled.
fn request() -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OP_SYSTEM_ROLE_BINDING_CREATE.into(),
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

/// ALLOW: cp-023 under host method 0x0101 reaches the grant. DENY: the agent's own dispatch, another provider, and
/// names near it.
#[test]
fn s42c_the_allowlist_names_the_grant_for_cp023_only() {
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
    assert!(allowed(&cp, OP_SYSTEM_ROLE_BINDING_CREATE));
    assert!(!allowed(&other, OP_SYSTEM_ROLE_BINDING_CREATE));
    assert!(!allowed(&Origin::Host, OP_SYSTEM_ROLE_BINDING_CREATE));
    for op in [
        "metadata.system_role_binding.revoke",
        "metadata.system_role_binding.create.x",
        "metadata.system_role_binding.list",
    ] {
        assert!(!allowed(&cp, op), "{op}");
    }
}

/// A named change to a well-formed request.
type Mutation = (&'static str, fn(&mut DispatchRequest));

/// ALLOW: the request parses with its caller, subject and spec (role, scope, conditions and expiry are CP-019's to
/// refuse, so a non-System scope still parses). DENY before any grant: another chain, If-Match, a path parameter, a
/// server-assigned field, a group subject, a malformed role, no field 4, 9 or 14 (`ERR_MALFORMED_MESSAGE`); another
/// cluster (`ERR_CONCEALED_NOT_FOUND`); no verified cluster (`ERR_DEPENDENCY_UNAVAILABLE`).
#[test]
fn s42c_a_grant_request_is_checked_before_any_grant() {
    let i = grant_input(&request(), Some(cluster())).unwrap();
    assert_eq!(i.caller.principal.as_bytes(), &ME);
    assert_eq!(i.subject.as_bytes(), &SUBJECT);
    assert_eq!(i.spec.role.as_bytes(), &ROLE_SYSTEM_SUPER_ADMIN);
    assert_eq!(i.spec.not_after_ns, None);
    let mut r = request();
    r.body = body(|b| {
        b.scope = Some(BindingScope {
            kind: BindingScopeKind::Tenant as i32,
            tenant_id: vec![0x61; 16],
            ..Default::default()
        });
        b.not_after_ns = Some(5);
    });
    let i = grant_input(&r, Some(cluster())).unwrap();
    assert_eq!(i.spec.not_after_ns, Some(5));
    let malformed: [Mutation; 13] = [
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
        ("binding id", |r| {
            r.body = body(|b| b.binding_id = vec![1; 16])
        }),
        ("grant option", |r| r.body = body(|b| b.delegable = true)),
        ("granter", |r| r.body = body(|b| b.granted_by = ME.to_vec())),
        ("generation", |r| r.body = body(|b| b.generation = 1)),
        ("state", |r| r.body = body(|b| b.state = ACTIVE)),
        ("short role", |r| r.body = body(|b| b.role_id = vec![1; 4])),
        ("no subject", |r| r.body = body(|b| b.subject = None)),
        ("no principal", |r| r.principal = None),
        ("no generation", |r| r.principal_state_generation = 0),
    ];
    for (why, f) in malformed {
        let mut r = request();
        f(&mut r);
        assert_eq!(
            grant_input(&r, Some(cluster())).err(),
            Some(err::ERR_MALFORMED_MESSAGE),
            "{why}"
        );
    }
    let mut r = request();
    r.target_chain[0].id = vec![0x0d; 16];
    assert_eq!(
        grant_input(&r, Some(cluster())).err(),
        Some(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert_eq!(
        grant_input(&request(), None).err(),
        Some(err::ERR_DEPENDENCY_UNAVAILABLE)
    );
}

/// A System row: (binding ID, subject, role, delegable, expiry ns).
type Row = ([u8; 16], [u8; 16], [u8; 16], bool, Option<u64>);

/// The facts CP-019 hands the decision: `ME`'s system-home `0x04` at generation 3 (`None`: a tenant-home principal)
/// and `rows`.
fn facts(home: bool, generation: u64, rows: &[Row]) -> SystemAuthzFacts {
    SystemAuthzFacts {
        principal: home.then(|| Versioned {
            record: PrincipalRecord {
                principal_id: ME.to_vec(),
                kind: 1,
                home_tenant_id: Vec::new(),
                state: PRINCIPAL_ACTIVE,
                state_generation: generation,
            },
            revision: 1,
        }),
        bindings: rows
            .iter()
            .map(|(id, who, role, delegable, not_after)| Versioned {
                record: RoleBinding {
                    binding_id: id.to_vec(),
                    subject: Some(Subject::PrincipalId(who.to_vec())),
                    role_id: role.to_vec(),
                    scope: Some(system_binding_scope()),
                    delegable: *delegable,
                    generation: 1,
                    state: ACTIVE,
                    not_after_ns: *not_after,
                    ..Default::default()
                },
                revision: 1,
            })
            .collect(),
        snapshot_ts: 7,
        digest: [0; 32],
    }
}
fn qualified(lower_ms: u64, upper_ms: u64) -> Option<ServedTime> {
    Some(ServedTime {
        lower_ms,
        upper_ms,
        quality: nv_stx_auth::cluster_session::wire::QUALITY_QUALIFIED,
    })
}
/// The handler's decision for `ME` granting `subject` until `not_after`, for a session at generation 3; `root` names
/// `ME` the system root.
fn grounds(
    f: &SystemAuthzFacts,
    root: bool,
    subject: [u8; 16],
    not_after: Option<u64>,
    now: Option<ServedTime>,
) -> Result<SystemGrantGrounds, ErrorCode> {
    grounds_for(ROLE_SYSTEM_SUPER_ADMIN, f, root, subject, not_after, now)
}
fn create_rq() -> SystemEvaluateRequest {
    SystemEvaluateRequest {
        request_id: RID,
        principal: PrincipalId::from_bytes(ME).unwrap(),
        principal_state_generation: nv_stx_types::generation::PrincipalStateGeneration::new(3)
            .unwrap(),
        action: nv_stx_auth::catalogue::ACTION_SYSTEM_ROLE_BINDINGS_CREATE
            .parse()
            .unwrap(),
        cluster: cluster(),
    }
}
/// [`grounds`] for a grant of `role`.
fn grounds_for(
    role: [u8; 16],
    f: &SystemAuthzFacts,
    root: bool,
    subject: [u8; 16],
    not_after: Option<u64>,
    now: Option<ServedTime>,
) -> Result<SystemGrantGrounds, ErrorCode> {
    let rq = create_rq();
    let root = root.then(|| PrincipalId::from_bytes(ME).unwrap());
    grant_grounds(
        &rq,
        f,
        now.as_ref(),
        root,
        PrincipalId::from_bytes(subject).unwrap(),
        RoleId::from_bytes(role).unwrap(),
        not_after,
    )
}

/// Ruling items 2 and 5: ALLOW the system root (system-home, Active at its session's generation, no binding) the
/// first-grant ground. DENY: no record naming a root (the product today), `AUZ_DENIED`; the root at a moved
/// generation, `AUZ_POLICY_CHANGED`; a tenant-home principal named as root, `AUZ_DENIED`; anyone else without a
/// binding, or with only an infrastructure-admin binding, `AUZ_DENIED` (S4.2-D: only the root's closed implicit set
/// holds the action, whatever its bindings; the root with an infrastructure-admin binding still has the ground).
#[test]
fn s42c_the_root_alone_has_the_first_grant_ground() {
    use nv_stx_errors::auz;
    let none: [Row; 0] = [];
    assert_eq!(
        grounds(&facts(true, 3, &none), true, SUBJECT, None, None),
        Ok(SystemGrantGrounds::FirstGrant)
    );
    assert_eq!(
        grounds(&facts(true, 3, &none), false, SUBJECT, None, None),
        Err(auz::AUZ_DENIED)
    );
    assert_eq!(
        grounds(&facts(true, 4, &none), true, SUBJECT, None, None),
        Err(auz::AUZ_POLICY_CHANGED)
    );
    assert_eq!(
        grounds(&facts(false, 3, &none), true, SUBJECT, None, None),
        Err(auz::AUZ_DENIED)
    );
    let infra = [([0xb1; 16], ME, ROLE_SYSTEM_INFRASTRUCTURE_ADMIN, true, None)];
    assert_eq!(
        grounds(&facts(true, 3, &infra), false, SUBJECT, None, None),
        Err(auz::AUZ_DENIED)
    );
    assert_eq!(
        grounds(&facts(true, 3, &infra), true, SUBJECT, None, None),
        Ok(SystemGrantGrounds::FirstGrant)
    );
}

/// Ruling items 4 and 5: ALLOW a super administrator's grant of another principal on a delegable binding (the root
/// holding one grants as a super administrator, never through the gate). DENY through `may_grant`, each
/// `AUZ_ESCALATION_REJECTED`: naming itself, a non-delegable source. A tenant-home holder of the binding is `AUZ_DENIED`.
#[test]
fn s42c_a_super_admin_grants_within_its_delegable_authority() {
    use nv_stx_errors::auz;
    let sa = |delegable| [([0xb1; 16], ME, ROLE_SYSTEM_SUPER_ADMIN, delegable, None)];
    assert_eq!(
        grounds(&facts(true, 3, &sa(true)), false, SUBJECT, None, None),
        Ok(SystemGrantGrounds::SuperAdmin)
    );
    assert_eq!(
        grounds(&facts(true, 3, &sa(true)), true, SUBJECT, None, None),
        Ok(SystemGrantGrounds::SuperAdmin)
    );
    assert_eq!(
        grounds(&facts(true, 3, &sa(true)), false, ME, None, None),
        Err(auz::AUZ_ESCALATION_REJECTED)
    );
    assert_eq!(
        grounds(&facts(true, 3, &sa(false)), false, SUBJECT, None, None),
        Err(auz::AUZ_ESCALATION_REJECTED)
    );
    assert_eq!(
        grounds(&facts(false, 3, &sa(true)), false, SUBJECT, None, None),
        Err(auz::AUZ_DENIED)
    );
}

/// Ruling item 4 (time, as #2923's ruling E): a time-bounded super-admin binding is decided on trusted time only
/// (`AUZ_TIME_UNTRUSTED` without it). With it, ALLOW a grant bounded by the granter's own expiry; DENY an unbounded grant
/// and one outliving the granter (`AUZ_ESCALATION_REJECTED`), and an expired granter (`AUZ_DENIED`).
#[test]
fn s42c_a_time_bounded_super_admin_grants_only_to_its_own_expiry() {
    use nv_stx_errors::auz;
    let until = (T + 60_000) * 1_000_000;
    let rows = [([0xb2; 16], ME, ROLE_SYSTEM_SUPER_ADMIN, true, Some(until))];
    let f = facts(true, 3, &rows);
    assert_eq!(
        grounds(&f, false, SUBJECT, Some(until), None),
        Err(auz::AUZ_TIME_UNTRUSTED)
    );
    assert_eq!(
        grounds(&f, false, SUBJECT, Some(until), qualified(T, T + 5)),
        Ok(SystemGrantGrounds::SuperAdmin)
    );
    assert_eq!(
        grounds(&f, false, SUBJECT, None, qualified(T, T + 5)),
        Err(auz::AUZ_ESCALATION_REJECTED)
    );
    assert_eq!(
        grounds(
            &f,
            false,
            SUBJECT,
            Some(until + 60_000_000_000),
            qualified(T, T + 5)
        ),
        Err(auz::AUZ_ESCALATION_REJECTED)
    );
    assert_eq!(
        grounds(
            &f,
            false,
            SUBJECT,
            Some(until),
            qualified(T + 61_000, T + 61_005)
        ),
        Err(auz::AUZ_DENIED)
    );
}

fn grant_event() -> GrantEvent {
    GrantEvent {
        event_id: [0xae; 16],
        node: [0x0e; 16],
        boot_epoch: 2,
        actor: ME,
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xa7; 32]),
    }
}
fn audit_of(first_grant: bool, not_after_ns: Option<u64>) -> SystemGrantAudit {
    SystemGrantAudit {
        binding: nv_stx_types::id::RoleBindingId::from_bytes([0xb9; 16]).unwrap(),
        subject: PrincipalId::from_bytes(SUBJECT).unwrap(),
        role: RoleId::from_bytes(ROLE_SYSTEM_SUPER_ADMIN).unwrap(),
        first_grant,
        not_after_ns,
    }
}

/// The T2 event (SEAM-18 kind `0x00070019`): the System stream's T2 partition 0, actor the granter, target the binding,
/// action 119, field 15 the actor key digest (never the key); the root's first grant names reason `first-super-admin`
/// and no expiry, a later grant no reason. Both pass the SEAM-18 codec; a first grant with an expiry does not.
#[test]
fn s42c_the_t2_event_names_actor_target_and_the_first_grant() {
    use nv_stx_telemetry::audit::proto::{
        ScopeKind as TelScope, StreamKind, audit_details::Details,
    };
    let e = grant_event().event(&audit_of(true, None));
    assert_eq!(
        e.kind_code,
        nv_stx_telemetry::audit::kinds::MGT_SYSTEM_ROLE_BINDING_CREATED
    );
    let stream = e.stream.as_ref().unwrap();
    assert_eq!(stream.stream_kind, StreamKind::T2 as i32);
    assert_eq!(stream.partition, vec![0, 0]);
    assert_eq!(stream.scope.as_ref().unwrap().kind, TelScope::System as i32);
    let target = e.target.as_ref().unwrap();
    assert_eq!(
        (target.resource_kind.as_str(), target.resource_id.as_slice()),
        ("role_binding", &[0xb9; 16][..])
    );
    assert_eq!((e.action, e.reason.as_str()), (119, "first-super-admin"));
    assert_eq!(e.idempotency_digest, vec![0xa7; 32]);
    let Some(Details::MgtSystemRoleBindingCreated(d)) =
        e.details.as_ref().unwrap().details.as_ref()
    else {
        panic!("details");
    };
    assert_eq!(d.principal_id, SUBJECT.to_vec());
    assert_eq!(d.role_id, ROLE_SYSTEM_SUPER_ADMIN.to_vec());
    assert!(d.first_grant && d.not_after_ns == 0);
    assert!(nv_stx_telemetry::audit::encode(&e).is_ok());
    let later = grant_event().event(&audit_of(false, Some(1_900_000_000_000_000_000)));
    assert!(later.reason.is_empty());
    assert!(nv_stx_telemetry::audit::encode(&later).is_ok());
    let bad = grant_event().event(&audit_of(true, Some(5)));
    assert!(nv_stx_telemetry::audit::encode(&bad).is_err());
}

/// The 2xx: 201, the binding ID as body, revision 1 and a T2 `AuditRef` the agent's system-route check accepts; a
/// replay answers byte-identically; a refusal carries no `AuditRef`.
#[test]
fn s42c_the_2xx_carries_the_binding_and_the_system_t2_audit_ref() {
    let w = SystemBindingWritten {
        binding: nv_stx_types::id::RoleBindingId::from_bytes([0xb9; 16]).unwrap(),
        first_grant: true,
        audit_seq: 4,
        audit_event_id: [0xae; 16],
        replayed: false,
    };
    let commit = nv_stx_types::id::CommitId::from_bytes([0xb9; 16]).unwrap();
    let r = grant_answer(Ok(w), &RID, commit);
    assert_eq!((r.status, r.etag_revision), (201, Some(1)));
    assert_eq!(r.body, vec![0xb9; 16]);
    assert_eq!(dispatch::check_system_audit(&r), Ok(()));
    let replay = grant_answer(
        Ok(SystemBindingWritten {
            replayed: true,
            first_grant: false,
            ..w
        }),
        &RID,
        commit,
    );
    assert_eq!(
        (replay.body, replay.audit_ref),
        (r.body.clone(), r.audit_ref.clone())
    );
    let refused = grant_answer(
        Err(nv_stx_errors::NvStxError::builder(nv_stx_errors::auz::AUZ_POLICY_CHANGED).build()),
        &RID,
        commit,
    );
    assert_eq!(refused.status, 409);
    assert!(refused.audit_ref.is_empty());
}

/// The route's constants are the registry's.
#[test]
fn s42c_operation_and_action_are_the_registrys() {
    let row = nv_stx_mgmt_api::generated::routes::ROUTES
        .iter()
        .find(|r| r.operation.0 == OPERATION)
        .unwrap();
    assert_eq!(row.audit_code.map(u32::from), Some(ACTION));
}

/// S5.8 slice 3, through the real decision (`decide_timed` then the unchanged `may_grant` rule 6 over the granter's
/// bindings). SEAM-14 INV-AUZ-17 (nv-stx7 SEAM-14 ruling 19 Nov: super-admin ⊇ infra-admin for §3.9-row areas, the
/// path to `system.infrastructure-admin` is super-admin first). ALLOW: a delegable super-admin binding alone grants
/// another principal `system.infrastructure-admin` (`SuperAdmin`; `may_grant` Ok), a super-admin grant is as before,
/// the T2 event names the role, and the bound principal's ingress_groups.read evaluate allows (and nothing else of the
/// super-admin set). DENY: a NON-delegable super-admin source, with or without a non-delegable infrastructure-admin one,
/// is `AUZ_ESCALATION_REJECTED` (`NonDelegableSource`); a delegable source without the action (infrastructure-admin
/// granting super-admin) is `ActionsNotCovered`; a holder of only infrastructure-admin has no create action
/// (`AUZ_DENIED`). Nothing is written on a refusal: the decision closure's `Err` rolls CP-019's transaction back.
#[test]
fn s58_a_delegable_super_admin_grants_infrastructure_admin_and_a_source_without_it_is_refused() {
    use nv_stx_auth::authz_evaluate::SystemAnswer;
    use nv_stx_errors::auz;
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    const INFRA: [u8; 16] = ROLE_SYSTEM_INFRASTRUCTURE_ADMIN;
    const SA: [u8; 16] = ROLE_SYSTEM_SUPER_ADMIN;
    let mut r = request();
    r.body = body(|b| b.role_id = INFRA.to_vec());
    let input = grant_input(&r, Some(cluster())).unwrap();
    assert_eq!(input.spec.role.as_bytes(), &INFRA);
    let g = |rows: &[Row]| grounds_for(INFRA, &facts(true, 3, rows), false, SUBJECT, None, None);
    let mg = |rows: &[Row], role: [u8; 16]| {
        may_grant(
            &create_rq(),
            &facts(true, 3, rows),
            None,
            PrincipalId::from_bytes(SUBJECT).unwrap(),
            RoleId::from_bytes(role).unwrap(),
            None,
        )
    };
    // ALLOW: the delegable super-admin alone
    let sa = ([0xb1; 16], ME, SA, true, None);
    assert_eq!(g(&[sa]), Ok(SystemGrantGrounds::SuperAdmin));
    assert_eq!(mg(&[sa], INFRA), Ok(()));
    // DENY: a non-delegable super-admin source, alone and beside a non-delegable infrastructure-admin one
    let sa_nd = ([0xb1; 16], ME, SA, false, None);
    let infra_nd = ([0xb2; 16], ME, INFRA, false, None);
    assert_eq!(g(&[sa_nd]), Err(auz::AUZ_ESCALATION_REJECTED));
    assert_eq!(g(&[sa_nd, infra_nd]), Err(auz::AUZ_ESCALATION_REJECTED));
    assert_eq!(
        mg(&[sa_nd], INFRA),
        Err(rbac::Escalation::NonDelegableSource)
    );
    assert_eq!(
        mg(&[sa_nd, infra_nd], INFRA),
        Err(rbac::Escalation::NonDelegableSource)
    );
    // DENY: a delegable source without the action (infrastructure-admin holds none of super-admin's own actions)
    let infra = ([0xb2; 16], ME, INFRA, true, None);
    assert_eq!(mg(&[infra], SA), Err(rbac::Escalation::ActionsNotCovered));
    // DENY: infrastructure-admin alone holds no create action
    assert_eq!(g(&[infra]), Err(auz::AUZ_DENIED));
    // ALLOW: super-admin beside a delegable infrastructure-admin source, as before
    assert_eq!(g(&[sa, infra]), Ok(SystemGrantGrounds::SuperAdmin));
    // PRESERVE: a super-admin grant of super-admin is as #2942 had it, whatever else is held
    assert_eq!(
        grounds(&facts(true, 3, &[sa]), false, SUBJECT, None, None),
        Ok(SystemGrantGrounds::SuperAdmin)
    );
    // the audit event names the role granted
    let mut a = audit_of(false, None);
    a.role = input.spec.role;
    let e = grant_event().event(&a);
    let Some(Details::MgtSystemRoleBindingCreated(d)) =
        e.details.as_ref().unwrap().details.as_ref()
    else {
        panic!("details");
    };
    assert_eq!(d.role_id, INFRA.to_vec());
    // the binding is used: the bound principal (ME here) evaluates against the row CP-019 writes for this request
    let bound = [(
        [0xb9; 16],
        ME,
        *input.spec.role.as_bytes(),
        true,
        input.spec.not_after_ns,
    )];
    let evaluate = |action: &str| {
        let rq = SystemEvaluateRequest {
            action: action.parse().unwrap(),
            ..create_rq()
        };
        crate::scc_session::evaluate_system::decide_timed(&rq, &facts(true, 3, &bound), None, None)
            .ok()
    };
    assert!(matches!(
        evaluate(nv_stx_auth::catalogue::ACTION_SYSTEM_INGRESS_GROUPS_READ),
        Some(SystemAnswer::Allow { .. })
    ));
    for super_admin_only in [
        nv_stx_auth::catalogue::ACTION_SYSTEM_ROLE_BINDINGS_CREATE,
        nv_stx_auth::catalogue::ACTION_TENANT_LIMITS_UPDATE,
    ] {
        assert!(
            !matches!(evaluate(super_admin_only), Some(SystemAnswer::Allow { .. })),
            "{super_admin_only}"
        );
    }
}

/// SEAM-14 INV-AUZ-17 (nv-stx7 SEAM-14 ruling 19 Nov, S4.2-D items 2-4: the root's first grant is system.super-admin
/// only), storage's decision. DENY: the root (system-home, Active at its session's generation, no binding, or only an
/// infrastructure-admin one) asking a first grant of `system.infrastructure-admin` is `AUZ_ESCALATION_REJECTED`, never
/// the first-grant ground (CP-019 refuses it again before its marker: its
/// `s58_deny_the_roots_first_grant_of_infrastructure_admin_writes_and_reads_no_marker`). A non-root with no binding is
/// still `AUZ_DENIED` and the root at a moved generation `AUZ_POLICY_CHANGED`. ALLOW on the same facts: the root's
/// first grant of `system.super-admin` has the first-grant ground.
#[test]
fn s58_deny_the_roots_first_grant_of_infrastructure_admin_is_escalation_rejected() {
    use nv_stx_errors::auz;
    let none: [Row; 0] = [];
    let infra = ROLE_SYSTEM_INFRASTRUCTURE_ADMIN;
    assert_eq!(
        grounds_for(infra, &facts(true, 3, &none), true, SUBJECT, None, None),
        Err(auz::AUZ_ESCALATION_REJECTED)
    );
    let infra_held = [([0xb2; 16], ME, infra, true, None)];
    assert_eq!(
        grounds_for(
            infra,
            &facts(true, 3, &infra_held),
            true,
            SUBJECT,
            None,
            None
        ),
        Err(auz::AUZ_ESCALATION_REJECTED)
    );
    assert_eq!(
        grounds_for(infra, &facts(true, 3, &none), false, SUBJECT, None, None),
        Err(auz::AUZ_DENIED)
    );
    assert_eq!(
        grounds_for(infra, &facts(true, 4, &none), true, SUBJECT, None, None),
        Err(auz::AUZ_POLICY_CHANGED)
    );
    // ALLOW: the same root, the same facts, system.super-admin
    assert_eq!(
        grounds(&facts(true, 3, &none), true, SUBJECT, None, None),
        Ok(SystemGrantGrounds::FirstGrant)
    );
}
