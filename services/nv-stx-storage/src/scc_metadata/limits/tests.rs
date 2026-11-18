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
    // (S4.2-B) the tenant's change joins the rows: it is served now, for a super administrator (CP-019 decides it)
    for op in [
        OP_TENANT_LIMITS_GET,
        OP_NAMESPACE_LIMITS_GET,
        OP_NAMESPACE_LIMITS_UPDATE,
        OP_NAMESPACE_USAGE_GET,
        OP_TENANT_USAGE_GET,
        OP_TENANT_LIMITS_UPDATE,
    ] {
        assert!(allowed(&cp, op), "{op}");
        assert!(!allowed(&other, op), "{op}");
        assert!(!allowed(&Origin::Host, op), "{op}");
    }
    assert_eq!(OP_TENANT_LIMITS_UPDATE, "metadata.tenant_limits.update");
    for op in [
        "metadata.tenant_usage.update",
        "metadata.tenant_limits.update.x",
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

// ---------------------------------------------------------------------------------------------------------------------
// S4.2-B (WP-D3-02 task 5): the tenant limits change, a super administrator's only (SEAM-21 INV-ADM-19). Security-relevant:
// each refusal is paired with the allowed case on the same fixture.

const TENANT: [u8; 16] = [0x61; 16];

/// A tenant limits change as CP-023 sends it: `[tenant]`, If-Match 0, the PATCH JSON, fields 4, 9 and 14 filled, the
/// principal a system-home one.
fn tenant_update_request() -> DispatchRequest {
    let mut r = update_request();
    r.operation = OP_TENANT_LIMITS_UPDATE.into();
    r.target_chain.truncate(1);
    if let Some(p) = r.principal.as_mut() {
        p.home_tenant_id = Vec::new();
    }
    r
}

/// ALLOW: CP-023's tenant change is admitted with its tenant, If-Match, caller and patch (no role: CP-019 locks the
/// System bindings and SEAM-14 decides). DENY before any grant: a `[tenant, namespace]` chain, no field 4, 9 or 14, no
/// If-Match, a body the admission codec refuses.
#[test]
fn s42b_a_tenant_change_is_checked_before_any_grant() {
    let i = tenant_update_input(&tenant_update_request()).unwrap();
    assert_eq!(i.tenant.as_bytes(), &TENANT);
    assert_eq!((i.if_match, i.caller.principal_state_generation), (0, 3));
    type Mutation = fn(&mut DispatchRequest);
    let malformed: [(&str, Mutation); 4] = [
        ("namespace chain", |r| {
            r.target_chain.push(sref(ScopeKind::Namespace, 0x81));
        }),
        ("no principal", |r| r.principal = None),
        ("no idempotency", |r| r.idempotency = None),
        ("no principal state generation", |r| {
            r.principal_state_generation = 0;
        }),
    ];
    for (why, f) in malformed {
        let mut r = tenant_update_request();
        f(&mut r);
        assert_eq!(
            tenant_update_input(&r).err(),
            Some(err::ERR_MALFORMED_MESSAGE),
            "{why}"
        );
    }
    let mut r = tenant_update_request();
    r.if_match = None;
    assert_eq!(
        tenant_update_input(&r).err(),
        Some(err::ERR_PRECONDITION_REQUIRED)
    );
    let mut r = tenant_update_request();
    r.body = b"{}".to_vec();
    assert_eq!(
        tenant_update_input(&r).err(),
        Some(nv_stx_errors::adm::ADM_LIMIT_ENCODING_INVALID)
    );
}

/// A System `0x06` row as `facts` plants it: (binding ID, subject principal, role, state).
type PlantedBinding = ([u8; 16], [u8; 16], [u8; 16], i32);

fn facts(
    principal: Option<(Vec<u8>, u64)>,
    bindings: &[PlantedBinding],
) -> nv_stx_cp_019_tikv_metadata::system_authz::SystemAuthzFacts {
    use nv_stx_metadata::authority::Versioned;
    use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
    use nv_stx_metadata::records::role_binding::{
        BindingScope, BindingScopeKind, RoleBinding, binding_subject::Subject,
    };
    nv_stx_cp_019_tikv_metadata::system_authz::SystemAuthzFacts {
        principal: principal.map(|(home, generation)| Versioned {
            record: PrincipalRecord {
                principal_id: PRINCIPAL.to_vec(),
                kind: 1,
                home_tenant_id: home,
                state: PRINCIPAL_ACTIVE,
                state_generation: generation,
            },
            revision: 1,
        }),
        bindings: bindings
            .iter()
            .map(|(id, who, role, state)| Versioned {
                record: RoleBinding {
                    binding_id: id.to_vec(),
                    subject: Some(Subject::PrincipalId(who.to_vec())),
                    role_id: role.to_vec(),
                    scope: Some(BindingScope {
                        kind: BindingScopeKind::System as i32,
                        ..Default::default()
                    }),
                    generation: 1,
                    state: *state,
                    ..Default::default()
                },
                revision: 1,
            })
            .collect(),
        snapshot_ts: 7,
        digest: [0; 32],
    }
}

/// The tenant write's SEAM-14 decision, exactly as `tenant_limits_update` builds it: `internal.auz.evaluate`'s
/// decision (`decide_timed`) over CP-019's locked facts for a session verified at `psg`, with `now` the qualified
/// reading (`None`: no trusted time), then [`super_admin_answer`].
fn decide_at(
    f: &nv_stx_cp_019_tikv_metadata::system_authz::SystemAuthzFacts,
    root: bool,
    psg: u64,
    now: Option<nv_stx_auth::cluster_session::wire::ServedTime>,
) -> Result<(), ErrorCode> {
    let rq = nv_stx_auth::authz_evaluate::SystemEvaluateRequest {
        request_id: RID,
        principal: nv_stx_types::id::PrincipalId::from_bytes(PRINCIPAL).unwrap(),
        principal_state_generation: nv_stx_types::generation::PrincipalStateGeneration::new(psg)
            .unwrap(),
        action: nv_stx_auth::catalogue::ACTION_TENANT_LIMITS_UPDATE
            .parse()
            .unwrap(),
        cluster: nv_stx_types::id::ClusterId::from_bytes([0x0c; 16]).unwrap(),
    };
    let root = root.then(|| nv_stx_types::id::PrincipalId::from_bytes(PRINCIPAL).unwrap());
    super_admin_answer(crate::scc_session::evaluate_system::decide_timed(
        &rq,
        f,
        now.as_ref(),
        root,
    ))
}

/// [`decide_at`] for a session verified at generation 3, with no trusted time.
fn decide(
    f: &nv_stx_cp_019_tikv_metadata::system_authz::SystemAuthzFacts,
    root: bool,
) -> Result<(), ErrorCode> {
    decide_at(f, root, 3, None)
}

/// ALLOW: an Active system-home principal at its session's generation with an Active System `system.super-admin`
/// binding. DENY on the same fixture: a tenant-home principal (the tenant root: no system-home `0x04`), the same binding
/// Revoked, a `system.infrastructure-admin` binding only, another principal's super-admin binding, the system root with
/// no binding (its implicit role does not hold the action) are `AUZ_DENIED`; a principal moved since its session is
/// `AUZ_POLICY_CHANGED` (nv-stx7's ruling F; it was `AUZ_TOKEN_INVALID` before the ruling).
#[test]
fn s42b_only_a_super_admin_is_allowed_by_the_system_decision() {
    use nv_stx_auth::catalogue::{ROLE_SYSTEM_INFRASTRUCTURE_ADMIN, ROLE_SYSTEM_SUPER_ADMIN};
    use nv_stx_errors::auz;
    let me = PRINCIPAL;
    let b = [0xb1; 16];
    let sys = Some((Vec::new(), 3));
    assert_eq!(
        decide(
            &facts(sys.clone(), &[(b, me, ROLE_SYSTEM_SUPER_ADMIN, ACTIVE)]),
            false
        ),
        Ok(())
    );
    assert_eq!(
        decide(
            &facts(None, &[(b, me, ROLE_SYSTEM_SUPER_ADMIN, ACTIVE)]),
            false
        ),
        Err(auz::AUZ_DENIED),
        "a tenant-home principal (the tenant root) has no system-home 0x04"
    );
    assert_eq!(
        decide(
            &facts(
                Some((TENANT.to_vec(), 3)),
                &[(b, me, ROLE_SYSTEM_SUPER_ADMIN, ACTIVE)]
            ),
            false
        ),
        Err(auz::AUZ_DENIED),
        "a 0x04 naming a home tenant is outside the System target"
    );
    assert_eq!(
        decide(
            &facts(sys.clone(), &[(b, me, ROLE_SYSTEM_SUPER_ADMIN, REVOKED)]),
            false
        ),
        Err(auz::AUZ_DENIED)
    );
    assert_eq!(
        decide(
            &facts(
                sys.clone(),
                &[(b, me, ROLE_SYSTEM_INFRASTRUCTURE_ADMIN, ACTIVE)]
            ),
            false
        ),
        Err(auz::AUZ_DENIED)
    );
    assert_eq!(
        decide(
            &facts(
                sys.clone(),
                &[(b, [0x6b; 16], ROLE_SYSTEM_SUPER_ADMIN, ACTIVE)]
            ),
            false
        ),
        Err(auz::AUZ_DENIED)
    );
    assert_eq!(decide(&facts(sys, &[]), true), Err(auz::AUZ_DENIED));
    assert_eq!(
        decide(
            &facts(
                Some((Vec::new(), 4)),
                &[(b, me, ROLE_SYSTEM_SUPER_ADMIN, ACTIVE)]
            ),
            false
        ),
        Err(auz::AUZ_POLICY_CHANGED)
    );
}

const ACTIVE: i32 = 1;
const REVOKED: i32 = 2;

/// nv-stx7's ruling G (SEAM-14 INV-AUZ-17): DENY the system root with no explicit binding (its implicit
/// `system.infrastructure-admin` does not hold `mgmt:tenants.limits.update`), with only an infrastructure-admin binding,
/// and with a super-admin binding that is not its own; DENY a tenant-home principal (the tenant's root) that HOLDS an
/// Active System super-admin binding, whether its home row is absent from the system home or names its tenant
/// (`SystemOnly`). ALLOW the same system root once it holds an Active System-scope `system.super-admin` binding (seeded
/// here: no route creates the first binding yet).
#[test]
fn s42b_g_the_system_root_needs_its_own_binding_and_a_tenant_home_holder_never_passes() {
    use nv_stx_auth::catalogue::{ROLE_SYSTEM_INFRASTRUCTURE_ADMIN, ROLE_SYSTEM_SUPER_ADMIN};
    use nv_stx_errors::auz;
    let me = PRINCIPAL;
    let b = [0xb2; 16];
    let sys = || Some((Vec::new(), 3));
    // the system root
    assert_eq!(decide(&facts(sys(), &[]), true), Err(auz::AUZ_DENIED));
    assert_eq!(
        decide(
            &facts(sys(), &[(b, me, ROLE_SYSTEM_INFRASTRUCTURE_ADMIN, ACTIVE)]),
            true
        ),
        Err(auz::AUZ_DENIED)
    );
    assert_eq!(
        decide(
            &facts(sys(), &[(b, [0x6c; 16], ROLE_SYSTEM_SUPER_ADMIN, ACTIVE)]),
            true
        ),
        Err(auz::AUZ_DENIED)
    );
    assert_eq!(
        decide(
            &facts(sys(), &[(b, me, ROLE_SYSTEM_SUPER_ADMIN, ACTIVE)]),
            true
        ),
        Ok(()),
        "the system root with its own System super-admin binding"
    );
    // a tenant-home holder of the binding, the tenant's root included
    for home in [None, Some((TENANT.to_vec(), 3))] {
        for root in [false, true] {
            assert_eq!(
                decide(
                    &facts(home.clone(), &[(b, me, ROLE_SYSTEM_SUPER_ADMIN, ACTIVE)]),
                    root
                ),
                Err(auz::AUZ_DENIED),
                "{home:?} root={root}"
            );
        }
    }
}

/// A qualified reading `[lower_ms, upper_ms]`.
fn qualified(
    lower_ms: u64,
    upper_ms: u64,
) -> Option<nv_stx_auth::cluster_session::wire::ServedTime> {
    Some(nv_stx_auth::cluster_session::wire::ServedTime {
        lower_ms,
        upper_ms,
        quality: nv_stx_auth::cluster_session::wire::QUALITY_QUALIFIED,
    })
}

/// nv-stx7's ruling E (SEAM-14 OD-AUZ-05): a time-bounded super-admin binding (`not_after_ns`, or a NotBefore/NotAfter
/// condition) is decided only on trusted time: without a qualified reading it is `AUZ_TIME_UNTRUSTED` (503, retryable),
/// never a deny and never the local clock. With one, it grants only when both ends of the reading are inside its
/// window (ALLOW), and an expired or not-yet-valid one is `AUZ_DENIED`. A timeless binding beside it needs no clock.
#[test]
fn s42b_e_a_time_bounded_binding_is_decided_on_trusted_time_only() {
    use nv_stx_auth::catalogue::ROLE_SYSTEM_SUPER_ADMIN;
    use nv_stx_errors::auz;
    use nv_stx_metadata::records::role_binding::{BindingCondition, binding_condition::Condition};
    let me = PRINCIPAL;
    let sys = || Some((Vec::new(), 3));
    const T: u64 = 1_800_000_000_000; // ms
    // expires at T + 60 s
    let mut until = facts(sys(), &[([0xb3; 16], me, ROLE_SYSTEM_SUPER_ADMIN, ACTIVE)]);
    until.bindings[0].record.not_after_ns = Some((T + 60_000) * 1_000_000);
    assert_eq!(
        decide_at(&until, false, 3, None),
        Err(auz::AUZ_TIME_UNTRUSTED)
    );
    assert_eq!(decide_at(&until, false, 3, qualified(T, T + 5)), Ok(()));
    assert_eq!(
        decide_at(&until, false, 3, qualified(T + 61_000, T + 61_005)),
        Err(auz::AUZ_DENIED),
        "expired on trusted time"
    );
    assert_eq!(
        decide_at(&until, false, 3, qualified(T + 59_999, T + 60_001)),
        Err(auz::AUZ_DENIED),
        "the reading straddles the expiry: not both ends inside"
    );
    // valid from T + 60 s (a NotBefore condition)
    let mut from = facts(sys(), &[([0xb4; 16], me, ROLE_SYSTEM_SUPER_ADMIN, ACTIVE)]);
    from.bindings[0].record.conditions = vec![BindingCondition {
        condition: Some(Condition::NotBeforeMs(T + 60_000)),
    }];
    assert_eq!(
        decide_at(&from, false, 3, None),
        Err(auz::AUZ_TIME_UNTRUSTED)
    );
    assert_eq!(
        decide_at(&from, false, 3, qualified(T, T + 5)),
        Err(auz::AUZ_DENIED)
    );
    assert_eq!(
        decide_at(&from, false, 3, qualified(T + 61_000, T + 61_005)),
        Ok(())
    );
    // a timeless binding beside a timed one needs no clock
    let mut both = facts(
        sys(),
        &[
            ([0xb5; 16], me, ROLE_SYSTEM_SUPER_ADMIN, ACTIVE),
            ([0xb6; 16], me, ROLE_SYSTEM_SUPER_ADMIN, ACTIVE),
        ],
    );
    both.bindings[1].record.not_after_ns = Some(T * 1_000_000);
    assert_eq!(decide_at(&both, false, 3, None), Ok(()));
}

/// nv-stx7's ruling F: the principal's generation moved (or it left Active) between its session's validation and the
/// write's transaction is `AUZ_POLICY_CHANGED` (409, retryable), never `AUZ_TOKEN_INVALID`. The retry, on a session
/// verified at the new generation, is decided fresh: ALLOW while the super-admin binding stands, `AUZ_DENIED` when the
/// move came with its revocation.
#[test]
fn s42b_f_a_moved_principal_is_policy_changed_and_its_retry_is_decided_fresh() {
    use nv_stx_auth::catalogue::ROLE_SYSTEM_SUPER_ADMIN;
    use nv_stx_errors::auz;
    let me = PRINCIPAL;
    let b = [0xb7; 16];
    let moved = facts(
        Some((Vec::new(), 4)),
        &[(b, me, ROLE_SYSTEM_SUPER_ADMIN, ACTIVE)],
    );
    assert_eq!(
        decide_at(&moved, false, 3, None),
        Err(auz::AUZ_POLICY_CHANGED)
    );
    assert_ne!(
        decide_at(&moved, false, 3, None),
        Err(auz::AUZ_TOKEN_INVALID)
    );
    // the retry at the new generation
    assert_eq!(decide_at(&moved, false, 4, None), Ok(()));
    let revoked = facts(
        Some((Vec::new(), 4)),
        &[(b, me, ROLE_SYSTEM_SUPER_ADMIN, REVOKED)],
    );
    assert_eq!(decide_at(&revoked, false, 4, None), Err(auz::AUZ_DENIED));
    // a principal no longer Active is the same STALE
    let mut disabled = facts(
        Some((Vec::new(), 3)),
        &[(b, me, ROLE_SYSTEM_SUPER_ADMIN, ACTIVE)],
    );
    disabled.principal.as_mut().unwrap().record.state =
        nv_stx_metadata::records::cluster_session::PRINCIPAL_SUSPENDED;
    assert_eq!(
        decide_at(&disabled, false, 3, None),
        Err(auz::AUZ_POLICY_CHANGED)
    );
}

fn tenant_event() -> TenantLimitsEvent {
    TenantLimitsEvent {
        event_id: [0xae; 16],
        node: [0x1e; 16],
        boot_epoch: 2,
        tenant: nv_stx_types::id::TenantId::from_bytes(TENANT).unwrap(),
        actor: PRINCIPAL,
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xa7; 32]),
    }
}

/// The T2 event CP-019 appends: `mgt.tenant.limits_updated` (0x00070018), accepted by the SEAM-18 codec, action 100,
/// in this tenant's T2 stream (partition 0), the target the tenant, the generations in field 16, no details.
#[test]
fn s42b_the_t2_event_is_this_tenants_limits_event() {
    let ev = tenant_event().event(0, 1);
    let bytes = nv_stx_telemetry::audit::encode(&ev).unwrap();
    let d = nv_stx_telemetry::audit::decode(&bytes).unwrap();
    assert_eq!(d.kind().to_string(), "mgt.tenant.limits_updated");
    assert_eq!(
        d.event().kind_code,
        nv_stx_telemetry::audit::kinds::MGT_TENANT_LIMITS_UPDATED
    );
    let e = d.event();
    assert_eq!(e.action, 100);
    let stream = e.stream.as_ref().unwrap();
    assert_eq!(
        stream.stream_kind,
        nv_stx_telemetry::audit::proto::StreamKind::T2 as i32
    );
    assert_eq!(stream.partition, [0, 0]);
    let scope = stream.scope.as_ref().unwrap();
    assert_eq!(scope.tenant_id, TENANT);
    assert!(scope.namespace_id.is_empty());
    // field 16: the tenant limits generation before and after the compare-and-set (nv-stx3's ruling H)
    let r = e.revisions.as_ref().unwrap();
    assert_eq!((r.old_revision, r.new_revision), (0, 1));
    // field 15: the dispatch's 32-byte actor_key_digest (SHA-256 over actor and key, the agent's), verbatim, never key
    // material
    assert_eq!(e.idempotency_digest, [0xa7; 32]);
    assert!(e.details.is_none());
    let mut none = tenant_event();
    none.idempotency_digest = None;
    assert!(none.event(0, 1).idempotency_digest.is_empty());
    let (draft, id) = tenant_event().draft(0, 1).unwrap();
    assert_eq!((draft.len(), id), (bytes.len(), [0xae; 16]));
}

/// The 2xx of a committed tenant change: the generation and a T2 head AuditRef CP-023's `check_tenant_route_audit`
/// accepts for this tenant only (DENY: another tenant; the namespace route's T1 check refuses its tier); a replay
/// answers byte-identical bytes; a refusal is its problem document with no AuditRef.
#[test]
fn s42b_the_2xx_carries_this_tenants_t2_audit_ref() {
    let w = TenantLimitsWritten {
        generation: 2,
        audit_seq: 5,
        audit_event_id: [0xae; 16],
        replayed: false,
    };
    let commit = nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap();
    let t = nv_stx_types::id::TenantId::from_bytes(TENANT).unwrap();
    let r = tenant_limits_answer(Ok(w), t, &RID, commit);
    assert_eq!((r.status, r.etag_revision), (200, Some(2)));
    assert_eq!(dispatch::check_tenant_route_audit(&r, &TENANT), Ok(()));
    assert_eq!(
        dispatch::check_tenant_route_audit(&r, &[0x62; 16]),
        Err(dispatch::AuditRefusal::Scope)
    );
    assert_eq!(
        dispatch::check_route_audit(&r, &TENANT, &[0x81; 16]),
        Err(dispatch::AuditRefusal::Tier)
    );
    let replay = tenant_limits_answer(
        Ok(TenantLimitsWritten {
            replayed: true,
            ..w
        }),
        t,
        &RID,
        commit,
    );
    assert_eq!(
        (replay.body, replay.audit_ref),
        (r.body.clone(), r.audit_ref.clone())
    );
    let refused = tenant_limits_answer(
        Err(nv_stx_errors::NvStxError::builder(nv_stx_errors::auz::AUZ_DENIED).build()),
        t,
        &RID,
        commit,
    );
    assert_eq!(refused.status, 403);
    assert!(refused.audit_ref.is_empty());
    // the namespace route's 2xx never passes the tenant route's check
    let ns = limits_answer(
        Ok(NamespaceLimitsWritten {
            generation: 3,
            audit: nv_stx_metadata::authority::OutboxPosition {
                partition: 0,
                commit_order: 9,
            },
            audit_event_id: [0xae; 16],
            replayed: false,
        }),
        event().scope,
        &RID,
        commit,
    );
    assert_eq!(
        dispatch::check_tenant_route_audit(&ns, &TENANT),
        Err(dispatch::AuditRefusal::Tier)
    );
}

/// The tenant route's constants are the registry's.
#[test]
fn s42b_tenant_limits_operation_and_action_are_the_registrys() {
    let row = nv_stx_mgmt_api::generated::routes::ROUTES
        .iter()
        .find(|r| r.operation.0 == TENANT_LIMITS_OPERATION)
        .unwrap();
    assert_eq!(row.audit_code.map(u32::from), Some(TENANT_LIMITS_ACTION));
}
