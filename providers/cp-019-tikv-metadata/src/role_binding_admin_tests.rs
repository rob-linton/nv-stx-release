//! S4.7 slice 5: `create_role_binding` and `revoke_role_binding` over the in-memory double, with the profile tests'
//! fixtures (this module is their child). Tenancy and authz, so one deny and one allow per rule (nv-stx5's SEAM-03
//! ruling of 14 November 2026).
//!
//! - ALLOW: the tenant root creates a `namespace.key-admin` binding for an Active member: one Active `0x43` row (ID =
//!   the commit's), all S NsPolicy stripes advanced, one T1 audit row, one idempotency record; the member then updates
//!   the security profile through #2293's grant reader. A replay answers the same binding and writes nothing. The root
//!   revokes it (Active -> Revoked, generation 2, stripes advanced again); revoking it again writes nothing.
//! - DENY (nothing written): a member who is not the root (create and revoke); a role outside the built-in namespace
//!   roles; a subject absent, Suspended or homed elsewhere; the same key with another digest; the namespace at its bound
//!   (Revoked rows count); a binding the namespace does not hold (absent, or another namespace's); a purpose-17 scope.

use super::*;
use crate::role_binding_admin::{
    BINDINGS_MAX, BindingWritten, create_role_binding, revoke_role_binding,
};
use nv_stx_auth::catalogue::{ROLE_NAMESPACE_ADMIN, ROLE_NAMESPACE_KEY_ADMIN};
use nv_stx_metadata::authority::{
    MAX_SCAN_READ, NamespaceRoleBindingKey, PolicyStripeKey, STRIPES, StripeScope,
};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_metadata::records::role_binding::{
    NamespaceRoleBinding, RoleBindingState, binding_subject::Subject,
};
use nv_stx_types::id::{RoleBindingId, RoleId};

/// The purpose-26 scope of namespace `ns`, acting as [`actor`], creating for `subject` (`None`: a revoke).
fn rb_scope(ns: u8, subject: Option<[u8; 16]>) -> MetadataScope {
    MetadataScope::for_test_role_binding_admin(
        TenantId::from_bytes(TENANT).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(),
        subject.map(|s| PrincipalId::from_bytes(s).unwrap()),
    )
}

fn rb_idem(op: &str, d: u8) -> ProfileIdempotency {
    ProfileIdempotency {
        operation: op.into(),
        ..idem(NEXT_FP.fetch_add(1, Ordering::SeqCst), d)
    }
}

fn role(r: [u8; 16]) -> RoleId {
    RoleId::from_bytes(r).unwrap()
}

fn create(mem: &Mem, subject: [u8; 16], r: [u8; 16]) -> Result<BindingWritten, MdError> {
    block_on(create_role_binding(
        mem,
        &rb_scope(A, Some(subject)),
        role(r),
        &rb_idem("namespaces.role_bindings.create", 0xD1),
        audit_of,
    ))
}

fn revoke(mem: &Mem, ns: u8, b: RoleBindingId) -> Result<BindingWritten, MdError> {
    block_on(revoke_role_binding(
        mem,
        &rb_scope(ns, None),
        b,
        &rb_idem("namespaces.role_bindings.revoke", 0xD2),
        audit_of,
    ))
}

/// The tenant root is [`actor`] and [`OTHER`] an Active member at [`GEN`].
fn with_member() -> Mem {
    let mem = owned();
    principal_row(&mem, Some(TENANT), OTHER, PRINCIPAL_ACTIVE, GEN);
    mem
}

fn stored_binding(mem: &Mem, b: RoleBindingId) -> Option<NamespaceRoleBinding> {
    mem.get::<NamespaceRoleBinding>(&rb_scope(A, None), &NamespaceRoleBindingKey { binding: b })
        .map(|v| v.record)
}

fn stripes(mem: &Mem) -> Vec<u64> {
    (0..STRIPES)
        .map(|stripe| {
            mem.get::<PolicyStripe>(
                &rb_scope(A, None),
                &PolicyStripeKey {
                    scope: StripeScope::Namespace,
                    stripe,
                },
            )
            .map_or(0, |v| v.record.policy_generation)
        })
        .collect()
}

/// [`OTHER`]'s security-profile update of namespace [`A`], as #2293's member path reads it.
fn member_updates(mem: &Mem) -> Result<ProfileUpdated, MdError> {
    let other = PrincipalId::from_bytes(OTHER).unwrap();
    let scope = MetadataScope::for_test_namespace_profile_as(
        TenantId::from_bytes(TENANT).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        commit(0x78),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        other,
    );
    let id = ProfileIdempotency {
        actor: other,
        ..idem(NEXT_FP.fetch_add(1, Ordering::SeqCst), 0xD3)
    };
    let current = mem
        .snapshot()
        .keys()
        .filter(|k| nv_stx_metadata::key::read_header(k).is_ok_and(|(h, _)| h.family == 0xC0))
        .count();
    block_on(update_namespace_profile(
        mem,
        &scope,
        u64::try_from(current).unwrap(),
        selected(),
        crate::namespace_profile::ProtectionRequest::Keep,
        &id,
        audit_of,
    ))
}

#[test]
fn s47_5_the_root_grants_key_admin_and_the_member_then_updates_the_profile() {
    let mem = with_member();
    // before the grant the member is refused
    assert_eq!(code(member_updates(&mem)), nv_stx_errors::auz::AUZ_DENIED);
    let before = (rows_of(&mem, 0x70), rows_of(&mem, 0x0B));
    let w = create(&mem, OTHER, ROLE_NAMESPACE_KEY_ADMIN).unwrap();
    assert!(!w.replayed);
    assert_eq!(w.generation, 1);
    assert_eq!(w.binding.as_bytes(), commit(0x77).as_bytes());
    let row = stored_binding(&mem, w.binding).unwrap();
    assert_eq!(row.state, RoleBindingState::Active as i32);
    assert_eq!(row.subject, Some(Subject::PrincipalId(OTHER.to_vec())));
    assert_eq!(row.role_id, ROLE_NAMESPACE_KEY_ADMIN.to_vec());
    assert_eq!(row.granted_by, actor().as_bytes().to_vec());
    assert!(row.conditions.is_empty() && row.not_after_ns.is_none() && !row.delegable);
    // every stripe advanced, one audit row, one idempotency record
    assert_eq!(stripes(&mem), vec![1; usize::from(STRIPES)]);
    assert_eq!(
        (rows_of(&mem, 0x70), rows_of(&mem, 0x0B)),
        (before.0 + 1, before.1 + 1)
    );
    // ALLOW: the member now updates the profile through the binding (S4.10b2-2: its selected default's security
    // domain registered first, by the real b2-1 writer)
    registered(&mem, A);
    member_updates(&mem).unwrap();
}

#[test]
fn s47_5_a_replay_answers_the_same_binding_and_a_changed_request_is_refused() {
    let mem = with_member();
    let id = rb_idem("namespaces.role_bindings.create", 0xD1);
    let s = rb_scope(A, Some(OTHER));
    let run = |id: &ProfileIdempotency| {
        block_on(create_role_binding(
            &mem,
            &s,
            role(ROLE_NAMESPACE_ADMIN),
            id,
            audit_of,
        ))
    };
    let first = run(&id).unwrap();
    let after = mem.snapshot();
    let again = run(&id).unwrap();
    assert!(again.replayed);
    assert_eq!(
        (again.binding, again.generation, again.audit),
        (first.binding, 1, first.audit)
    );
    assert_eq!(mem.snapshot(), after, "a replay writes nothing");
    let changed = ProfileIdempotency {
        binding_digest: [0xEE; 32],
        ..id
    };
    assert_eq!(
        code(run(&changed)),
        nv_stx_errors::err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(mem.snapshot(), after);
}

#[test]
fn s47_5_deny_a_member_a_foreign_role_and_a_subject_not_active_in_the_tenant() {
    // a member who is not the root
    let mem = Mem::default();
    tenant_row(&mem, TENANT, OTHER, TENANT_ACTIVE);
    actor_row(&mem, Some(TENANT), PRINCIPAL_ACTIVE, GEN);
    principal_row(&mem, Some(TENANT), OTHER, PRINCIPAL_ACTIVE, GEN);
    let before = mem.snapshot();
    assert_eq!(
        code(create(&mem, OTHER, ROLE_NAMESPACE_KEY_ADMIN)),
        nv_stx_errors::auz::AUZ_DENIED
    );
    assert_eq!(mem.snapshot(), before);
    // a role outside the built-in namespace roles
    let mem = with_member();
    let before = mem.snapshot();
    let mut owner_role = ROLE_NAMESPACE_ADMIN;
    owner_role[15] = 0x0A;
    assert_eq!(
        code(create(&mem, OTHER, owner_role)),
        nv_stx_errors::err::ERR_MALFORMED_MESSAGE
    );
    // a subject absent, Suspended, or homed in another tenant
    let stranger = [0x6C; 16];
    assert_eq!(
        code(create(&mem, stranger, ROLE_NAMESPACE_ADMIN)),
        nv_stx_errors::auz::AUZ_NOT_FOUND
    );
    assert_eq!(mem.snapshot(), before);
    let mem = owned();
    principal_row(&mem, Some(TENANT), OTHER, PRINCIPAL_SUSPENDED, GEN);
    let before = mem.snapshot();
    assert_eq!(
        code(create(&mem, OTHER, ROLE_NAMESPACE_ADMIN)),
        nv_stx_errors::auz::AUZ_NOT_FOUND
    );
    assert_eq!(mem.snapshot(), before);
    let mem = owned();
    principal_row(&mem, Some(TENANT_2), OTHER, PRINCIPAL_ACTIVE, GEN);
    assert_eq!(
        code(create(&mem, OTHER, ROLE_NAMESPACE_ADMIN)),
        nv_stx_errors::auz::AUZ_NOT_FOUND
    );
    // a purpose-17 scope is not this writer's
    let mem = with_member();
    assert_eq!(
        code(block_on(create_role_binding(
            &mem,
            &grant_scope(A),
            role(ROLE_NAMESPACE_ADMIN),
            &rb_idem("namespaces.role_bindings.create", 0xD1),
            audit_of,
        ))),
        nv_stx_errors::md::MD_SCOPE_VIOLATION
    );
}

/// nv-stx5's M1 ruling: two creates at 254 rows, both begun before either commits (their unlocked reads see the same
/// start-timestamp snapshot), the second taking its stripe-0 lock after the first committed. ALLOW: the first commits.
/// DENY: the second is `MD_CONFLICT` (retryable) and writes nothing, though its own binding ID is free; the namespace
/// holds 255 rows, and a retry is then refused at the bound.
#[test]
fn s47_5_a_create_racing_another_at_the_bound_conflicts_and_never_overfills() {
    let mem = with_member();
    for i in 0..254u8 {
        let mut b = binding(
            0,
            Subject::PrincipalId(OTHER.to_vec()),
            ROLE_NAMESPACE_ADMIN,
            A,
        );
        b.binding_id = [[0xC0; 15].as_slice(), &[i]].concat();
        plant_binding(&mem, A, &b);
    }
    // both transactions began here
    mem.freeze();
    create(&mem, OTHER, ROLE_NAMESPACE_ADMIN).unwrap();
    let after_first = mem.snapshot();
    let second = MetadataScope::for_test_role_binding_admin(
        TenantId::from_bytes(TENANT).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        commit(0x79),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(),
        Some(PrincipalId::from_bytes(OTHER).unwrap()),
    );
    let r = block_on(create_role_binding(
        &mem,
        &second,
        role(ROLE_NAMESPACE_KEY_ADMIN),
        &rb_idem("namespaces.role_bindings.create", 0xD4),
        audit_of,
    ));
    assert_eq!(code(r), nv_stx_errors::md::MD_CONFLICT);
    assert_eq!(mem.snapshot(), after_first, "the loser writes nothing");
    mem.thaw();
    assert_eq!(rows_of(&mem, 0x43), 255);
    // the retry sees the committed count
    let retry = block_on(create_role_binding(
        &mem,
        &second,
        role(ROLE_NAMESPACE_KEY_ADMIN),
        &rb_idem("namespaces.role_bindings.create", 0xD4),
        audit_of,
    ));
    assert_eq!(code(retry), nv_stx_errors::md::MD_BOUND_EXCEEDED);
}

#[test]
fn s47_5_the_bound_counts_every_row_revoked_included() {
    assert_eq!(BINDINGS_MAX, MAX_SCAN_READ - 1);
    let fill = |mem: &Mem, n: u8, state: RoleBindingState| {
        for i in 0..n {
            let mut b = binding(
                0,
                Subject::PrincipalId(OTHER.to_vec()),
                ROLE_NAMESPACE_ADMIN,
                A,
            );
            b.binding_id = [[0xC0; 15].as_slice(), &[i]].concat();
            b.state = state as i32;
            if state == RoleBindingState::Revoked {
                b.generation = 2;
            }
            plant_binding(mem, A, &b);
        }
    };
    // ALLOW: one below the bound
    let mem = with_member();
    fill(&mem, 254, RoleBindingState::Active);
    create(&mem, OTHER, ROLE_NAMESPACE_ADMIN).unwrap();
    // DENY: at the bound, Revoked rows counted
    let mem = with_member();
    fill(&mem, 255, RoleBindingState::Revoked);
    let before = mem.snapshot();
    assert_eq!(
        code(create(&mem, OTHER, ROLE_NAMESPACE_ADMIN)),
        nv_stx_errors::md::MD_BOUND_EXCEEDED
    );
    assert_eq!(mem.snapshot(), before);
}

/// SEAM-14 INV-AUZ-47 (S4.7, CT-AUZ-44's binding half): storage and key administrators are separate roles, so the
/// catalogue's `never_combined_with` holds per subject and namespace.
/// - DENY (`AUZ_DENIED`, nothing written): a subject holding an Active `namespace.admin` is refused
///   `namespace.key-admin`, and one holding `namespace.key-admin` is refused `namespace.admin`.
/// - ALLOW: another subject gets the asked role beside it; the same subject gets it once the held binding is Revoked;
///   the held role again is no combination.
#[test]
fn s47_inv_auz_47_a_subject_never_holds_admin_and_key_admin_together() {
    const THIRD: [u8; 16] = [0x5C; 16];
    let held_row = |held: [u8; 16], state: RoleBindingState| {
        let mut b = binding(0, Subject::PrincipalId(OTHER.to_vec()), held, A);
        b.binding_id = [0xC1; 16].to_vec();
        b.state = state as i32;
        if state == RoleBindingState::Revoked {
            b.generation = 2;
        }
        b
    };
    for (held, asked) in [
        (ROLE_NAMESPACE_ADMIN, ROLE_NAMESPACE_KEY_ADMIN),
        (ROLE_NAMESPACE_KEY_ADMIN, ROLE_NAMESPACE_ADMIN),
    ] {
        // DENY: the subject already holds the role `asked` is never combined with
        let mem = with_member();
        plant_binding(&mem, A, &held_row(held, RoleBindingState::Active));
        let before = mem.snapshot();
        assert_eq!(
            code(create(&mem, OTHER, asked)),
            nv_stx_errors::auz::AUZ_DENIED,
            "{asked:?} beside an Active {held:?}"
        );
        assert_eq!(mem.snapshot(), before, "nothing written");
        // ALLOW: another subject of the tenant gets it beside the first subject's binding
        principal_row(&mem, Some(TENANT), THIRD, PRINCIPAL_ACTIVE, GEN);
        let w = create(&mem, THIRD, asked).unwrap();
        assert_eq!(
            stored_binding(&mem, w.binding).unwrap().role_id,
            asked.to_vec()
        );
        // ALLOW: the held binding Revoked, the subject gets it
        let mem = with_member();
        plant_binding(&mem, A, &held_row(held, RoleBindingState::Revoked));
        create(&mem, OTHER, asked).unwrap();
        // ALLOW: the held role again is not a combination
        let mem = with_member();
        plant_binding(&mem, A, &held_row(held, RoleBindingState::Active));
        create(&mem, OTHER, held).unwrap();
    }
}

#[test]
fn s47_5_the_root_revokes_once_and_nobody_else_does() {
    let mem = with_member();
    let w = create(&mem, OTHER, ROLE_NAMESPACE_KEY_ADMIN).unwrap();
    // DENY: a member who is not the root
    tenant_row(&mem, TENANT, OTHER, TENANT_ACTIVE);
    let before = mem.snapshot();
    assert_eq!(
        code(revoke(&mem, A, w.binding)),
        nv_stx_errors::auz::AUZ_DENIED
    );
    assert_eq!(mem.snapshot(), before);
    tenant_row(&mem, TENANT, *actor().as_bytes(), TENANT_ACTIVE);
    // DENY: a binding the namespace does not hold (absent, or another namespace's)
    let absent = RoleBindingId::from_bytes([0x99; 16]).unwrap();
    assert_eq!(
        code(revoke(&mem, A, absent)),
        nv_stx_errors::auz::AUZ_NOT_FOUND
    );
    assert_eq!(
        code(revoke(&mem, B, w.binding)),
        nv_stx_errors::auz::AUZ_NOT_FOUND
    );
    // ALLOW: Active -> Revoked at generation 2, every stripe advanced again
    let r = revoke(&mem, A, w.binding).unwrap();
    assert_eq!(r.generation, 2);
    assert!(r.audit.is_some());
    let row = stored_binding(&mem, w.binding).unwrap();
    assert_eq!(
        (row.state, row.generation),
        (RoleBindingState::Revoked as i32, 2)
    );
    assert_eq!(stripes(&mem), vec![2; usize::from(STRIPES)]);
    // the member's grant is gone
    assert_eq!(code(member_updates(&mem)), nv_stx_errors::auz::AUZ_DENIED);
    // a second revoke under a new key is a no-op: nothing written, no bump
    let after = mem.snapshot();
    let again = revoke(&mem, A, w.binding).unwrap();
    assert_eq!(
        (again.generation, again.audit, again.replayed),
        (2, None, false)
    );
    assert_eq!(mem.snapshot(), after);
}
