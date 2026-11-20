//! S4.19 task 1 unit half: the tenant reads over the TEST-ONLY in-memory `MetadataAuthority` of `bucket_admin::tests`
//! (never integration evidence, INV-MD-46), with the limits tests' owner rows (tenant [`T`], root [`actor`] at [`GEN`]).
//!
//! - ALLOW: the tenant's Active root at its session's generation reads its TenantRecord (get) and its one-item list,
//!   by unlocked reads only, and the store is byte-identical afterwards: nothing written, no `0x70` or `0x0B` row
//!   (nv-stx5's C1).
//! - DENY: another tenant's principal, a non-root, a stale session generation, a suspended root or tenant, and an
//!   action outside the root's implicit set each get exactly what a missing tenant gets on the get
//!   (`ERR_CONCEALED_NOT_FOUND`), and the plain `AUZ_DENIED` on the list; nothing is written. A generation of 0, a
//!   namespace target, another actor's scope and another purpose's scope are refused before any transaction.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::time::{Duration, Instant};

use super::*;
use crate::bucket_admin::tests::{Mem, block_on, code, commit};
use crate::scope_limits::tests::{GEN, actor, owner_rows, scope_as};
use nv_stx_auth::catalogue::{ACTION_TENANTS_GET, ACTION_TENANTS_LIST};
use nv_stx_errors::ErrorCode;
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PRINCIPAL_SUSPENDED};
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TENANT_SUSPENDED};

/// The limits tests' tenant.
const T: [u8; 16] = [1; 16];

fn other() -> PrincipalId {
    PrincipalId::from_bytes([0x5B; 16]).unwrap()
}

/// The tenant target's LimitsAdmin scope naming `who` (the scope the storage handler builds from the kernel grant).
fn scope_of(who: PrincipalId) -> MetadataScope {
    scope_as(None, 0x70, who)
}

fn reader(who: PrincipalId, generation: u64, action: &str) -> TenantReader<'_> {
    TenantReader {
        actor: who,
        principal_state_generation: generation,
        action,
    }
}

fn get_as(mem: &Mem, who: PrincipalId, generation: u64) -> Result<TenantRecord, MdError> {
    block_on(read_tenant(
        mem,
        &scope_of(who),
        &reader(who, generation, ACTION_TENANTS_GET),
    ))
}

fn list_as(mem: &Mem, who: PrincipalId, generation: u64) -> Result<Vec<TenantRecord>, MdError> {
    block_on(list_own_tenant(
        mem,
        &scope_of(who),
        &reader(who, generation, ACTION_TENANTS_LIST),
    ))
}

/// A store whose tenant root is the actor, Active at [`GEN`].
fn owned() -> Mem {
    let mem = Mem::default();
    owner_rows(&mem, actor(), TENANT_ACTIVE, actor(), PRINCIPAL_ACTIVE, GEN);
    mem
}

/// The stored rows of `family`, any domain.
fn rows_of(mem: &Mem, family: u8) -> usize {
    mem.snapshot()
        .keys()
        .filter(|k| nv_stx_metadata::key::read_header(k).is_ok_and(|(h, _)| h.family == family))
        .count()
}

/// What the root itself gets for a tenant that has no record: the answer every refused get must equal.
fn missing_tenant() -> (ErrorCode, String) {
    let mem = Mem::default();
    let e = get_as(&mem, actor(), GEN).unwrap_err();
    (e.code(), format!("{e:?}"))
}

/// ALLOW (tenancy): the tenant's Active root at its session's generation reads its own TenantRecord, as stored, and its
/// list is exactly that one record; both read only unlocked (in the one snapshot), and nothing else.
#[test]
fn s419_t1_the_root_reads_its_own_tenant_and_its_one_item_list() {
    let mem = owned();
    let t = get_as(&mem, actor(), GEN).unwrap();
    assert_eq!(t.tenant_id, T.to_vec());
    assert_eq!(t.root_principal, actor().as_bytes().to_vec());
    assert_eq!((t.state, t.state_generation), (TENANT_ACTIVE, 4));
    assert_eq!(t.name, "acme");
    // the owner check's 0x01 and 0x04 and the record's 0x01, every one unlocked (a read locks nothing)
    let log = mem.read_log();
    assert_eq!(log.len(), 3, "{log:?}");
    assert!(log.iter().all(|(_, locked)| !locked), "{log:?}");
    let l = list_as(&mem, actor(), GEN).unwrap();
    assert_eq!(l, vec![t]);
}

/// nv-stx5's C1 (least privilege; LimitsAdmin's gate admits a 0x09 put, the read must never write): a get and a list,
/// allowed or refused, leave the store byte-identical, with no 0x70 outbox event and no 0x0B record.
#[test]
fn s419_t1_a_tenant_read_leaves_the_store_byte_identical() {
    let mem = owned();
    let before = mem.snapshot();
    get_as(&mem, actor(), GEN).unwrap();
    list_as(&mem, actor(), GEN).unwrap();
    assert_eq!(
        get_as(&mem, actor(), GEN + 1).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(
        list_as(&mem, other(), GEN).unwrap_err().code(),
        auz::AUZ_DENIED
    );
    assert_eq!(mem.snapshot(), before, "zero writes");
    assert_eq!((rows_of(&mem, 0x70), rows_of(&mem, 0x0B)), (0, 0));
    assert_eq!(mem.guards(), 0, "no guard bound");
}

/// DENY (tenancy; nv-stx7's conditions 1 and 5): on the get, another tenant's principal (no `0x04` under this tenant),
/// a non-root of the tenant, the root at a stale or future generation, a suspended root or tenant and an action outside
/// the root's implicit set each get exactly what a tenant with no record gets: `ERR_CONCEALED_NOT_FOUND`, code and
/// error alike.
#[test]
fn s419_t1_deny_every_caller_but_the_active_root_exactly_as_a_missing_tenant() {
    let want = missing_tenant();
    assert_eq!(want.0, err::ERR_CONCEALED_NOT_FOUND);
    let shown = |e: MdError| (e.code(), format!("{e:?}"));
    // another tenant's principal: the tenant's rows name the actor as root, the caller has no row in this tenant
    let mem = owned();
    assert_eq!(
        shown(get_as(&mem, other(), GEN).unwrap_err()),
        want,
        "another tenant's"
    );
    // a non-root of the tenant, Active at its own session's generation
    let mem = Mem::default();
    owner_rows(&mem, actor(), TENANT_ACTIVE, other(), PRINCIPAL_ACTIVE, GEN);
    assert_eq!(
        shown(get_as(&mem, other(), GEN).unwrap_err()),
        want,
        "a non-root"
    );
    // the root at a moved generation (stale session), and at a future one
    for g in [GEN - 1, GEN + 1] {
        assert_eq!(
            shown(get_as(&owned(), actor(), g).unwrap_err()),
            want,
            "generation {g}"
        );
    }
    // a suspended tenant, a suspended root
    for (t_state, p_state) in [
        (TENANT_SUSPENDED, PRINCIPAL_ACTIVE),
        (TENANT_ACTIVE, PRINCIPAL_SUSPENDED),
    ] {
        let mem = Mem::default();
        owner_rows(&mem, actor(), t_state, actor(), p_state, GEN);
        assert_eq!(shown(get_as(&mem, actor(), GEN).unwrap_err()), want);
    }
    // the root, but an action outside its closed implicit set
    let mem = owned();
    let r = block_on(read_tenant(
        &mem,
        &scope_of(actor()),
        &reader(actor(), GEN, "mgmt:tenants.limits.get"),
    ));
    assert_eq!(shown(r.unwrap_err()), want, "another action");
}

/// DENY (nv-stx7's condition 6): the list's refusal is the plain tenant deny `AUZ_DENIED` for a non-root, a stale
/// session and another tenant's principal, never an empty list; the root's list is its one tenant.
#[test]
fn s419_t1_deny_a_non_root_list_plainly_never_an_empty_list() {
    let mem = Mem::default();
    owner_rows(&mem, actor(), TENANT_ACTIVE, other(), PRINCIPAL_ACTIVE, GEN);
    assert_eq!(
        code(list_as(&mem, other(), GEN)),
        auz::AUZ_DENIED,
        "a non-root"
    );
    assert_eq!(
        code(list_as(&owned(), actor(), GEN + 1)),
        auz::AUZ_DENIED,
        "stale"
    );
    assert_eq!(
        code(list_as(&owned(), other(), GEN)),
        auz::AUZ_DENIED,
        "another tenant's"
    );
    assert_eq!(list_as(&owned(), actor(), GEN).unwrap().len(), 1);
}

/// DENY (SEAM-03 INV-MD-02, nv-stx5's C2): a session generation of 0, a namespace target's scope, a scope naming
/// another actor and another purpose's scope are refused before any transaction begins.
#[test]
fn s419_t1_deny_a_scope_or_generation_outside_the_rule_before_any_transaction() {
    let mem = owned();
    assert_eq!(code(get_as(&mem, actor(), 0)), err::ERR_MALFORMED_MESSAGE);
    let ns_target = scope_as(Some(2), 0x70, actor());
    let r = block_on(read_tenant(
        &mem,
        &ns_target,
        &reader(actor(), GEN, ACTION_TENANTS_GET),
    ));
    assert_eq!(code(r), md::MD_SCOPE_VIOLATION, "a namespace target");
    let r = block_on(read_tenant(
        &mem,
        &scope_of(other()),
        &reader(actor(), GEN, ACTION_TENANTS_GET),
    ));
    assert_eq!(code(r), md::MD_SCOPE_VIOLATION, "another actor's scope");
    let installation = MetadataScope::for_test_installation_admin(
        nv_stx_types::id::TenantId::from_bytes(T).unwrap(),
        commit(0x70),
        nv_stx_errors::Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(),
    );
    let r = block_on(read_tenant(
        &mem,
        &installation,
        &reader(actor(), GEN, ACTION_TENANTS_GET),
    ));
    assert_eq!(code(r), md::MD_SCOPE_VIOLATION, "another purpose");
    assert_eq!(mem.begins(), 0);
}
