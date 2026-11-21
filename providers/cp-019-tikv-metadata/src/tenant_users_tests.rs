//! S4.19 task 1 slice 3 unit half: the tenant user reads over the TEST-ONLY in-memory `MetadataAuthority` of
//! `bucket_admin::tests` (never integration evidence, INV-MD-46), with the limits tests' owner rows (tenant [`T`], root
//! [`actor`] at [`GEN`]), on a store that runs the real `ScopeGate` of purpose 42 ([`Mem::gated`]) wherever it can.
//!
//! - ALLOW: the tenant's Active root at its session's generation gets one of its tenant's users (record whole) and
//!   itself, and lists its tenant's tenant-homed principals, the root included, in principal-ID byte order, by unlocked
//!   reads only; the store is byte-identical afterwards (nv-stx5's C1). Exactly [`USERS_LIST_MAX`] principals are
//!   listed whole with `truncated` false.
//! - BOUND (nv-stx7's (11)): one principal past the cap answers the first [`USERS_LIST_MAX`] in key order with
//!   `truncated` true.
//! - DENY (get): another tenant's principal, a non-root, a stale or future session generation, a suspended root or
//!   tenant, an action outside the root's implicit set, an unknown principal, a principal of another tenant and a
//!   system-home principal each get exactly what a missing user gets (`ERR_CONCEALED_NOT_FOUND`).
//! - DENY (list): a non-root, a stale session and another tenant's principal get the plain `AUZ_DENIED`, never an empty
//!   list; (nv-stx7's (12)) principals of the tenants whose IDs are one byte below and above [`T`] (the keys that sort
//!   right next to the scanned range) and of the system home never appear.
//! - DENY (rows): a stored principal whose kind is not a known code is the store's error for the root on the get and the
//!   list (never mapped, never skipped).
//! - DENY (scope): a generation of 0, another purpose's scope, a scope naming another actor and a tenantless scope are
//!   refused before any transaction.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::time::{Duration, Instant};

use super::*;
use crate::bucket_admin::tests::{Mem, block_on, code};
use crate::scope_limits::tests::{GEN, actor, owner_rows, scope_as};
use nv_stx_auth::catalogue::{ACTION_TENANT_USERS_GET, ACTION_TENANT_USERS_LIST};
use nv_stx_errors::{Deadline, ErrorCode};
use nv_stx_metadata::authority::Record as _;
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::{AdminScope, KeyBuf};
use nv_stx_metadata::records::cluster_session::{
    PRINCIPAL_ACTIVE, PRINCIPAL_DELETED, PRINCIPAL_SUSPENDED,
};
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TENANT_SUSPENDED};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::TenantId;

/// The limits tests' tenant.
const T: [u8; 16] = [1; 16];
/// A user of [`T`] that is not its root.
const USER: [u8; 16] = [0x5C; 16];

fn pid(p: [u8; 16]) -> PrincipalId {
    PrincipalId::from_bytes(p).unwrap()
}
fn other() -> PrincipalId {
    pid([0x5B; 16])
}

/// The tenant inventory scope naming `who` (the scope the storage handler builds from the kernel grant).
fn scope_of(who: PrincipalId) -> MetadataScope {
    MetadataScope::for_test_tenant_inventory_read(
        Some(TenantId::from_bytes(T).unwrap()),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        who,
    )
}

fn reader(who: PrincipalId, generation: u64, action: &str) -> UserReader<'_> {
    UserReader {
        actor: who,
        principal_state_generation: generation,
        action,
    }
}

fn get_as(
    mem: &Mem,
    who: PrincipalId,
    generation: u64,
    p: [u8; 16],
) -> Result<PrincipalRecord, MdError> {
    block_on(read_user(
        mem,
        &scope_of(who),
        &reader(who, generation, ACTION_TENANT_USERS_GET),
        pid(p),
    ))
}

fn list_as(mem: &Mem, who: PrincipalId, generation: u64) -> Result<TenantUsers, MdError> {
    block_on(list_users(
        mem,
        &scope_of(who),
        &reader(who, generation, ACTION_TENANT_USERS_LIST),
    ))
}

/// A Principal `0x04` key, hand-built: `01 20 00 04 ‖ id` (system home) or `01 20 01 ‖ tenant ‖ 04 ‖ id`.
fn principal_key(home: Option<[u8; 16]>, p: [u8; 16]) -> Vec<u8> {
    let scope = home.map_or(AdminScope::System, AdminScope::Tenant);
    let mut k = KeyBuf::administrative(scope, 0x04).unwrap();
    k.id(&p).unwrap();
    k.finish().unwrap()
}

/// Stores `body` (an encoded Principal `0x04` body) at `p`'s key under `home`, owner-stamped as CP-019 stamps an
/// administrative row (the home tenant, or all-zero for the system home).
fn plant_body(mem: &Mem, home: Option<[u8; 16]>, p: [u8; 16], body: &[u8]) {
    let key = principal_key(home, p);
    let header = ValueHeader {
        domain: PrincipalRecord::DOMAIN,
        family: PrincipalRecord::FAMILY,
        protection: ValueProtection::None,
        schema_id: PrincipalRecord::SCHEMA_ID,
        schema_version: PrincipalRecord::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: home.unwrap_or([0; 16]),
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    mem.insert_value(key, encode_value(&kh, &header, body).unwrap());
}

/// Stores principal `p` homed in `home` (kind `kind`, `state`, generation 3) through the record's own codec, read back
/// through CP-019's decoder.
fn plant(mem: &Mem, home: Option<[u8; 16]>, p: [u8; 16], kind: u32, state: u32) {
    let r = PrincipalRecord {
        principal_id: p.to_vec(),
        kind,
        home_tenant_id: home.map(|t| t.to_vec()).unwrap_or_default(),
        state,
        state_generation: 3,
    };
    let mut body = Vec::new();
    r.encode_body(&mut body).unwrap();
    plant_body(mem, home, p, &body);
    let key = principal_key(home, p);
    let bytes = mem.snapshot().get(&key).cloned().unwrap();
    crate::authority::decode_record::<PrincipalRecord>(&key, &bytes).unwrap();
}

/// A gated store whose tenant root is the actor, Active at [`GEN`].
fn owned() -> Mem {
    let mem = Mem::gated();
    owner_rows(&mem, actor(), TENANT_ACTIVE, actor(), PRINCIPAL_ACTIVE, GEN);
    mem
}

/// The tenant IDs one byte below and above [`T`]: the tenant homes whose `0x04` keys sort right next to [`T`]'s.
fn neighbours() -> [[u8; 16]; 2] {
    let mut below = T;
    below[15] -= 1;
    let mut above = T;
    above[15] += 1;
    [below, above]
}

/// The root's store: the owner rows, [`USER`] (service account, suspended) and a deleted user of [`T`], and principals
/// of the neighbouring tenants and of the system home, each with the IDs that sort first and last.
fn populated() -> Mem {
    let mem = owned();
    plant(&mem, Some(T), USER, 2, PRINCIPAL_SUSPENDED);
    plant(&mem, Some(T), [0x70; 16], 1, PRINCIPAL_DELETED);
    for home in neighbours().map(Some).into_iter().chain([None]) {
        for p in [[0x01; 16], [0xFE; 16], USER] {
            plant(&mem, home, p, 1, PRINCIPAL_ACTIVE);
        }
    }
    mem
}

/// The stored rows of `family`, any domain.
fn rows_of(mem: &Mem, family: u8) -> usize {
    mem.snapshot()
        .keys()
        .filter(|k| nv_stx_metadata::key::read_header(k).is_ok_and(|(h, _)| h.family == family))
        .count()
}

/// What the root itself gets for a principal its tenant does not have: the answer every refused get must equal.
fn missing_user() -> (ErrorCode, String) {
    let e = get_as(&owned(), actor(), GEN, [0x33; 16]).unwrap_err();
    (e.code(), format!("{e:?}"))
}

fn shown(e: MdError) -> (ErrorCode, String) {
    (e.code(), format!("{e:?}"))
}

/// ALLOW (tenancy): the root at its session's generation reads another user of its tenant and itself, each as stored,
/// by unlocked reads only (the owner check's 0x01 and 0x04 and the user's 0x04).
#[test]
fn s419_t1c_the_root_reads_a_user_of_its_tenant_and_itself() {
    let mem = populated();
    let u = get_as(&mem, actor(), GEN, USER).unwrap();
    assert_eq!(u.principal_id, USER.to_vec());
    assert_eq!(u.home_tenant_id, T.to_vec());
    assert_eq!(
        (u.kind, u.state, u.state_generation),
        (2, PRINCIPAL_SUSPENDED, 3)
    );
    let log = mem.read_log();
    assert_eq!(log.len(), 3, "{log:?}");
    assert!(log.iter().all(|(_, locked)| !locked), "{log:?}");
    let me = get_as(&mem, actor(), GEN, *actor().as_bytes()).unwrap();
    assert_eq!(me.principal_id, actor().as_bytes().to_vec());
}

/// ALLOW (nv-stx7's yes: the root is included, marked only by its kind) and DENY (nv-stx7's (12)): the root's list is
/// exactly its tenant's three tenant-homed principals, the root included, in principal-ID byte order, `truncated`
/// false; none of the neighbouring tenants' principals (whose keys sort right before and after the tenant's range, and
/// one of which has the very ID of a user of the tenant) and none of the system home's ever appears.
#[test]
fn s419_t1c_the_root_lists_its_tenants_principals_in_key_order_and_nothing_else() {
    let mem = populated();
    let l = list_as(&mem, actor(), GEN).unwrap();
    assert!(!l.truncated);
    let ids: Vec<Vec<u8>> = l.users.iter().map(|u| u.principal_id.clone()).collect();
    assert_eq!(
        ids,
        vec![actor().as_bytes().to_vec(), USER.to_vec(), vec![0x70; 16]],
        "the root, the user and the deleted user, in byte order"
    );
    assert!(
        l.users.iter().all(|u| u.home_tenant_id == T.to_vec()),
        "only the tenant's own home"
    );
    assert!(
        ids.contains(&actor().as_bytes().to_vec()),
        "the root is listed"
    );
    // the store does hold the neighbours' and the system's rows, with the very IDs that would sort into the list
    for home in neighbours().map(Some).into_iter().chain([None]) {
        for p in [[0x01; 16], [0xFE; 16], USER] {
            assert!(
                mem.snapshot().contains_key(&principal_key(home, p)),
                "{home:?} {p:?} is stored"
            );
        }
    }
}

/// nv-stx5's C1 (least privilege): a get and a list, allowed or refused, leave the store byte-identical, with no 0x70
/// outbox event, no 0x0B record and no audit row; no guard is bound.
#[test]
fn s419_t1c_a_user_read_leaves_the_store_byte_identical() {
    let mem = populated();
    let before = mem.snapshot();
    get_as(&mem, actor(), GEN, USER).unwrap();
    list_as(&mem, actor(), GEN).unwrap();
    assert_eq!(
        code(get_as(&mem, actor(), GEN + 1, USER)),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(code(list_as(&mem, other(), GEN)), auz::AUZ_DENIED);
    assert_eq!(mem.snapshot(), before, "zero writes");
    assert_eq!(
        (
            rows_of(&mem, 0x70),
            rows_of(&mem, 0x0B),
            rows_of(&mem, 0x20)
        ),
        (0, 0, 0)
    );
    assert_eq!(mem.guards(), 0, "no guard bound");
}

/// DENY (tenancy; nv-stx7's conditions 1 and 5): on the get, another tenant's principal, a non-root, the root at a
/// stale or future generation, a suspended root or tenant, an action outside the root's implicit set, a principal of a
/// neighbouring tenant (stored, with the user's very ID under the other home) and a system-home principal (stored) each
/// get exactly what a missing user gets: `ERR_CONCEALED_NOT_FOUND`, code and error alike.
#[test]
fn s419_t1c_deny_every_caller_and_every_foreign_principal_exactly_as_a_missing_user() {
    let want = missing_user();
    assert_eq!(want.0, err::ERR_CONCEALED_NOT_FOUND);
    let mem = populated();
    assert_eq!(
        shown(get_as(&mem, other(), GEN, USER).unwrap_err()),
        want,
        "another tenant's caller"
    );
    let non_root = Mem::gated();
    owner_rows(
        &non_root,
        actor(),
        TENANT_ACTIVE,
        other(),
        PRINCIPAL_ACTIVE,
        GEN,
    );
    assert_eq!(
        shown(get_as(&non_root, other(), GEN, *other().as_bytes()).unwrap_err()),
        want,
        "a non-root"
    );
    for g in [GEN - 1, GEN + 1] {
        assert_eq!(
            shown(get_as(&mem, actor(), g, USER).unwrap_err()),
            want,
            "generation {g}"
        );
    }
    for (t_state, p_state) in [
        (TENANT_SUSPENDED, PRINCIPAL_ACTIVE),
        (TENANT_ACTIVE, PRINCIPAL_SUSPENDED),
    ] {
        let m = Mem::gated();
        owner_rows(&m, actor(), t_state, actor(), p_state, GEN);
        plant(&m, Some(T), USER, 1, PRINCIPAL_ACTIVE);
        assert_eq!(shown(get_as(&m, actor(), GEN, USER).unwrap_err()), want);
    }
    let r = block_on(read_user(
        &mem,
        &scope_of(actor()),
        &reader(actor(), GEN, "mgmt:tenants.users.create"),
        pid(USER),
    ));
    assert_eq!(shown(r.unwrap_err()), want, "another action");
    // principals stored under another home: the neighbours' first and last IDs and the system home's
    for p in [[0x01; 16], [0xFE; 16]] {
        assert_eq!(
            shown(get_as(&mem, actor(), GEN, p).unwrap_err()),
            want,
            "{p:?} of another home"
        );
    }
}

/// DENY (as the tenant list): the list's refusal is the plain tenant deny `AUZ_DENIED` for a non-root, a stale session,
/// another tenant's principal and an action outside the root's set, never an empty list.
#[test]
fn s419_t1c_deny_a_non_root_list_plainly_never_an_empty_list() {
    let non_root = Mem::gated();
    owner_rows(
        &non_root,
        actor(),
        TENANT_ACTIVE,
        other(),
        PRINCIPAL_ACTIVE,
        GEN,
    );
    assert_eq!(
        code(list_as(&non_root, other(), GEN)),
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
    let r = block_on(list_users(
        &owned(),
        &scope_of(actor()),
        &reader(actor(), GEN, "mgmt:tenants.users.create"),
    ));
    assert_eq!(code(r), auz::AUZ_DENIED, "an action outside the root's set");
    assert_eq!(list_as(&owned(), actor(), GEN).unwrap().users.len(), 1);
}

/// `n` distinct principal IDs of [`T`] other than the root's, in no particular order of planting.
fn many(mem: &Mem, n: usize) -> Vec<Vec<u8>> {
    let mut ids = vec![actor().as_bytes().to_vec()];
    for i in 0..n {
        let mut p = [0x11; 16];
        // planted from the top down, so key order is not planting order
        let j = u16::try_from(n - i).unwrap();
        p[0] = if i % 2 == 0 { 0x02 } else { 0xC0 };
        p[1..3].copy_from_slice(&j.to_be_bytes());
        plant(mem, Some(T), p, 1, PRINCIPAL_ACTIVE);
        ids.push(p.to_vec());
    }
    ids.sort();
    ids
}

/// BOUND (nv-stx7's (11)): exactly [`USERS_LIST_MAX`] principals (the root and 255 users) are listed whole, in
/// principal-ID byte order, `truncated` false.
#[test]
fn s419_t1c_exactly_the_cap_is_listed_whole_and_not_truncated() {
    let mem = owned();
    let ids = many(&mem, USERS_LIST_MAX - 1);
    assert_eq!(ids.len(), USERS_LIST_MAX);
    let l = list_as(&mem, actor(), GEN).unwrap();
    assert!(!l.truncated);
    let got: Vec<Vec<u8>> = l.users.iter().map(|u| u.principal_id.clone()).collect();
    assert_eq!(got, ids);
}

/// BOUND (nv-stx7's (11)): one principal past the cap answers the first [`USERS_LIST_MAX`] in principal-ID byte order
/// and `truncated` true; the last one in key order is the one left out.
#[test]
fn s419_t1c_one_past_the_cap_answers_the_first_256_marked_truncated() {
    let mem = owned();
    let ids = many(&mem, USERS_LIST_MAX);
    assert_eq!(ids.len(), USERS_LIST_MAX + 1);
    let l = list_as(&mem, actor(), GEN).unwrap();
    assert!(l.truncated);
    assert_eq!(l.users.len(), USERS_LIST_MAX);
    let got: Vec<Vec<u8>> = l.users.iter().map(|u| u.principal_id.clone()).collect();
    assert_eq!(got, ids[..USERS_LIST_MAX].to_vec());
    assert!(!got.contains(&ids[USERS_LIST_MAX]));
}

/// DENY (C4 at the store): a stored principal of the tenant whose kind is no known code (9) is the store's decode
/// error for the root, on the get and on the list: never mapped to a kind, never answered as absent, never skipped.
#[test]
fn s419_t1c_a_principal_of_unknown_kind_is_an_error_never_mapped_or_skipped() {
    let mem = owned();
    // field 1 principal_id, 2 kind = 9, 3 home_tenant_id, 4 state = 1, 5 state_generation = 3 (protobuf, by hand)
    let mut body = vec![0x0A, 0x10];
    body.extend_from_slice(&USER);
    body.extend_from_slice(&[0x10, 0x09, 0x1A, 0x10]);
    body.extend_from_slice(&T);
    body.extend_from_slice(&[0x20, 0x01, 0x28, 0x03]);
    plant_body(&mem, Some(T), USER, &body);
    let g = code(get_as(&mem, actor(), GEN, USER));
    assert!(
        g != err::ERR_CONCEALED_NOT_FOUND && g != auz::AUZ_DENIED,
        "{g}"
    );
    assert_eq!(code(list_as(&mem, actor(), GEN)), g);
}

/// DENY (SEAM-03 INV-MD-02, nv-stx5's C2): a session generation of 0, another purpose's scope (the tenant limits read's
/// LimitsAdmin), a scope naming another actor and a tenantless scope are refused before any transaction begins.
#[test]
fn s419_t1c_deny_a_scope_or_generation_outside_the_rule_before_any_transaction() {
    let mem = owned();
    assert_eq!(
        code(get_as(&mem, actor(), 0, USER)),
        err::ERR_MALFORMED_MESSAGE
    );
    let limits = scope_as(None, 0x70, actor());
    let r = block_on(list_users(
        &mem,
        &limits,
        &reader(actor(), GEN, ACTION_TENANT_USERS_LIST),
    ));
    assert_eq!(code(r), md::MD_SCOPE_VIOLATION, "another purpose");
    let r = block_on(read_user(
        &mem,
        &scope_of(other()),
        &reader(actor(), GEN, ACTION_TENANT_USERS_GET),
        pid(USER),
    ));
    assert_eq!(code(r), md::MD_SCOPE_VIOLATION, "another actor's scope");
    let tenantless = MetadataScope::for_test_tenant_inventory_read(
        None,
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(),
    );
    let r = block_on(list_users(
        &mem,
        &tenantless,
        &reader(actor(), GEN, ACTION_TENANT_USERS_LIST),
    ));
    assert_eq!(code(r), md::MD_SCOPE_VIOLATION, "a tenantless scope");
    assert_eq!(mem.begins(), 0);
}
