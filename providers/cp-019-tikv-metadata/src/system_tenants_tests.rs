//! S4.19 task 1 slice 5 unit half: the system tenant reads over the TEST-ONLY in-memory `MetadataAuthority` of
//! `bucket_admin::tests` (never integration evidence, INV-MD-46), on a store that runs the real `ScopeGate` of purpose 44
//! ([`Mem::gated`]).
//!
//! - ALLOW: any tenant's record whole, by one unlocked point read; a tenant with no record is `None` (the plain 404's
//!   source, never concealed). The list answers every tenant in TenantNameIndex key order (the name's byte order, not the
//!   ID's), each record whole.
//! - CROSS-CHECK (both halves): an index row naming a tenant with no record and one whose record carries another name are
//!   skipped, and the rows around them still answer.
//! - CAP (both edges): exactly [`SYSTEM_TENANTS_LIST_MAX`] index rows answer whole; one more refuses the whole answer with
//!   `MD_BOUND_EXCEEDED`.
//! - READ ONLY: a get, a list and a refused list leave the store byte-identical, bind no guard and lock nothing.
//! - DENY (scope): a tenant inventory scope (purpose 42) and a purpose-44 scope that carries a tenant are refused before
//!   any transaction.
//! - DENY (rows): a stored TenantRecord that does not read is the store's error on the get and the list, never absent or
//!   skipped.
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
use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::Record as _;
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::{AdminScope, KeyBuf};
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TENANT_SUSPENDED};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::PrincipalId;

const TA: [u8; 16] = [0xA1; 16];
const TB: [u8; 16] = [0x0B; 16];
const TC: [u8; 16] = [0x5C; 16];

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}
fn sscope() -> MetadataScope {
    MetadataScope::for_test_system_inventory_read(None, deadline())
}
fn tid(t: [u8; 16]) -> TenantId {
    TenantId::from_bytes(t).unwrap()
}

fn plant_value(mem: &Mem, key: Vec<u8>, header: ValueHeader, body: &[u8]) {
    let (kh, _) = validate_key(&key).unwrap();
    mem.insert_value(key, encode_value(&kh, &header, body).unwrap());
}
fn header<R: nv_stx_metadata::authority::Record>(owner: [u8; 16]) -> ValueHeader {
    ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: owner,
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    }
}
fn record_key(t: [u8; 16]) -> Vec<u8> {
    KeyBuf::administrative(AdminScope::Tenant(t), 0x01)
        .unwrap()
        .finish()
        .unwrap()
}
fn name_key(n: &str) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::System, 0x02).unwrap();
    k.esc(n.as_bytes());
    k.finish().unwrap()
}
fn record(t: [u8; 16], name: &str, state: u32) -> TenantRecord {
    TenantRecord {
        tenant_id: t.to_vec(),
        root_principal: [0x5A; 16].to_vec(),
        state,
        state_generation: 7,
        name: name.into(),
    }
}
/// Stores tenant `t`'s TenantRecord `0x01` (owner-stamped with the tenant, as CP-019 writes it).
fn plant_record(mem: &Mem, r: &TenantRecord) {
    let t: [u8; 16] = r.tenant_id.as_slice().try_into().unwrap();
    let mut body = Vec::new();
    r.encode_body(&mut body).unwrap();
    plant_value(mem, record_key(t), header::<TenantRecord>(t), &body);
}
/// Stores the System TenantNameIndex `0x02` row of `name` naming `t` (a system row: all-zero owner).
fn plant_index(mem: &Mem, name: &str, t: [u8; 16]) {
    let mut body = Vec::new();
    TenantNameIndex {
        tenant_id: t.to_vec(),
    }
    .encode_body(&mut body)
    .unwrap();
    plant_value(
        mem,
        name_key(name),
        header::<TenantNameIndex>([0; 16]),
        &body,
    );
}
/// A tenant as the create writes it: its record and its index row.
fn plant_tenant(mem: &Mem, t: [u8; 16], name: &str, state: u32) {
    plant_record(mem, &record(t, name, state));
    plant_index(mem, name, t);
}
/// Three tenants whose ID order (B < C < A) differs from their name order (A "acme" < B "beta" < C "zeta").
fn populated() -> Mem {
    let mem = Mem::gated();
    plant_tenant(&mem, TA, "acme", TENANT_ACTIVE);
    plant_tenant(&mem, TB, "beta", TENANT_SUSPENDED);
    plant_tenant(&mem, TC, "zeta", TENANT_ACTIVE);
    mem
}
fn get(mem: &Mem, t: [u8; 16]) -> Result<Option<TenantRecord>, MdError> {
    block_on(read_tenant_system(mem, &sscope(), tid(t)))
}
fn list(mem: &Mem) -> Result<Vec<TenantRecord>, MdError> {
    block_on(list_tenants_system(mem, &sscope()))
}
fn ids(l: &[TenantRecord]) -> Vec<Vec<u8>> {
    l.iter().map(|r| r.tenant_id.clone()).collect()
}
/// The `i`-th of many tenants: a distinct non-zero ID and a name that sorts by `i`.
fn nth(i: u16) -> ([u8; 16], String) {
    let mut t = [0x10; 16];
    t[14..].copy_from_slice(&i.to_be_bytes());
    (t, format!("t{i:04}"))
}

/// ALLOW: any tenant's record whole (an Active and a Suspended one), by exactly one unlocked point read of its 0x01;
/// DENY-as-absent: a tenant with no record is `None`, the plain 404's source.
#[test]
fn s419_t1e_a_system_read_gets_any_tenants_record_and_none_for_a_missing_one() {
    let mem = populated();
    for (t, name, state) in [(TA, "acme", TENANT_ACTIVE), (TB, "beta", TENANT_SUSPENDED)] {
        let r = get(&mem, t).unwrap().unwrap();
        assert_eq!(r, record(t, name, state));
    }
    let log = mem.read_log();
    assert_eq!(log.len(), 2, "{log:?}");
    assert!(log.iter().all(|(_, locked)| !locked), "{log:?}");
    assert_eq!(log[0].0, record_key(TA));
    assert_eq!(get(&mem, [0x77; 16]).unwrap(), None);
}

/// ALLOW: the list is every tenant, each record whole, in TenantNameIndex key order (acme, beta, zeta), not ID order.
#[test]
fn s419_t1e_a_system_list_answers_every_tenant_in_name_index_order() {
    let mem = populated();
    let l = list(&mem).unwrap();
    assert_eq!(ids(&l), vec![TA.to_vec(), TB.to_vec(), TC.to_vec()]);
    assert_eq!(l[1], record(TB, "beta", TENANT_SUSPENDED));
    assert!(mem.read_log().iter().all(|(_, locked)| !locked));
}

/// CROSS-CHECK, first half: an index row whose tenant has no TenantRecord is skipped; the rows around it answer.
#[test]
fn s419_t1e_an_index_row_without_its_record_is_skipped() {
    let mem = populated();
    plant_index(&mem, "orphan", [0x66; 16]);
    let l = list(&mem).unwrap();
    assert_eq!(ids(&l), vec![TA.to_vec(), TB.to_vec(), TC.to_vec()]);
    // the row is there, and its 0x01 was asked for
    assert!(mem.snapshot().contains_key(&name_key("orphan")));
    assert!(
        mem.read_log()
            .iter()
            .any(|(k, _)| *k == record_key([0x66; 16]))
    );
}

/// CROSS-CHECK, second half: an index row whose record carries another name (a stale or forged index row naming an
/// existing tenant) is skipped, while that tenant's own row still answers once.
#[test]
fn s419_t1e_an_index_row_whose_record_names_another_name_is_skipped() {
    let mem = populated();
    plant_index(&mem, "mallory", TA);
    let l = list(&mem).unwrap();
    assert_eq!(ids(&l), vec![TA.to_vec(), TB.to_vec(), TC.to_vec()]);
    assert_eq!(l.iter().filter(|r| r.tenant_id == TA.to_vec()).count(), 1);
    assert!(l.iter().all(|r| r.name != "mallory"));
}

/// CAP, allowed edge: exactly 256 index rows answer whole, in name order.
#[test]
fn s419_t1e_a_system_list_of_exactly_256_tenants_answers_whole() {
    let mem = Mem::gated();
    for i in 0..256u16 {
        let (t, n) = nth(i);
        plant_tenant(&mem, t, &n, TENANT_ACTIVE);
    }
    let l = list(&mem).unwrap();
    assert_eq!(l.len(), SYSTEM_TENANTS_LIST_MAX);
    assert_eq!(l.first().unwrap().name, "t0000");
    assert_eq!(l.last().unwrap().name, "t0255");
}

/// CAP, refused edge: 257 index rows refuse the whole answer with `MD_BOUND_EXCEEDED` (never a truncated list), and
/// the refusal writes nothing.
#[test]
fn s419_t1e_a_system_list_of_257_tenants_is_refused_whole() {
    let mem = Mem::gated();
    for i in 0..257u16 {
        let (t, n) = nth(i);
        plant_tenant(&mem, t, &n, TENANT_ACTIVE);
    }
    let before = mem.snapshot();
    assert_eq!(code(list(&mem)), md::MD_BOUND_EXCEEDED);
    assert_eq!(mem.snapshot(), before);
}

/// READ ONLY: a get, a missing get, a list and a refused list leave the store byte-identical and bind no guard.
#[test]
fn s419_t1e_a_system_read_leaves_the_store_byte_identical() {
    let mem = populated();
    let before = mem.snapshot();
    get(&mem, TA).unwrap().unwrap();
    assert_eq!(get(&mem, [0x77; 16]).unwrap(), None);
    list(&mem).unwrap();
    assert_eq!(mem.snapshot(), before, "zero writes");
    assert_eq!(mem.guards(), 0, "no guard bound");
}

/// DENY (scope): the tenant inventory read's scope and a purpose-44 scope carrying a tenant are refused before any
/// transaction opens.
#[test]
fn s419_t1e_a_system_read_refuses_any_other_scope_before_a_transaction() {
    let mem = populated();
    let other = MetadataScope::for_test_tenant_inventory_read(
        Some(tid(TA)),
        deadline(),
        PrincipalId::from_bytes([0x5A; 16]).unwrap(),
    );
    let carrying = MetadataScope::for_test_system_inventory_read(Some(tid(TA)), deadline());
    for s in [&other, &carrying] {
        assert_eq!(
            code(block_on(read_tenant_system(&mem, s, tid(TA)))),
            md::MD_SCOPE_VIOLATION
        );
        assert_eq!(
            code(block_on(list_tenants_system(&mem, s))),
            md::MD_SCOPE_VIOLATION
        );
    }
    assert_eq!(mem.begins(), 0);
}

/// DENY (rows): a stored TenantRecord whose body does not decode is the store's error on the get and the list, never
/// answered as absent and never skipped.
#[test]
fn s419_t1e_a_record_that_does_not_read_is_the_stores_error() {
    let mem = populated();
    plant_value(
        &mem,
        record_key(TB),
        header::<TenantRecord>(TB),
        &[0xFF, 0xFF, 0xFF],
    );
    let g = get(&mem, TB).unwrap_err();
    let l = list(&mem).unwrap_err();
    assert_eq!(g.code(), l.code());
    assert_ne!(g.code(), md::MD_SCOPE_VIOLATION);
}
