//! S5.8 slice 1 part D: `read_system_authz` over the TEST-ONLY in-memory `MetadataAuthority` of `bucket_admin::tests`
//! (never integration evidence, INV-MD-46), CP-019's own value reader. nv-stx5's SEAM-03 ruling on `RoleBindingRead`
//! (25) of 15 November 2026, items (a)-(e) and STALE (i).
//!
//! - ALLOW: the subject's system-home `0x04` and every System `0x06` row (an Active and a Revoked one, the subject's and
//!   another principal's) come back with their revisions, from one transaction; the digest equals an independent
//!   SHA-256 over the same bytes, is stable across reads and moves when a binding's or the subject's revision moves.
//! - DENY: a tenant's `0x06` rows are not returned; a scope of another purpose, or of another subject, is refused before
//!   any read; the System scope at the scan bound is `MD_BOUND_EXCEEDED`, never truncated; a Tenant-scope body under the
//!   System header fails the read.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::time::{Duration, Instant};

use super::*;
use crate::bucket_admin::tests::{Mem, block_on, code, scope as ns_scope};
use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::{Record, RecordKey as _, RoleBindingKey};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::KeyBuf;
use nv_stx_metadata::records::cluster_session::PRINCIPAL_ACTIVE;
use nv_stx_metadata::records::role_binding::{
    BindingScope, BindingScopeKind, FAMILY_ROLE_BINDING, RoleBindingState, binding_subject::Subject,
};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::{PrincipalId, RoleBindingId};

const SUBJECT: [u8; 16] = [0xA1; 16];
const OTHER: [u8; 16] = [0x6B; 16];
const TENANT: [u8; 16] = [1; 16];
const ROLE: [u8; 16] = [0x0F; 16];

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}

fn subject() -> PrincipalId {
    PrincipalId::from_bytes(SUBJECT).unwrap()
}

fn rb_scope(who: [u8; 16]) -> MetadataScope {
    MetadataScope::for_test_role_binding_read(PrincipalId::from_bytes(who).unwrap(), deadline())
}

/// Stores `record` at `key` with owner `owner` and `record_revision` `rev`, read back through CP-019's own decoder.
fn plant<R: Record>(mem: &Mem, key: Vec<u8>, record: &R, owner: [u8; 16], rev: u64) {
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: owner,
        owner_namespace: [0; 16],
        record_revision: rev,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<R>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}

/// The system-home Principal `0x04` of `who` at `rev`.
fn plant_principal(mem: &Mem, who: [u8; 16], rev: u64) {
    let key = PrincipalKey {
        home: None,
        principal: PrincipalId::from_bytes(who).unwrap(),
    }
    .encode(&rb_scope(who))
    .unwrap();
    let record = PrincipalRecord {
        principal_id: who.to_vec(),
        kind: 1,
        home_tenant_id: Vec::new(),
        state: PRINCIPAL_ACTIVE,
        state_generation: 2,
    };
    plant(mem, key, &record, [0; 16], rev);
}

/// An administrative binding `id` of `who`, System scope (`tenant` `None`) or `tenant`'s, in `state`.
fn binding(
    id: [u8; 16],
    who: [u8; 16],
    tenant: Option<[u8; 16]>,
    state: RoleBindingState,
) -> RoleBinding {
    RoleBinding {
        binding_id: id.to_vec(),
        subject: Some(Subject::PrincipalId(who.to_vec())),
        role_id: ROLE.to_vec(),
        scope: Some(BindingScope {
            kind: if tenant.is_some() {
                BindingScopeKind::Tenant as i32
            } else {
                BindingScopeKind::System as i32
            },
            tenant_id: tenant.map(|t| t.to_vec()).unwrap_or_default(),
            namespace_id: Vec::new(),
            bucket_id: Vec::new(),
            prefix: Vec::new(),
        }),
        conditions: Vec::new(),
        delegable: false,
        granted_by: OTHER.to_vec(),
        generation: 1,
        state: state as i32,
        not_after_ns: None,
    }
}

/// The System `0x06` key of binding `id`.
fn system_key(id: [u8; 16]) -> Vec<u8> {
    RoleBindingKey {
        binding: RoleBindingId::from_bytes(id).unwrap(),
    }
    .encode(&rb_scope(SUBJECT))
    .unwrap()
}

/// Stores `b` under the System header at `rev`.
fn plant_system(mem: &Mem, b: &RoleBinding, rev: u64) {
    let id: [u8; 16] = b.binding_id.clone().try_into().unwrap();
    plant(mem, system_key(id), b, [0; 16], rev);
}

/// Stores `b` under tenant [`TENANT`]'s administrative header at `rev`.
fn plant_tenant(mem: &Mem, b: &RoleBinding, rev: u64) {
    let id: [u8; 16] = b.binding_id.clone().try_into().unwrap();
    let mut k = KeyBuf::administrative(AdminScope::Tenant(TENANT), FAMILY_ROLE_BINDING).unwrap();
    k.id(&id).unwrap();
    plant(mem, k.finish().unwrap(), b, TENANT, rev);
}

/// The independent oracle of the digest: SHA-256 laid by hand over the documented bytes, `pairs` already in
/// `binding_id` order.
fn oracle(pairs: &[([u8; 16], u64)], principal: Option<u64>) -> [u8; 32] {
    let mut m = b"nvstx.system-authz-facts.v1".to_vec();
    m.extend_from_slice(&u32::try_from(pairs.len()).unwrap().to_be_bytes());
    for (id, rev) in pairs {
        m.extend_from_slice(id);
        m.extend_from_slice(&rev.to_be_bytes());
    }
    match principal {
        None => m.push(0),
        Some(rev) => {
            m.push(1);
            m.extend_from_slice(&rev.to_be_bytes());
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &m).as_ref());
    out
}

const ACTIVE: [u8; 16] = [0x11; 16];
const REVOKED: [u8; 16] = [0x12; 16];
const OTHERS: [u8; 16] = [0x13; 16];

/// The subject at revision 4, its Active System binding at 3, its Revoked one at 5, another principal's Active System
/// binding at 2, and a tenant-scope binding of the subject in [`TENANT`]'s header.
fn seeded() -> Mem {
    let mem = Mem::default();
    plant_principal(&mem, SUBJECT, 4);
    plant_system(
        &mem,
        &binding(ACTIVE, SUBJECT, None, RoleBindingState::Active),
        3,
    );
    plant_system(
        &mem,
        &binding(REVOKED, SUBJECT, None, RoleBindingState::Revoked),
        5,
    );
    plant_system(
        &mem,
        &binding(OTHERS, OTHER, None, RoleBindingState::Active),
        2,
    );
    plant_tenant(
        &mem,
        &binding([0x14; 16], SUBJECT, Some(TENANT), RoleBindingState::Active),
        1,
    );
    mem
}

#[test]
fn s58_the_subject_and_every_system_binding_are_read_with_their_revisions_and_no_tenants() {
    let mem = seeded();
    let before = mem.snapshot();
    let begins = mem.begins();
    // the double's start ts is a test TSO drawn at begin (S4.18 T2-1c-2), strictly increasing: the read's snapshot_ts
    // is the one drawn by its own transaction, so above any drawn before it
    let drawn_before = crate::test_doubles::mem_tso();
    let f = block_on(read_system_authz(&mem, &rb_scope(SUBJECT), subject())).unwrap();
    assert_eq!(mem.begins(), begins + 1, "one transaction");
    assert!(
        f.snapshot_ts > drawn_before,
        "the transaction's start TSO: {} after {drawn_before}",
        f.snapshot_ts
    );
    let p = f.principal.as_ref().unwrap();
    assert_eq!(
        (p.record.principal_id.as_slice(), p.revision),
        (SUBJECT.as_slice(), 4)
    );
    // ALLOW: Active and Revoked, the subject's and another's: every System row leaves (the evaluator filters)
    let got: Vec<(Vec<u8>, i32, u64)> = f
        .bindings
        .iter()
        .map(|v| (v.record.binding_id.clone(), v.record.state, v.revision))
        .collect();
    assert_eq!(
        got,
        vec![
            (ACTIVE.to_vec(), RoleBindingState::Active as i32, 3),
            (REVOKED.to_vec(), RoleBindingState::Revoked as i32, 5),
            (OTHERS.to_vec(), RoleBindingState::Active as i32, 2),
        ]
    );
    // DENY: the tenant-scope 0x06 row is not returned
    assert!(
        f.bindings
            .iter()
            .all(|v| v.record.binding_id != vec![0x14; 16])
    );
    assert_eq!(
        f.digest,
        oracle(&[(ACTIVE, 3), (REVOKED, 5), (OTHERS, 2)], Some(4))
    );
    // read only: nothing written
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn s58_the_digest_is_stable_and_moves_with_a_binding_or_the_subject_revision() {
    let mem = seeded();
    let read = || block_on(read_system_authz(&mem, &rb_scope(SUBJECT), subject())).unwrap();
    let first = read().digest;
    assert_eq!(read().digest, first, "stable across reads");
    // a binding's revision moves (revoked at a new revision): the digest moves
    plant_system(
        &mem,
        &binding(ACTIVE, SUBJECT, None, RoleBindingState::Revoked),
        6,
    );
    let moved = read().digest;
    assert_ne!(moved, first);
    assert_eq!(
        moved,
        oracle(&[(ACTIVE, 6), (REVOKED, 5), (OTHERS, 2)], Some(4))
    );
    // the subject's 0x04 revision moves: the digest moves
    plant_principal(&mem, SUBJECT, 7);
    let again = read().digest;
    assert_ne!(again, moved);
    assert_eq!(
        again,
        oracle(&[(ACTIVE, 6), (REVOKED, 5), (OTHERS, 2)], Some(7))
    );
    // a tenant's binding moving changes nothing: it is not read
    plant_tenant(
        &mem,
        &binding([0x14; 16], SUBJECT, Some(TENANT), RoleBindingState::Revoked),
        9,
    );
    assert_eq!(read().digest, again);
}

#[test]
fn s58_an_absent_subject_reads_as_none_and_is_in_the_digest() {
    let mem = Mem::default();
    plant_system(
        &mem,
        &binding(ACTIVE, SUBJECT, None, RoleBindingState::Active),
        3,
    );
    let f = block_on(read_system_authz(&mem, &rb_scope(SUBJECT), subject())).unwrap();
    assert!(f.principal.is_none());
    assert_eq!(f.bindings.len(), 1);
    assert_eq!(f.digest, oracle(&[(ACTIVE, 3)], None));
    assert_ne!(f.digest, oracle(&[(ACTIVE, 3)], Some(0)));
}

#[test]
fn s58_a_scope_of_another_purpose_or_subject_is_refused_before_a_read() {
    let mem = seeded();
    let others = [
        MetadataScope::for_test_ingress_groups(deadline()),
        MetadataScope::for_test_cluster_session_read(deadline()),
        ns_scope(2, 1, None),
        // a RoleBindingRead scope of another subject
        rb_scope(OTHER),
    ];
    for s in &others {
        assert_eq!(
            code(block_on(read_system_authz(&mem, s, subject()))),
            nv_stx_errors::md::MD_SCOPE_VIOLATION,
            "{:?}",
            s.purpose()
        );
    }
    assert_eq!(mem.begins(), 0, "no transaction began");
    assert_eq!(mem.reads(), 0, "nothing was read");
}

#[test]
fn s58_the_system_scope_at_the_scan_bound_is_refused_never_truncated() {
    let mem = Mem::default();
    plant_principal(&mem, SUBJECT, 4);
    plant_system(
        &mem,
        &binding(ACTIVE, SUBJECT, None, RoleBindingState::Active),
        3,
    );
    for i in 0..u8::try_from(MAX_SCAN_READ - 2).unwrap() {
        let mut id = [0xC0; 16];
        id[15] = i;
        plant_system(&mem, &binding(id, OTHER, None, RoleBindingState::Active), 1);
    }
    // PRESERVE: MAX_SCAN_READ - 1 rows are read whole
    let f = block_on(read_system_authz(&mem, &rb_scope(SUBJECT), subject())).unwrap();
    assert_eq!(
        f.bindings.len(),
        usize::try_from(MAX_SCAN_READ - 1).unwrap()
    );
    // DENY: the MAX_SCAN_READ-th row reaches the bound
    let mut id = [0xC1; 16];
    id[15] = 0;
    plant_system(&mem, &binding(id, OTHER, None, RoleBindingState::Active), 1);
    assert_eq!(
        code(block_on(read_system_authz(
            &mem,
            &rb_scope(SUBJECT),
            subject()
        ))),
        nv_stx_errors::md::MD_BOUND_EXCEEDED
    );
}

#[test]
fn s58_a_tenant_scope_body_under_the_system_header_fails_the_read() {
    let mem = seeded();
    // a Tenant-scope body stored under the System header: the read fails, the row is never skipped
    plant(
        &mem,
        system_key([0x15; 16]),
        &binding([0x15; 16], SUBJECT, Some(TENANT), RoleBindingState::Active),
        [0; 16],
        1,
    );
    assert!(block_on(read_system_authz(&mem, &rb_scope(SUBJECT), subject())).is_err());
}
