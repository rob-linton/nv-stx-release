//! S4.19 task 1 slice 2 unit half: the namespace bucket reads over the TEST-ONLY in-memory `MetadataAuthority` of
//! `bucket_admin::tests` (never integration evidence, INV-MD-46), with the limits tests' owner rows (tenant 1, root
//! [`actor`] at [`GEN`]) and buckets made by CP-019's own CreateBucket transaction.
//!
//! - ALLOW: the tenant's Active root at its session's generation gets its namespace's bucket (record whole, with its
//!   `record_revision`) and lists exactly that namespace's Active and Deleting buckets, by unlocked reads only; the
//!   store is byte-identical afterwards (nv-stx5's C1); under the real `ScopeGate` too (C2); a namespace of exactly
//!   [`BUCKETS_LIST_MAX`] buckets is listed whole.
//! - DENY: another tenant's principal, a non-root, a stale or future session generation, a suspended root or tenant,
//!   an action outside the root's implicit set, an unknown bucket, a bucket of another namespace or tenant and a
//!   Tombstoned bucket each get exactly what a missing bucket gets (`ERR_CONCEALED_NOT_FOUND`), on the get and on the
//!   list; one bucket past the bound refuses the whole list (`MD_BOUND_EXCEEDED`, C6); the range's bounds are the
//!   scope namespace's own `0x03` prefix and the real gate refuses a range read of any family outside the scope's
//!   rights (C5); a generation of 0, a tenant target, another actor's scope and another purpose's scope are refused
//!   before any transaction.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::time::{Duration, Instant};

use super::*;
use crate::bucket_admin::create_bucket;
use crate::bucket_admin::tests::{Mem, OWNER, block_on, bucket, code, commit, create, scope};
use crate::scope_limits::tests::{GEN, actor, owned, owner_rows, scope_as};
use nv_stx_auth::catalogue::{ACTION_NAMESPACE_BUCKETS_GET, ACTION_NAMESPACE_BUCKETS_LIST};
use nv_stx_errors::{Deadline, ErrorCode};
use nv_stx_metadata::authority::{OP_CREATE_BUCKET, Record as _, RecordKey as _};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PRINCIPAL_SUSPENDED};
use nv_stx_metadata::records::quota::UsageCounterShard;
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TENANT_SUSPENDED};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::{NamespaceId, TenantId};

/// The namespace the reads below target (tenant 1, as `bucket_admin::tests::scope` builds it).
const NS: u8 = 2;
/// Another namespace of the same tenant.
const NS_OTHER: u8 = 3;

fn other() -> PrincipalId {
    PrincipalId::from_bytes([0x5B; 16]).unwrap()
}

/// The namespace target's LimitsAdmin scope naming `who` (the scope the storage handler builds from the kernel grant).
fn scope_of(who: PrincipalId) -> MetadataScope {
    scope_as(Some(NS), 0x70, who)
}

fn reader(who: PrincipalId, generation: u64, action: &str) -> BucketReader<'_> {
    BucketReader {
        actor: who,
        principal_state_generation: generation,
        action,
    }
}

fn get_as(mem: &Mem, who: PrincipalId, generation: u64, b: u8) -> Result<NamespaceBucket, MdError> {
    block_on(read_bucket(
        mem,
        &scope_of(who),
        &reader(who, generation, ACTION_NAMESPACE_BUCKETS_GET),
        bucket(b),
    ))
}

fn list_as(mem: &Mem, who: PrincipalId, generation: u64) -> Result<Vec<NamespaceBucket>, MdError> {
    block_on(list_buckets(
        mem,
        &scope_of(who),
        &reader(who, generation, ACTION_NAMESPACE_BUCKETS_LIST),
    ))
}

/// Creates bucket `b` named `name` in namespace `ns` of tenant 1 through CP-019's own CreateBucket transaction.
fn with_bucket(mem: &Mem, ns: u8, b: u8, name: &[u8]) {
    let s = scope(ns, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(mem, &create(&s, b, name, 0x50 + b))).unwrap();
}

/// Stores `record` at bucket `b`'s key under `(tenant, ns)` as CP-019 stores a namespace row (owner-stamped with
/// them, at `revision`), read back through CP-019's own decoder.
fn plant(mem: &Mem, tenant: u8, ns: u8, b: BucketId, record: &BucketRecord, revision: u64) {
    let s = MetadataScope::for_test_limits_admin(
        TenantId::from_bytes([tenant; 16]).unwrap(),
        Some(NamespaceId::from_bytes([ns; 16]).unwrap()),
        commit(0x70),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        Some(actor()),
    );
    let key = BucketRecordKey { bucket: b }.encode(&s).unwrap();
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: BucketRecord::DOMAIN,
        family: BucketRecord::FAMILY,
        protection: ValueProtection::None,
        schema_id: BucketRecord::SCHEMA_ID,
        schema_version: BucketRecord::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [tenant; 16],
        owner_namespace: [ns; 16],
        record_revision: revision,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<BucketRecord>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}

/// Bucket `b` of [`NS`] as stored.
fn stored(mem: &Mem, b: u8) -> BucketRecord {
    mem.get::<BucketRecord>(
        &scope(NS, OWNER, None),
        &BucketRecordKey { bucket: bucket(b) },
    )
    .unwrap()
    .record
}

/// Rewrites bucket `b` of [`NS`] in `state`, at revision 2.
fn restate(mem: &Mem, b: u8, state: BucketState) {
    let r = BucketRecord {
        state: state as i32,
        ..stored(mem, b)
    };
    plant(mem, 1, NS, bucket(b), &r, 2);
}

/// The root's store: the owner rows, buckets 0x30 `photos` and 0x31 `logs` in [`NS`], bucket 0x32 `elsewhere` in
/// another namespace of the tenant and bucket 0x33 in a namespace of another tenant (tenant 9, namespace [`NS`]).
fn populated() -> Mem {
    let mem = owned();
    with_bucket(&mem, NS, 0x30, b"photos");
    with_bucket(&mem, NS, 0x31, b"logs");
    with_bucket(&mem, NS_OTHER, 0x32, b"elsewhere");
    with_bucket(&mem, NS_OTHER, 0x33, b"foreign");
    let foreign = mem
        .get::<BucketRecord>(
            &scope(NS_OTHER, OWNER, None),
            &BucketRecordKey {
                bucket: bucket(0x33),
            },
        )
        .unwrap()
        .record;
    plant(&mem, 9, NS, bucket(0x33), &foreign, 1);
    mem
}

/// What the root itself gets for a bucket ID its namespace does not hold: the answer every refused read must equal.
fn missing_bucket() -> (ErrorCode, String) {
    let e = get_as(&populated(), actor(), GEN, 0x7E).unwrap_err();
    (e.code(), format!("{e:?}"))
}

fn shown<T: core::fmt::Debug>(r: Result<T, MdError>) -> (ErrorCode, String) {
    let e = r.unwrap_err();
    (e.code(), format!("{e:?}"))
}

/// ALLOW (tenancy): the tenant's Active root at its session's generation gets its namespace's bucket as stored, with
/// its `record_revision`, and the list is exactly its namespace's two buckets in key order: never the other
/// namespace's bucket, never another tenant's. Every point read is unlocked.
#[test]
fn s419_t1b_the_root_gets_its_bucket_and_lists_exactly_its_namespaces_buckets() {
    let mem = populated();
    let before = mem.read_log().len();
    let g = get_as(&mem, actor(), GEN, 0x30).unwrap();
    assert_eq!(g.bucket, bucket(0x30));
    assert_eq!(g.record, stored(&mem, 0x30));
    assert_eq!(g.record.name, b"photos");
    assert_eq!(g.record.owner_principal, [OWNER; 16].to_vec());
    assert_eq!(g.record.state, BucketState::Active as i32);
    assert!(g.revision >= 1, "a stored row's revision");
    // the owner check's 0x01 and 0x04 and the bucket's 0x03, every one unlocked (a read locks nothing)
    let log = mem.read_log();
    assert_eq!(log.len() - before, 3, "{log:?}");
    assert!(log[before..].iter().all(|(_, locked)| !locked), "{log:?}");
    let l = list_as(&mem, actor(), GEN).unwrap();
    let ids: Vec<BucketId> = l.iter().map(|b| b.bucket).collect();
    assert_eq!(ids, vec![bucket(0x30), bucket(0x31)]);
    assert_eq!(l[0], g);
    assert_eq!(l[1].record.name, b"logs");
    // the other namespace's bucket is there, under its own namespace: the list simply never reaches it
    assert!(
        mem.get::<BucketRecord>(
            &scope(NS_OTHER, OWNER, None),
            &BucketRecordKey {
                bucket: bucket(0x32)
            }
        )
        .is_some()
    );
}

/// ALLOW (states): a Deleting bucket is got and listed; a Tombstoned one is neither (its get is the missing answer).
#[test]
fn s419_t1b_deleting_buckets_are_listed_and_tombstoned_ones_are_not() {
    let mem = populated();
    restate(&mem, 0x30, BucketState::Deleting);
    restate(&mem, 0x31, BucketState::Tombstoned);
    let d = get_as(&mem, actor(), GEN, 0x30).unwrap();
    assert_eq!(
        (d.record.state, d.revision),
        (BucketState::Deleting as i32, 2)
    );
    assert_eq!(shown(get_as(&mem, actor(), GEN, 0x31)), missing_bucket());
    let l = list_as(&mem, actor(), GEN).unwrap();
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].bucket, bucket(0x30));
}

/// nv-stx5's C1 (least privilege; LimitsAdmin's gate admits an idempotency put and an outbox emit, the read must never
/// write): gets and lists, allowed or refused, leave the store byte-identical and bind no guard.
#[test]
fn s419_t1b_a_bucket_read_leaves_the_store_byte_identical() {
    let mem = populated();
    let before = mem.snapshot();
    let guards = mem.guards();
    get_as(&mem, actor(), GEN, 0x30).unwrap();
    list_as(&mem, actor(), GEN).unwrap();
    for refused in [
        code(get_as(&mem, actor(), GEN, 0x7E)),
        code(get_as(&mem, actor(), GEN + 1, 0x30)),
        code(list_as(&mem, other(), GEN)),
    ] {
        assert_eq!(refused, err::ERR_CONCEALED_NOT_FOUND);
    }
    assert_eq!(mem.snapshot(), before, "zero writes");
    assert_eq!(mem.guards(), guards, "no guard bound");
}

/// DENY (tenancy; nv-stx7's conditions 1 and 5): on the get, another tenant's principal (no `0x04` under this tenant),
/// a non-root of the tenant, the root at a stale or future generation, a suspended root or tenant, an action outside
/// the root's implicit set, a bucket of another namespace, a bucket of another tenant's namespace and a Tombstoned
/// bucket each get exactly what an unknown bucket gets: `ERR_CONCEALED_NOT_FOUND`, code and error alike.
#[test]
fn s419_t1b_deny_every_caller_and_target_but_the_roots_own_exactly_as_a_missing_bucket() {
    let want = missing_bucket();
    assert_eq!(want.0, err::ERR_CONCEALED_NOT_FOUND);
    // another tenant's principal: the tenant's rows name the actor as root, the caller has no row in this tenant
    assert_eq!(
        shown(get_as(&populated(), other(), GEN, 0x30)),
        want,
        "another tenant's"
    );
    // a non-root of the tenant, Active at its own session's generation
    let mem = populated();
    owner_rows(&mem, actor(), TENANT_ACTIVE, other(), PRINCIPAL_ACTIVE, GEN);
    assert_eq!(shown(get_as(&mem, other(), GEN, 0x30)), want, "a non-root");
    // the root at a moved generation (stale session), and at a future one
    for g in [GEN - 1, GEN + 1] {
        assert_eq!(
            shown(get_as(&populated(), actor(), g, 0x30)),
            want,
            "generation {g}"
        );
    }
    // a suspended tenant, a suspended root
    for (t_state, p_state) in [
        (TENANT_SUSPENDED, PRINCIPAL_ACTIVE),
        (TENANT_ACTIVE, PRINCIPAL_SUSPENDED),
    ] {
        let mem = populated();
        owner_rows(&mem, actor(), t_state, actor(), p_state, GEN);
        assert_eq!(shown(get_as(&mem, actor(), GEN, 0x30)), want);
    }
    // the root, but an action outside its closed implicit set
    let r = block_on(read_bucket(
        &populated(),
        &scope_of(actor()),
        &reader(actor(), GEN, "mgmt:namespaces.usage.get"),
        bucket(0x30),
    ));
    assert_eq!(shown(r), want, "another action");
    // (C2, C5) the root, on a bucket of another namespace of its tenant and on one of another tenant's namespace
    assert_eq!(
        shown(get_as(&populated(), actor(), GEN, 0x32)),
        want,
        "another namespace's bucket"
    );
    assert_eq!(
        shown(get_as(&populated(), actor(), GEN, 0x33)),
        want,
        "another tenant's bucket"
    );
    // a Tombstoned bucket
    let mem = populated();
    restate(&mem, 0x30, BucketState::Tombstoned);
    assert_eq!(shown(get_as(&mem, actor(), GEN, 0x30)), want, "tombstoned");
}

/// DENY (nv-stx7's conditions 1 and 5, one level down): the list's refusal is that same concealed not-found for
/// another tenant's principal, a non-root, a stale session and an action outside the root's set: never an empty list
/// and never a deny that differs from a missing namespace's answer.
#[test]
fn s419_t1b_deny_a_list_by_anyone_but_the_root_exactly_as_a_missing_bucket() {
    let want = missing_bucket();
    assert_eq!(
        shown(list_as(&populated(), other(), GEN)),
        want,
        "another tenant's"
    );
    let mem = populated();
    owner_rows(&mem, actor(), TENANT_ACTIVE, other(), PRINCIPAL_ACTIVE, GEN);
    assert_eq!(shown(list_as(&mem, other(), GEN)), want, "a non-root");
    assert_eq!(
        shown(list_as(&populated(), actor(), GEN + 1)),
        want,
        "stale"
    );
    let r = block_on(list_buckets(
        &populated(),
        &scope_of(actor()),
        &reader(actor(), GEN, "mgmt:namespaces.usage.get"),
    ));
    assert_eq!(shown(r), want, "another action");
    assert_eq!(list_as(&populated(), actor(), GEN).unwrap().len(), 2);
}

/// ALLOW and DENY (nv-stx5's C2 and C5, the real `ScopeGate`): on a store whose transactions run the real gate, the
/// root's get and list pass it (the owner check's two pinned point gets, the `0x03` get and range read). The range's
/// bounds are built from the scope alone: exactly the scope namespace's `0x03` prefix, which no key of another
/// namespace or tenant starts with. The gate refuses a range read of a family outside the scope's rights
/// (UsageCounterShard `0x61`, point get only; TenantRecord `0x01`, administrative) with `MD_SCOPE_VIOLATION`.
#[test]
fn s419_t1b_the_list_range_is_the_scope_namespaces_own_prefix_under_the_real_gate() {
    let src = populated();
    let mem = Mem::gated();
    for (k, v) in src.snapshot() {
        mem.insert_value(k, v);
    }
    assert_eq!(
        get_as(&mem, actor(), GEN, 0x30).unwrap().bucket,
        bucket(0x30)
    );
    assert_eq!(list_as(&mem, actor(), GEN).unwrap().len(), 2);
    let s = scope_of(actor());
    let b = ScopedRange::<BucketRecord>::family().bounds(&s).unwrap();
    let own = BucketRecordKey {
        bucket: bucket(0x30),
    }
    .encode(&s)
    .unwrap();
    // the prefix is the scope's key of a bucket less its 16-byte bucket ID; the end is its successor
    assert_eq!(b.start, own[..own.len() - 16].to_vec());
    assert_eq!(b.end, nv_stx_metadata::key::strinc(&b.start).unwrap());
    let foreign = |t: u8, ns: u8| {
        let s = MetadataScope::for_test_limits_admin(
            TenantId::from_bytes([t; 16]).unwrap(),
            Some(NamespaceId::from_bytes([ns; 16]).unwrap()),
            commit(0x70),
            Deadline::after(Instant::now(), Duration::from_secs(5)),
            Some(actor()),
        );
        BucketRecordKey {
            bucket: bucket(0x30),
        }
        .encode(&s)
        .unwrap()
    };
    let gate = nv_stx_metadata::scope_gate::ScopeGate::new(&s).unwrap();
    for k in [foreign(1, NS_OTHER), foreign(9, NS)] {
        assert!(
            !k.starts_with(&b.start),
            "another namespace's key is outside the range"
        );
        assert!(k < b.start || k >= b.end);
        // (C5 (a)) the gate itself refuses a range that leaves the scope namespace's 0x03 prefix
        let p = k[..k.len() - 16].to_vec();
        let foreign_range = nv_stx_metadata::key::KeyRange {
            end: nv_stx_metadata::key::strinc(&p).unwrap(),
            start: p,
        };
        assert_eq!(
            code(gate.scan_range::<BucketRecord>(&foreign_range)),
            md::MD_SCOPE_VIOLATION,
            "another namespace's range"
        );
    }
    gate.scan_range::<BucketRecord>(&b).unwrap();
    assert_eq!(
        code(gate.scan_range::<UsageCounterShard>(&b)),
        md::MD_SCOPE_VIOLATION,
        "0x61 is point get only"
    );
    assert_eq!(
        code(gate.scan_range::<nv_stx_metadata::records::tenant_record::TenantRecord>(&b)),
        md::MD_SCOPE_VIOLATION,
        "no administrative range read"
    );
}

/// Creates `n` buckets in [`NS`], each with its own ID, name and commit.
fn with_buckets(mem: &Mem, n: u16) {
    let s = scope(NS, OWNER, Some(OP_CREATE_BUCKET));
    for i in 0..n {
        let [hi, lo] = i.to_be_bytes();
        let id = [0xB0, hi, lo, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1];
        let name = format!("bucket-{i:04}");
        let mut req = create(&s, 0x30, name.as_bytes(), 0x50);
        req.bucket = BucketId::from_bytes(id).unwrap();
        req.commit_id = nv_stx_types::id::CommitId::from_bytes([
            0xC0, hi, lo, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
        ])
        .unwrap();
        block_on(create_bucket(mem, &req)).unwrap();
    }
}

/// ALLOW and DENY (C6, SEAM-20 INV-ERR-01): a namespace of exactly [`BUCKETS_LIST_MAX`] buckets is listed whole; one
/// more refuses the whole list with `MD_BOUND_EXCEEDED`, never a truncated page and never a continuation.
#[test]
fn s419_t1b_the_list_is_whole_up_to_the_bound_and_refused_past_it() {
    assert_eq!(BUCKETS_LIST_MAX, 256);
    let mem = owned();
    with_buckets(&mem, 256);
    let l = list_as(&mem, actor(), GEN).unwrap();
    assert_eq!(l.len(), BUCKETS_LIST_MAX);
    let mut ids: Vec<BucketId> = l.iter().map(|b| b.bucket).collect();
    ids.dedup();
    assert_eq!(ids.len(), BUCKETS_LIST_MAX);
    let s = scope(NS, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&s, 0x30, b"one-more", 0x51))).unwrap();
    assert_eq!(code(list_as(&mem, actor(), GEN)), md::MD_BOUND_EXCEEDED);
    // the get of one bucket is not bounded by the list's bound
    assert_eq!(
        get_as(&mem, actor(), GEN, 0x30).unwrap().record.name,
        b"one-more"
    );
}

/// DENY (SEAM-03 INV-MD-02, nv-stx5's C2): a session generation of 0, a tenant target's scope, a scope naming another
/// actor and another purpose's scope are refused before any transaction begins, on the get and the list.
#[test]
fn s419_t1b_deny_a_scope_or_generation_outside_the_rule_before_any_transaction() {
    let mem = populated();
    let begins = mem.begins();
    assert_eq!(
        code(get_as(&mem, actor(), 0, 0x30)),
        err::ERR_MALFORMED_MESSAGE
    );
    assert_eq!(code(list_as(&mem, actor(), 0)), err::ERR_MALFORMED_MESSAGE);
    let tenant_target = scope_as(None, 0x70, actor());
    let installation = MetadataScope::for_test_installation_admin(
        TenantId::from_bytes([1; 16]).unwrap(),
        commit(0x70),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(),
    );
    for (s, what) in [
        (tenant_target, "a tenant target"),
        (scope_of(other()), "another actor's scope"),
        (installation, "another purpose"),
    ] {
        let r = block_on(read_bucket(
            &mem,
            &s,
            &reader(actor(), GEN, ACTION_NAMESPACE_BUCKETS_GET),
            bucket(0x30),
        ));
        assert_eq!(code(r), md::MD_SCOPE_VIOLATION, "{what}");
        let r = block_on(list_buckets(
            &mem,
            &s,
            &reader(actor(), GEN, ACTION_NAMESPACE_BUCKETS_LIST),
        ));
        assert_eq!(code(r), md::MD_SCOPE_VIOLATION, "{what}");
    }
    assert_eq!(mem.begins(), begins);
}
