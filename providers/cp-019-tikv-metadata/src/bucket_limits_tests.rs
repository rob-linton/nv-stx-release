//! SEAM-21 slice 1 unit half: GetBucketLimits / PutBucketLimits over the TEST-ONLY in-memory `MetadataAuthority` of
//! `bucket_admin::tests` (never integration evidence, INV-MD-46), CP-019's own commit rules and value reader.
//!
//! - PRESERVE: a new bucket reads generation 0 and no configured terms; with a test registry a write lands at
//!   generation 1, reads back, advances to 2 on the next write, and an unset-everything write keeps an empty document;
//! - DENY: the production registry refuses every write but a `logical_total_bytes` one (slice 2)
//!   `ADM_DIMENSION_UNSUPPORTED` before any transaction; a stale or
//!   future generation is `ERR_REVISION_CONFLICT` with nothing written; an empty change is `ADM_LIMIT_ENCODING_INVALID`
//!   and a guarantee `ERR_UNSUPPORTED`, both before any transaction;
//! - tenancy DENY: another namespace's bucket of the same ID and an absent bucket are `ERR_CONCEALED_NOT_FOUND` for
//!   both, the owner's document untouched; a scope of another operation or purpose is `MD_SCOPE_VIOLATION`;
//! - stored-state DENY: a tag-0 ceiling (planted below the writer) is `MD_VALUE_MALFORMED`, never a default; a
//!   dimension this binary does not know is `ADM_DIMENSION_UNKNOWN`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::bucket_admin::create_bucket;
use crate::bucket_admin::tests::{A, B, Mem, OWNER, block_on, bucket, code, commit, create, scope};
use nv_stx_errors::md;
use nv_stx_metadata::authority::{OP_CREATE_BUCKET, Record, RecordKey};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::quota::COVERAGE_SINCE_CREATE;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};

fn rate(max: u64) -> LimitTerms {
    LimitTerms {
        ceiling: LimitValue::Max(max),
        guaranteed: 0,
        burst: BurstPolicy::None,
    }
}

fn set(d: DimensionCode, t: LimitTerms) -> LimitsPatch {
    LimitsPatch {
        set: vec![(d, t)],
        unset: vec![],
    }
}

fn test_registry() -> DimensionRegistry {
    DimensionRegistry::enforcing(&[
        DimensionCode::REQUEST_RATE,
        DimensionCode::LOGICAL_TOTAL_BYTES,
    ])
}

/// A bucket `b` of namespace `ns`, owned by OWNER.
fn new_bucket(mem: &Mem, ns: u8, b: u8, name: &[u8], c: u8) {
    let s = scope(ns, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(mem, &create(&s, b, name, c))).unwrap();
}

fn read(mem: &Mem, ns: u8, b: u8) -> Result<BucketLimits, MdError> {
    let s = scope(ns, OWNER, Some(OP_GET_BUCKET_LIMITS));
    block_on(read_bucket_limits(
        mem,
        &ReadBucketLimitsRequest {
            scope: &s,
            bucket: bucket(b),
        },
    ))
}

fn put(
    mem: &Mem,
    ns: u8,
    b: u8,
    expected: u64,
    patch: &LimitsPatch,
    registry: &DimensionRegistry,
    c: u8,
) -> Result<LimitsWritten, MdError> {
    let s = scope(ns, OWNER, Some(OP_PUT_BUCKET_LIMITS));
    block_on(put_bucket_limits(
        mem,
        &PutBucketLimitsRequest {
            scope: &s,
            bucket: bucket(b),
            expected_generation: expected,
            patch,
            registry,
            commit_id: commit(c),
        },
    ))
}

/// A stored limits value for bucket `b` of namespace `ns` whose body is `body` as is (below the writer's check).
fn plant(mem: &Mem, ns: u8, b: u8, body: &[u8]) {
    let s = scope(ns, OWNER, None);
    let key = BucketLimitsKey { bucket: bucket(b) }.encode(&s).unwrap();
    let header = ValueHeader {
        domain: <BucketLimitsDocument as Record>::DOMAIN,
        family: <BucketLimitsDocument as Record>::FAMILY,
        protection: ValueProtection::None,
        schema_id: <BucketLimitsDocument as Record>::SCHEMA_ID,
        schema_version: <BucketLimitsDocument as Record>::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *s.tenant_id().unwrap().as_bytes(),
        owner_namespace: *s.namespace_id().unwrap().as_bytes(),
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    mem.insert_value(key, encode_value(&kh, &header, body).unwrap());
}

/// The protobuf body of one document of bucket `b` at generation 1 with one entry (hand-encoded, so it can break the
/// body's rules).
fn raw_doc(b: u8, dimension: u8, ceiling: &[u8]) -> Vec<u8> {
    let mut entry = vec![0x08, dimension, 0x12, u8::try_from(ceiling.len()).unwrap()];
    entry.extend_from_slice(ceiling);
    entry.extend_from_slice(&[0x22, 0x01, 0x01]); // burst: None
    let mut out = vec![0x0A, 0x10];
    out.extend_from_slice(&[b; 16]);
    out.extend_from_slice(&[0x10, 0x01, 0x1A, u8::try_from(entry.len()).unwrap()]);
    out.extend_from_slice(&entry);
    out
}

#[test]
fn a_new_bucket_reads_generation_zero_and_its_defaults() {
    let mem = Mem::default();
    new_bucket(&mem, A, 0x61, b"photos", 1);
    let got = read(&mem, A, 0x61).unwrap();
    assert_eq!(got.generation, 0);
    assert!(got.configured.is_empty());
    // the defaults the view renders for an absent dimension (SEAM-21 §3.5): object_count is opt-in
    let ltb = DimensionCode::LOGICAL_TOTAL_BYTES.row().unwrap();
    assert_eq!(
        ltb.default_terms().ceiling,
        LimitValue::UnlimitedWithinParent
    );
    let oc = DimensionCode::OBJECT_COUNT.row().unwrap();
    assert_eq!(oc.default_terms().ceiling, LimitValue::Disabled);
}

/// SEAM-21 slice 2: the production registry enforces `logical_total_bytes` only. DENY: every other dimension is
/// refused before any transaction (slice 1 refused every dimension). ALLOW: a `logical_total_bytes` ceiling is written.
#[test]
fn the_production_registry_refuses_every_write_before_any_transaction() {
    let mem = Mem::default();
    new_bucket(&mem, A, 0x61, b"photos", 1);
    let before = (mem.snapshot(), mem.begins());
    for d in [DimensionCode::REQUEST_RATE, DimensionCode::OBJECT_COUNT] {
        assert_eq!(
            code(put(
                &mem,
                A,
                0x61,
                0,
                &set(d, rate(5)),
                &DimensionRegistry::production(),
                2
            )),
            adm::ADM_DIMENSION_UNSUPPORTED
        );
    }
    let unset = LimitsPatch {
        set: vec![],
        unset: vec![DimensionCode::REQUEST_RATE],
    };
    assert_eq!(
        code(put(
            &mem,
            A,
            0x61,
            0,
            &unset,
            &DimensionRegistry::production(),
            2
        )),
        adm::ADM_DIMENSION_UNSUPPORTED
    );
    assert_eq!((mem.snapshot(), mem.begins()), before);
    let w = put(
        &mem,
        A,
        0x61,
        0,
        &set(DimensionCode::LOGICAL_TOTAL_BYTES, rate(1 << 30)),
        &DimensionRegistry::production(),
        2,
    )
    .unwrap();
    assert_eq!(w.generation, 1);
    let got = read(&mem, A, 0x61).unwrap();
    assert_eq!(
        got.configured
            .get(&DimensionCode::LOGICAL_TOTAL_BYTES)
            .map(|t| t.ceiling),
        Some(LimitValue::Max(1 << 30))
    );
}

#[test]
fn a_write_round_trips_and_advances_the_generation() {
    let mem = Mem::default();
    new_bucket(&mem, A, 0x61, b"photos", 1);
    let reg = test_registry();
    let w = put(
        &mem,
        A,
        0x61,
        0,
        &set(DimensionCode::REQUEST_RATE, rate(100)),
        &reg,
        2,
    )
    .unwrap();
    assert_eq!(w.generation, 1);
    let got = read(&mem, A, 0x61).unwrap();
    assert_eq!(got.generation, 1);
    assert_eq!(
        got.configured,
        BTreeMap::from([(DimensionCode::REQUEST_RATE, rate(100))])
    );
    // the next write names generation 1 and lands at 2, keeping the first dimension
    let w = put(
        &mem,
        A,
        0x61,
        1,
        &set(DimensionCode::LOGICAL_TOTAL_BYTES, rate(1 << 40)),
        &reg,
        3,
    )
    .unwrap();
    assert_eq!(w.generation, 2);
    assert_eq!(read(&mem, A, 0x61).unwrap().configured.len(), 2);
    // unsetting everything keeps an empty document at 3, so a generation is never reused
    let both = LimitsPatch {
        set: vec![],
        unset: vec![
            DimensionCode::REQUEST_RATE,
            DimensionCode::LOGICAL_TOTAL_BYTES,
        ],
    };
    assert_eq!(put(&mem, A, 0x61, 2, &both, &reg, 4).unwrap().generation, 3);
    let got = read(&mem, A, 0x61).unwrap();
    assert_eq!((got.generation, got.configured.len()), (3, 0));
}

#[test]
fn a_stale_or_future_generation_is_a_revision_conflict_with_nothing_written() {
    let mem = Mem::default();
    new_bucket(&mem, A, 0x61, b"photos", 1);
    let reg = test_registry();
    let p = set(DimensionCode::REQUEST_RATE, rate(100));
    // no document yet: only 0 matches
    assert_eq!(
        code(put(&mem, A, 0x61, 1, &p, &reg, 2)),
        err::ERR_REVISION_CONFLICT
    );
    put(&mem, A, 0x61, 0, &p, &reg, 3).unwrap();
    let before = mem.snapshot();
    for stale in [0, 2, u64::MAX] {
        assert_eq!(
            code(put(&mem, A, 0x61, stale, &p, &reg, 4)),
            err::ERR_REVISION_CONFLICT,
            "{stale}"
        );
    }
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn a_malformed_change_is_refused_before_any_transaction() {
    let mem = Mem::default();
    new_bucket(&mem, A, 0x61, b"photos", 1);
    let reg = test_registry();
    let begins = mem.begins();
    let empty = LimitsPatch {
        set: vec![],
        unset: vec![],
    };
    assert_eq!(
        code(put(&mem, A, 0x61, 0, &empty, &reg, 2)),
        adm::ADM_LIMIT_ENCODING_INVALID
    );
    let twice = LimitsPatch {
        set: vec![(DimensionCode::REQUEST_RATE, rate(1))],
        unset: vec![DimensionCode::REQUEST_RATE],
    };
    assert_eq!(
        code(put(&mem, A, 0x61, 0, &twice, &reg, 2)),
        adm::ADM_LIMIT_ENCODING_INVALID
    );
    let mut guaranteed = rate(10);
    guaranteed.guaranteed = 1;
    assert_eq!(
        code(put(
            &mem,
            A,
            0x61,
            0,
            &set(DimensionCode::REQUEST_RATE, guaranteed),
            &reg,
            2
        )),
        err::ERR_UNSUPPORTED
    );
    assert_eq!(mem.begins(), begins);
}

#[test]
fn another_namespaces_bucket_and_an_absent_one_are_concealed() {
    let mem = Mem::default();
    // the same bucket ID in A (the owner's) and nothing in B; another ID nowhere
    new_bucket(&mem, A, 0x61, b"photos", 1);
    let reg = test_registry();
    let p = set(DimensionCode::REQUEST_RATE, rate(100));
    put(&mem, A, 0x61, 0, &p, &reg, 2).unwrap();
    let before = mem.snapshot();
    for (ns, b) in [(B, 0x61), (A, 0x62)] {
        assert_eq!(code(read(&mem, ns, b)), err::ERR_CONCEALED_NOT_FOUND);
        assert_eq!(
            code(put(&mem, ns, b, 0, &p, &reg, 3)),
            err::ERR_CONCEALED_NOT_FOUND
        );
        assert_eq!(
            code(put(&mem, ns, b, 1, &p, &reg, 3)),
            err::ERR_CONCEALED_NOT_FOUND
        );
    }
    assert_eq!(mem.snapshot(), before);
    // PRESERVE pair: the owner's document is untouched
    assert_eq!(read(&mem, A, 0x61).unwrap().generation, 1);
}

#[test]
fn a_scope_of_another_operation_or_purpose_opens_nothing() {
    let mem = Mem::default();
    new_bucket(&mem, A, 0x61, b"photos", 1);
    let reg = test_registry();
    let p = set(DimensionCode::REQUEST_RATE, rate(100));
    let begins = mem.begins();
    for op in [None, Some(OP_PUT_BUCKET_LIMITS), Some(OP_CREATE_BUCKET)] {
        let s = scope(A, OWNER, op);
        let r = block_on(read_bucket_limits(
            &mem,
            &ReadBucketLimitsRequest {
                scope: &s,
                bucket: bucket(0x61),
            },
        ));
        assert_eq!(code(r), md::MD_SCOPE_VIOLATION);
    }
    for op in [None, Some(OP_GET_BUCKET_LIMITS), Some(OP_CREATE_BUCKET)] {
        let s = scope(A, OWNER, op);
        let r = block_on(put_bucket_limits(
            &mem,
            &PutBucketLimitsRequest {
                scope: &s,
                bucket: bucket(0x61),
                expected_generation: 0,
                patch: &p,
                registry: &reg,
                commit_id: commit(2),
            },
        ));
        assert_eq!(code(r), md::MD_SCOPE_VIOLATION);
    }
    assert_eq!(mem.begins(), begins);
}

#[test]
fn a_stored_document_this_binary_cannot_read_is_refused_never_defaulted() {
    let mem = Mem::default();
    new_bucket(&mem, A, 0x61, b"photos", 1);
    let reg = test_registry();
    let p = set(DimensionCode::REQUEST_RATE, rate(100));
    // SEAM-21 INV-ADM-16: a tag-0 ceiling is malformed state for the reader and the writer alike
    plant(&mem, A, 0x61, &raw_doc(0x61, 0x10, &[0]));
    assert_eq!(code(read(&mem, A, 0x61)), md::MD_VALUE_MALFORMED);
    assert_eq!(
        code(put(&mem, A, 0x61, 1, &p, &reg, 2)),
        md::MD_VALUE_MALFORMED
    );
    // PRESERVE pair: the same hand-encoded document with tag 2 reads
    plant(&mem, A, 0x61, &raw_doc(0x61, 0x10, &[2]));
    assert_eq!(
        read(&mem, A, 0x61).unwrap().configured[&DimensionCode::REQUEST_RATE].ceiling,
        LimitValue::UnlimitedWithinParent
    );
    // a well-formed entry of a dimension this binary has no row for (0x7F)
    plant(&mem, A, 0x61, &raw_doc(0x61, 0x7F, &[1]));
    assert_eq!(code(read(&mem, A, 0x61)), adm::ADM_DIMENSION_UNKNOWN);
    assert_eq!(
        code(put(&mem, A, 0x61, 1, &p, &reg, 2)),
        adm::ADM_DIMENSION_UNKNOWN
    );
}

/// (S4.19 PR-A) Stores shard `shard` of bucket `b`'s `logical_total_bytes` counter in namespace [`A`] as object-io
/// writes it (below the fold).
fn plant_shard(mem: &Mem, b: u8, shard: u16, committed: i64, coverage: u32) {
    let s = scope(A, OWNER, None);
    let key = UsageCounterShardKey {
        bucket: bucket(b),
        dimension: DimensionCode::LOGICAL_TOTAL_BYTES.0,
        shard,
    }
    .encode(&s)
    .unwrap();
    let body = UsageCounterShard {
        scope_kind: SCOPE_KIND_BUCKET,
        scope_id: bucket(b).as_bytes().to_vec(),
        dimension: u32::from(DimensionCode::LOGICAL_TOTAL_BYTES.0),
        shard: u32::from(shard),
        committed,
        coverage,
        ..UsageCounterShard::default()
    };
    let mut bytes = Vec::new();
    body.encode_body(&mut bytes).unwrap();
    let header = ValueHeader {
        domain: <UsageCounterShard as Record>::DOMAIN,
        family: <UsageCounterShard as Record>::FAMILY,
        protection: ValueProtection::None,
        schema_id: <UsageCounterShard as Record>::SCHEMA_ID,
        schema_version: <UsageCounterShard as Record>::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *s.tenant_id().unwrap().as_bytes(),
        owner_namespace: *s.namespace_id().unwrap().as_bytes(),
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    mem.insert_value(key, encode_value(&kh, &header, &bytes).unwrap());
}

/// (S4.19 PR-A) Bucket `b`'s shard `shard` in namespace [`A`], as (committed, coverage, sealed).
fn shard_of(mem: &Mem, b: u8, shard: u16) -> Option<(i64, u32, bool)> {
    let s = scope(A, OWNER, None);
    mem.get::<UsageCounterShard>(
        &s,
        &UsageCounterShardKey {
            bucket: bucket(b),
            dimension: DimensionCode::LOGICAL_TOTAL_BYTES.0,
            shard,
        },
    )
    .map(|v| (v.record.committed, v.record.coverage, v.record.sealed))
}

fn limit(v: LimitValue) -> LimitsPatch {
    set(
        DimensionCode::LOGICAL_TOTAL_BYTES,
        LimitTerms {
            ceiling: v,
            guaranteed: 0,
            burst: BurstPolicy::None,
        },
    )
}

/// S4.19 PR-A, coverage: ALLOW a bucket created while metering is on carries shard 0 with coverage SINCE_CREATE and
/// nothing counted; DENY a bucket created with metering off gets no usage row at all (uncounted, and no write).
#[test]
fn s419a_a_metered_create_records_coverage_and_an_unmetered_one_writes_no_usage_row() {
    let mem = Mem::default();
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let mut r = create(&s, 0x64, b"metered-on", 0x47);
    r.metered = true;
    block_on(create_bucket(&mem, &r)).unwrap();
    assert_eq!(
        shard_of(&mem, 0x64, 0),
        Some((0, COVERAGE_SINCE_CREATE, false))
    );
    new_bucket(&mem, A, 0x65, b"metered-off", 0x48);
    assert_eq!(shard_of(&mem, 0x65, 0), None);
}

/// S4.19 PR-A, the fold (XO ruling; SEAM-21 owner nv-stx8's condition (b)): the write that makes a metered bucket
/// limited moves every shard's usage into shard 0 and seals shards 1..7 (present or not), so the limited path, which
/// reads shard 0 only, holds the bucket's whole usage and no shard 1..7 holds any (ALLOW: the total is unchanged and
/// coverage kept; a second limited write changes nothing). Back to unlimited, the seals go (metered writes count on
/// those shards again); `Disabled` also drops shard 0's coverage (nothing counts the bucket any more). A negative sum
/// is folded to 0, never refused (H1): [`s419a_h1_d_a_fold_over_a_negative_sum_sets_the_limit_at_zero_uncounted`].
#[test]
fn s419a_a_limit_folds_the_shards_into_shard_zero_and_seals_the_rest() {
    let mem = Mem::default();
    let reg = DimensionRegistry::production();
    new_bucket(&mem, A, 0x62, b"metered", 0x40);
    plant_shard(&mem, 0x62, 0, 7, COVERAGE_SINCE_CREATE);
    plant_shard(&mem, 0x62, 3, 50, COVERAGE_UNKNOWN);
    plant_shard(&mem, 0x62, 5, -10, COVERAGE_UNKNOWN);
    put(&mem, A, 0x62, 0, &limit(LimitValue::Max(1000)), &reg, 0x41).unwrap();
    assert_eq!(
        shard_of(&mem, 0x62, 0),
        Some((47, COVERAGE_SINCE_CREATE, false))
    );
    for s in 1..METERED_SHARDS {
        assert_eq!(
            shard_of(&mem, 0x62, s),
            Some((0, COVERAGE_UNKNOWN, true)),
            "shard {s}"
        );
    }
    // a second limited write: nothing moves
    put(&mem, A, 0x62, 1, &limit(LimitValue::Max(2000)), &reg, 0x42).unwrap();
    assert_eq!(
        shard_of(&mem, 0x62, 0),
        Some((47, COVERAGE_SINCE_CREATE, false))
    );
    // back to unlimited: the seals are gone, the total and coverage stay
    put(
        &mem,
        A,
        0x62,
        2,
        &limit(LimitValue::UnlimitedWithinParent),
        &reg,
        0x43,
    )
    .unwrap();
    assert_eq!(
        shard_of(&mem, 0x62, 0),
        Some((47, COVERAGE_SINCE_CREATE, false))
    );
    for s in 1..METERED_SHARDS {
        assert_eq!(shard_of(&mem, 0x62, s), None, "shard {s}");
    }
    // Disabled: nothing counts the bucket any more, so its coverage is dropped
    put(&mem, A, 0x62, 3, &limit(LimitValue::Disabled), &reg, 0x44).unwrap();
    assert_eq!(shard_of(&mem, 0x62, 0), Some((47, COVERAGE_UNKNOWN, false)));
}

/// S4.19 metering-on follow-up (C1/C2): the limits write that makes a bucket limited folds its unfolded UsageDelta rows
/// into shard 0 with the shards, in the same transaction, and deletes them: the limited path then starts from a shard 0
/// holding the whole usage (7 + 50 - 10 + 60 + 30 = 137). PRESERVE: an unlimited write leaves the rows where they are
/// (still counted by every reader); DENY (isolation): another namespace's rows of the same bucket ID stay.
#[test]
fn s419_a_limit_folds_the_buckets_deltas_into_shard_zero() {
    use crate::bucket_admin::tests::{deltas_in, plant_delta};
    let mem = Mem::default();
    let reg = DimensionRegistry::production();
    new_bucket(&mem, A, 0x62, b"metered", 0x40);
    plant_shard(&mem, 0x62, 0, 7, COVERAGE_SINCE_CREATE);
    plant_shard(&mem, 0x62, 3, 50, COVERAGE_UNKNOWN);
    plant_shard(&mem, 0x62, 5, -10, COVERAGE_UNKNOWN);
    plant_delta(&mem, A, 0x62, 0x71, 60);
    plant_delta(&mem, A, 0x62, 0x72, 30);
    plant_delta(&mem, B, 0x62, 0x73, 5);
    put(
        &mem,
        A,
        0x62,
        0,
        &limit(LimitValue::UnlimitedWithinParent),
        &reg,
        0x41,
    )
    .unwrap();
    assert_eq!(
        deltas_in(&mem, A, 0x62),
        vec![60, 30],
        "unlimited: the rows stay"
    );
    put(&mem, A, 0x62, 1, &limit(LimitValue::Max(1000)), &reg, 0x42).unwrap();
    assert_eq!(
        shard_of(&mem, 0x62, 0),
        Some((137, COVERAGE_SINCE_CREATE, false))
    );
    assert_eq!(
        deltas_in(&mem, A, 0x62),
        Vec::<i64>::new(),
        "folded and deleted"
    );
    assert_eq!(
        deltas_in(&mem, B, 0x62),
        vec![5],
        "another namespace's row stays"
    );
}

/// The §3.5 `schema_version` of the value stored at bucket `b`'s shard `shard` in namespace [`A`].
fn stored_version(mem: &Mem, b: u8, shard: u16) -> u16 {
    let key = UsageCounterShardKey {
        bucket: bucket(b),
        dimension: DimensionCode::LOGICAL_TOTAL_BYTES.0,
        shard,
    }
    .encode(&scope(A, OWNER, None))
    .unwrap();
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = mem.snapshot().get(&key).cloned().unwrap();
    nv_stx_metadata::value::decode_value(&kh, &bytes, &[])
        .unwrap()
        .header
        .schema_version
}

/// S4.19 PR-A, H1 scenario (D): a bucket whose stored shards sum below zero (a legacy or corrupt counter) is still
/// limited by a limits write, never refused: the fold writes shard 0 = 0 with coverage dropped (uncounted, never
/// negative) and seals the rest. Before H1 this write failed `MD_VALUE_MALFORMED` and the limit could not be set.
/// MED-3 pair: the folded shard 0 (coverage 0, committed 0) is stored as `schema_version` 1, a sealed shard as 2.
#[test]
fn s419a_h1_d_a_fold_over_a_negative_sum_sets_the_limit_at_zero_uncounted() {
    let mem = Mem::default();
    let reg = DimensionRegistry::production();
    new_bucket(&mem, A, 0x63, b"negative", 0x45);
    plant_shard(&mem, 0x63, 0, 5, COVERAGE_SINCE_CREATE);
    plant_shard(&mem, 0x63, 2, -9, COVERAGE_UNKNOWN);
    put(&mem, A, 0x63, 0, &limit(LimitValue::Max(10)), &reg, 0x46).unwrap();
    assert_eq!(
        read(&mem, A, 0x63).unwrap().generation,
        1,
        "the limit is set"
    );
    assert_eq!(
        shard_of(&mem, 0x63, 0),
        Some((0, COVERAGE_UNKNOWN, false)),
        "Σ folds to 0, coverage dropped"
    );
    for s in 1..METERED_SHARDS {
        assert_eq!(
            shard_of(&mem, 0x63, s),
            Some((0, COVERAGE_UNKNOWN, true)),
            "shard {s}"
        );
    }
    assert_eq!(stored_version(&mem, 0x63, 0), 1);
    assert_eq!(stored_version(&mem, 0x63, 2), 2);
    // a negative shard 0 alone (nothing on another shard to move) folds to 0 too
    new_bucket(&mem, A, 0x66, b"negative-zero", 0x49);
    plant_shard(&mem, 0x66, 0, -4, COVERAGE_SINCE_CREATE);
    put(&mem, A, 0x66, 0, &limit(LimitValue::Max(10)), &reg, 0x4A).unwrap();
    assert_eq!(shard_of(&mem, 0x66, 0), Some((0, COVERAGE_UNKNOWN, false)));
}

/// S4.19 PR-A, SEAM-21 owner nv-stx8's amended (3) (e) ALLOW, with (a): a bucket as object-io leaves it after a metered
/// DELETE of bytes that were never counted (sum 0 over a positive and a negative shard, shard 0's coverage dropped)
/// still takes a limits PUT: the limit is set, the fold writes shard 0 = 0 and seals the rest, and coverage stays
/// partial. Back to unlimited, coverage is still partial: no limits write brings SINCE_CREATE back (one way).
#[test]
fn s419a_e_a_limit_put_after_a_clamped_delete_sets_the_limit_and_coverage_stays_partial() {
    let mem = Mem::default();
    let reg = DimensionRegistry::production();
    new_bucket(&mem, A, 0x67, b"clamped", 0x4B);
    plant_shard(&mem, 0x67, 0, 0, COVERAGE_UNKNOWN);
    plant_shard(&mem, 0x67, 2, 10, COVERAGE_UNKNOWN);
    plant_shard(&mem, 0x67, 4, -10, COVERAGE_UNKNOWN);
    put(&mem, A, 0x67, 0, &limit(LimitValue::Max(100)), &reg, 0x4C).unwrap();
    let got = read(&mem, A, 0x67).unwrap();
    assert_eq!(got.generation, 1, "the limit is set");
    assert_eq!(
        got.configured[&DimensionCode::LOGICAL_TOTAL_BYTES].ceiling,
        LimitValue::Max(100)
    );
    assert_eq!(shard_of(&mem, 0x67, 0), Some((0, COVERAGE_UNKNOWN, false)));
    for s in 1..METERED_SHARDS {
        assert_eq!(
            shard_of(&mem, 0x67, s),
            Some((0, COVERAGE_UNKNOWN, true)),
            "shard {s}"
        );
    }
    put(
        &mem,
        A,
        0x67,
        1,
        &limit(LimitValue::UnlimitedWithinParent),
        &reg,
        0x4D,
    )
    .unwrap();
    assert_eq!(shard_of(&mem, 0x67, 0), Some((0, COVERAGE_UNKNOWN, false)));
}

/// Bucket `b`'s policy generation in namespace [`A`] as (BucketRecord, each of its S stripes; `None` for an absent one).
fn policy_generations(mem: &Mem, b: u8) -> (u64, Vec<Option<u64>>) {
    let s = scope(A, OWNER, None);
    let record = mem
        .get::<BucketRecord>(&s, &BucketRecordKey { bucket: bucket(b) })
        .unwrap()
        .record
        .bucket_policy_generation;
    let stripes = (0..STRIPES)
        .map(|stripe| {
            mem.get::<PolicyStripe>(
                &s,
                &PolicyStripeKey {
                    scope: StripeScope::Bucket(bucket(b)),
                    stripe,
                },
            )
            .map(|v| v.record.policy_generation)
        })
        .collect();
    (record, stripes)
}

/// pfdel lever (XO GO, 20 November 2026): the stripe fence an object DELETE's lock-free read of an absent shard 0
/// relies on. ALLOW: every limits write (making the bucket limited, and changing another dimension) advances the
/// BucketRecord's policy generation and every one of its S stripes to that one value, so a DELETE whose snapshot
/// predates it conflicts on its stripe. DENY: a refused write (a stale generation) advances nothing.
#[test]
fn a_limits_write_advances_the_policy_generation_on_the_record_and_every_stripe() {
    let mem = Mem::default();
    new_bucket(&mem, A, 0x68, b"fenced", 1);
    let reg = test_registry();
    let (g0, stripes) = policy_generations(&mem, 0x68);
    assert!(
        stripes.iter().all(|s| *s == Some(g0)),
        "harness: created at one generation"
    );
    put(&mem, A, 0x68, 0, &limit(LimitValue::Max(1 << 30)), &reg, 2).unwrap();
    let (g1, stripes) = policy_generations(&mem, 0x68);
    assert_eq!(g1, g0 + 1);
    assert!(stripes.iter().all(|s| *s == Some(g1)), "{stripes:?}");
    put(
        &mem,
        A,
        0x68,
        1,
        &set(DimensionCode::REQUEST_RATE, rate(100)),
        &reg,
        3,
    )
    .unwrap();
    assert_eq!(policy_generations(&mem, 0x68).0, g0 + 2);
    // DENY: a stale generation is refused and nothing moves
    assert_eq!(
        code(put(
            &mem,
            A,
            0x68,
            1,
            &limit(LimitValue::Max(1 << 31)),
            &reg,
            4
        )),
        err::ERR_REVISION_CONFLICT
    );
    let (g, stripes) = policy_generations(&mem, 0x68);
    assert_eq!(g, g0 + 2);
    assert!(stripes.iter().all(|s| *s == Some(g0 + 2)));
}
