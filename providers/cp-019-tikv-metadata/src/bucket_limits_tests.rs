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
