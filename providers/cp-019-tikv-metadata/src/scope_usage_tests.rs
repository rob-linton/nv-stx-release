//! S4.19 slice (c): the namespace usage read (SEAM-21 owner ruling (B) of 14 November 2026, conditions 2, 3 and 6).

use super::*;
use crate::bucket_admin::create_bucket;
use crate::bucket_admin::tests::{Mem, OWNER, block_on, bucket, code, create, scope};
use crate::scope_limits::tests::{GEN, actor, owned, owner_rows, scope_as};
use nv_stx_errors::auz;
use nv_stx_metadata::authority::{OP_CREATE_BUCKET, Record as _, RecordKey as _};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::cluster_session::PRINCIPAL_ACTIVE;
use nv_stx_metadata::records::tenant_record::TENANT_ACTIVE;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::PrincipalId;

/// The namespace the reads below target (tenant 1, as `bucket_admin::tests::scope` builds it).
const NS: u8 = 2;

fn usage_of(mem: &Mem, who: PrincipalId) -> Result<NamespaceUsage, MdError> {
    block_on(read_namespace_usage(
        mem,
        &scope_as(Some(NS), 0x70, who),
        GEN,
    ))
}

/// Creates bucket `b` in [`NS`] through CP-019's own CreateBucket transaction.
fn with_bucket(mem: &Mem, b: u8, name: &[u8]) {
    let s = scope(NS, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(mem, &create(&s, b, name, 0x50 + b))).unwrap();
}

/// Writes bucket `b`'s `logical_total_bytes` counter as object-io's slice-2 path does (shard 0).
fn with_counter(mem: &Mem, b: u8, committed: i64, reserved: u64) {
    let s = scope(NS, OWNER, None);
    let key = UsageCounterShardKey {
        bucket: bucket(b),
        dimension: DimensionCode::LOGICAL_TOTAL_BYTES.0,
        shard: 0,
    };
    let shard = UsageCounterShard {
        scope_kind: nv_stx_metadata::records::quota::SCOPE_KIND_BUCKET,
        scope_id: bucket(b).as_bytes().to_vec(),
        dimension: u32::from(DimensionCode::LOGICAL_TOTAL_BYTES.0),
        shard: 0,
        allowance: 0,
        committed,
        reserved,
        fence: 0,
        constraint_generation: 0,
        updated_tso_ms: 0,
    };
    // stored as CP-019 stores a namespace row (owned by tenant 1 and [`NS`]), read back through its own decoder
    let key = key.encode(&s).unwrap();
    let mut body = Vec::new();
    shard.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: UsageCounterShard::DOMAIN,
        family: UsageCounterShard::FAMILY,
        protection: ValueProtection::None,
        schema_id: UsageCounterShard::SCHEMA_ID,
        schema_version: UsageCounterShard::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [1; 16],
        owner_namespace: [NS; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<UsageCounterShard>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}

/// ALLOW (condition 6): a namespace with no bucket is provably whole: coverage complete, exact sums of 0.
#[test]
fn s419c_an_empty_namespace_is_complete_with_exact_zero_sums() {
    let mem = owned();
    let u = usage_of(&mem, actor()).unwrap();
    assert_eq!(
        u,
        NamespaceUsage {
            buckets: 0,
            uncounted_buckets: 0,
            committed: 0,
            reserved: 0
        }
    );
    assert!(u.complete());
}

/// DENY-style (conditions 2, 3, 6): a bucket whose limit was set after it held bytes (it has a counter, which only
/// adds to the lower bound), an unlimited bucket (no counter) and a bucket whose counter does not decode are all
/// uncounted: coverage partial, the right uncounted count, and no bucket reported as a 0 in place of its usage.
#[test]
fn s419c_uncounted_buckets_make_the_usage_partial_with_a_lower_bound() {
    let mem = owned();
    with_bucket(&mem, 0x30, b"limited-later");
    with_bucket(&mem, 0x31, b"unlimited");
    with_bucket(&mem, 0x32, b"bad-counter");
    with_counter(&mem, 0x30, 100, 5);
    // a counter row no CP-019 writer would store
    let s = scope(NS, OWNER, None);
    let bad = UsageCounterShardKey {
        bucket: bucket(0x32),
        dimension: DimensionCode::LOGICAL_TOTAL_BYTES.0,
        shard: 0,
    }
    .encode(&s)
    .unwrap();
    mem.insert_value(bad, vec![1, 2, 3]);
    let u = usage_of(&mem, actor()).unwrap();
    assert_eq!(u.buckets, 3);
    assert_eq!(u.uncounted_buckets, 3);
    assert!(!u.complete());
    // the lower bound is the one counter that exists, never a fabricated total
    assert_eq!((u.committed, u.reserved), (100, 5));
}

/// DENY (owner-only reads, as /limits): a principal of the tenant that is not its Active root reads nothing; ALLOW:
/// the root reads (the tests above).
#[test]
fn s419c_a_non_root_principal_is_refused() {
    let other = PrincipalId::from_bytes([0x6B; 16]).unwrap();
    let mem = Mem::default();
    owner_rows(&mem, actor(), TENANT_ACTIVE, other, PRINCIPAL_ACTIVE, GEN);
    with_bucket(&mem, 0x30, b"photos");
    assert_eq!(code(usage_of(&mem, other)), auz::AUZ_DENIED);
}

/// A tenant target's scope reads no namespace's usage, and generation 0 names no session, before anything is read.
#[test]
fn s419c_a_tenant_scope_or_generation_zero_is_refused_before_any_read() {
    let mem = owned();
    let before = mem.begins();
    assert_eq!(
        code(block_on(read_namespace_usage(
            &mem,
            &scope_as(None, 0x70, actor()),
            GEN
        ))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(
        code(block_on(read_namespace_usage(
            &mem,
            &scope_as(Some(NS), 0x70, actor()),
            0
        ))),
        err::ERR_MALFORMED_MESSAGE
    );
    assert_eq!(mem.begins(), before);
}
