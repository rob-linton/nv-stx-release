//! S4.19 slice (c): the namespace usage read (SEAM-21 owner ruling (B) of 14 November 2026, conditions 2, 3 and 6).

use super::*;
use crate::bucket_admin::create_bucket;
use crate::bucket_admin::tests::{Mem, OWNER, block_on, bucket, code, create, scope};
use crate::scope_limits::tests::{GEN, actor, owned, owner_rows, plant_admin, scope_as};
use nv_stx_errors::auz;
use nv_stx_metadata::authority::{
    OP_CREATE_BUCKET, PrincipalKey, Record as _, RecordKey as _, UsageCounterShardKey,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::cluster_session::PRINCIPAL_ACTIVE;
use nv_stx_metadata::records::quota::{COVERAGE_SINCE_CREATE, COVERAGE_UNKNOWN};
use nv_stx_metadata::records::tenant_record::TENANT_ACTIVE;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::{CommitId, PrincipalId};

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
    with_bucket_in(mem, NS, b, name, OWNER, false);
}

/// (S4.19 PR-A) Creates bucket `b` in namespace `ns`, owned by principal `[who; 16]`, through CP-019's own CreateBucket
/// transaction, `metered` as a node with metering on creates it (shard 0 with coverage SINCE_CREATE).
fn with_bucket_in(mem: &Mem, ns: u8, b: u8, name: &[u8], who: u8, metered: bool) {
    let s = scope(ns, who, Some(OP_CREATE_BUCKET));
    let mut r = create(&s, b, name, 0x50 + b);
    r.metered = metered;
    block_on(create_bucket(mem, &r)).unwrap();
}

/// (S4.19 PR-A) Plants principal `[who; 16]`'s Principal `0x04` row homed in the scopes' tenant `[1; 16]`. A principal
/// with no such row (homed in another tenant or the system) is what owners[] conceals.
fn with_principal(mem: &Mem, who: u8) {
    let p = PrincipalId::from_bytes([who; 16]).unwrap();
    let s = scope_as(Some(NS), 0x70, p);
    let record = PrincipalRecord {
        principal_id: p.as_bytes().to_vec(),
        kind: 1,
        home_tenant_id: vec![1; 16],
        state: PRINCIPAL_ACTIVE,
        state_generation: 1,
    };
    let key = PrincipalKey {
        home: s.tenant_id(),
        principal: p,
    };
    plant_admin(mem, key.encode(&s).unwrap(), &record);
}

/// Writes bucket `b`'s `logical_total_bytes` counter as object-io's slice-2 path does (shard 0).
fn with_counter(mem: &Mem, b: u8, committed: i64, reserved: u64) {
    with_shard(mem, NS, b, 0, committed, reserved, COVERAGE_UNKNOWN);
}

/// (S4.19 PR-A) Writes shard `shard` of bucket `b`'s `logical_total_bytes` counter in namespace `ns`.
fn with_shard(mem: &Mem, ns: u8, b: u8, shard: u16, committed: i64, reserved: u64, coverage: u32) {
    let s = scope(ns, OWNER, None);
    let key = UsageCounterShardKey {
        bucket: bucket(b),
        dimension: DimensionCode::LOGICAL_TOTAL_BYTES.0,
        shard,
    };
    let shard = UsageCounterShard {
        scope_kind: nv_stx_metadata::records::quota::SCOPE_KIND_BUCKET,
        scope_id: bucket(b).as_bytes().to_vec(),
        dimension: u32::from(DimensionCode::LOGICAL_TOTAL_BYTES.0),
        shard: u32::from(shard),
        allowance: 0,
        committed,
        reserved,
        fence: 0,
        constraint_generation: 0,
        updated_tso_ms: 0,
        coverage,
        sealed: false,
    };
    // stored as CP-019 stores a namespace row (owned by tenant 1 and `ns`), read back through its own decoder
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
        owner_namespace: [ns; 16],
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
            reserved: 0,
            owners: Vec::new(),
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

/// S4.19 PR-A (SEAM-21 owner nv-stx8's conditions (2)(b), (2)(c), (6); SEAM-17 co-owner nv-stx3's condition):
/// - ALLOW: a bucket's level is the sum of EVERY shard present (shards 0, 3 and 7; one of them negative), and a bucket
///   created while metering was on (coverage SINCE_CREATE) is counted;
/// - DENY (coverage): a bucket created with metering off (coverage unknown) is uncounted, its shards only a lower bound;
/// - owners[]: per owner the sum of its buckets' levels; `counted` is false as soon as one of its buckets is uncounted
///   (DENY) and true when all are (ALLOW); an owner with no Principal row in the caller's tenant (another tenant's or
///   the system's) is never listed (DENY, concealment), its bucket still in the namespace's sums.
#[test]
fn s419a_usage_sums_every_shard_and_lists_owners_with_coverage() {
    let mem = owned();
    with_principal(&mem, 0x16);
    with_principal(&mem, 0x17);
    // owner 0x16: one counted bucket over three shards, one uncounted bucket
    with_bucket_in(&mem, NS, 0x30, b"counted-a", 0x16, true);
    with_shard(&mem, NS, 0x30, 0, 10, 2, COVERAGE_SINCE_CREATE);
    with_shard(&mem, NS, 0x30, 3, 50, 0, COVERAGE_UNKNOWN);
    with_shard(&mem, NS, 0x30, 7, -5, 0, COVERAGE_UNKNOWN);
    with_bucket_in(&mem, NS, 0x31, b"uncounted-a", 0x16, false);
    with_shard(&mem, NS, 0x31, 4, 9, 0, COVERAGE_UNKNOWN);
    // owner 0x17: one counted bucket (its shard 0 is the create's coverage row, untouched)
    with_bucket_in(&mem, NS, 0x32, b"counted-b", 0x17, true);
    with_shard(&mem, NS, 0x32, 2, 20, 0, COVERAGE_UNKNOWN);
    // owner 0x18: no Principal row in this tenant: concealed
    with_bucket_in(&mem, NS, 0x33, b"foreign", 0x18, true);
    with_shard(&mem, NS, 0x33, 1, 1000, 0, COVERAGE_UNKNOWN);
    let u = usage_of(&mem, actor()).unwrap();
    assert_eq!(u.buckets, 4);
    assert_eq!(
        u.uncounted_buckets, 1,
        "only the bucket created with metering off"
    );
    assert_eq!((u.committed, u.reserved), (55 + 9 + 20 + 1000, 2));
    assert!(!u.complete());
    let p = |b: u8| PrincipalId::from_bytes([b; 16]).unwrap();
    assert_eq!(
        u.owners,
        vec![
            OwnerUsage {
                owner: p(0x16),
                buckets: 2,
                committed: 64,
                reserved: 2,
                counted: false,
            },
            OwnerUsage {
                owner: p(0x17),
                buckets: 1,
                committed: 20,
                reserved: 0,
                counted: true,
            },
        ]
    );
    assert!(u.owners.iter().all(|o| o.owner != p(0x18)));
}

/// S4.19 metering-on follow-up (T5, C1): a bucket's usage is its shards plus its unfolded UsageDelta rows, read in the
/// one usage snapshot. ALLOW: a counted bucket whose growth is all deltas (60 + 30) and whose frees landed on a shard
/// (-40) reports 50, counted and complete; its owner row agrees. DENY (isolation): another namespace's deltas of the
/// same bucket ID never reach this namespace's sums; DENY (C1): shards and deltas summing below zero are refused for the
/// bucket (uncounted), never clamped.
#[test]
fn s419_t5_usage_sums_the_shards_and_the_deltas_in_one_snapshot() {
    use crate::bucket_admin::tests::plant_delta;
    let mem = owned();
    with_principal(&mem, 0x16);
    with_bucket_in(&mem, NS, 0x30, b"deltas", 0x16, true);
    with_shard(&mem, NS, 0x30, 3, -40, 0, COVERAGE_UNKNOWN);
    plant_delta(&mem, NS, 0x30, 0x61, 60);
    plant_delta(&mem, NS, 0x30, 0x62, 30);
    plant_delta(&mem, 3, 0x30, 0x63, 999);
    let u = usage_of(&mem, actor()).unwrap();
    assert_eq!((u.buckets, u.uncounted_buckets), (1, 0));
    assert_eq!((u.committed, u.reserved), (50, 0));
    assert!(u.complete());
    assert_eq!(u.owners.len(), 1);
    assert_eq!((u.owners[0].committed, u.owners[0].counted), (50, true));
    // a free past the rows: shards + deltas below zero is corruption, refused for that bucket
    with_shard(&mem, NS, 0x30, 4, -51, 0, COVERAGE_UNKNOWN);
    let u = usage_of(&mem, actor()).unwrap();
    assert_eq!((u.buckets, u.uncounted_buckets), (1, 1));
    assert_eq!(u.committed, 0);
    assert!(!u.complete());
}

/// M32 (SEAM-21 owner ruling, nv-stx8, 21 Nov 2026 (M32, signed UsageDelta), condition (5)). ALLOW: a counted bucket
/// (coverage SINCE_CREATE) whose usage is a folded shard 0 (100), a growth row (+30) and metered decrements as NEGATIVE
/// rows (-60, -20) reports the signed sum 50, counted and complete. DENY: once the COMPLETE sum is below zero (another
/// negative row, -51) the bucket reads uncounted (`counted: false`, the coverage partial), adding nothing to the sums
/// and never a negative or an exact 0; the other bucket stays counted.
#[test]
fn m32_negative_delta_rows_sum_signed_and_a_complete_sum_below_zero_reads_uncounted() {
    use crate::bucket_admin::tests::plant_delta;
    let mem = owned();
    with_principal(&mem, 0x16);
    with_bucket_in(&mem, NS, 0x30, b"signed", 0x16, true);
    with_shard(&mem, NS, 0x30, 0, 100, 0, COVERAGE_SINCE_CREATE);
    plant_delta(&mem, NS, 0x30, 0x61, 30);
    plant_delta(&mem, NS, 0x30, 0x62, -60);
    plant_delta(&mem, NS, 0x30, 0x63, -20);
    with_bucket_in(&mem, NS, 0x31, b"other", 0x16, true);
    plant_delta(&mem, NS, 0x31, 0x64, 7);
    let u = usage_of(&mem, actor()).unwrap();
    assert_eq!((u.buckets, u.uncounted_buckets), (2, 0));
    assert_eq!((u.committed, u.reserved), (57, 0));
    assert!(u.complete());
    plant_delta(&mem, NS, 0x30, 0x65, -51);
    let u = usage_of(&mem, actor()).unwrap();
    assert_eq!((u.buckets, u.uncounted_buckets), (2, 1));
    assert_eq!(u.committed, 7, "the negative bucket adds nothing");
    assert!(!u.complete());
    assert_eq!((u.owners[0].committed, u.owners[0].counted), (7, false));
}

/// M32 review M1 (SEAM-21 owner ruling, nv-stx8, 21 Nov 2026 (M32, signed UsageDelta)): a bucket with more unfolded
/// rows than one read takes reports the shards alone, uncounted. The 4,096 rows read (+1 each, the low keys) are
/// left out because the unread rows (the high keys: -4,096 and -1, metered decrements) make a partial signed sum
/// neither a lower nor an upper bound. Shards 10,000; true Σ 9,999; the old partial figure would be 14,096.
#[test]
fn m32_an_incomplete_delta_read_reports_the_shards_alone_never_the_partial_signed_sum() {
    use crate::bucket_admin::tests::plant_delta_at;
    let mem = owned();
    with_principal(&mem, 0x16);
    with_bucket_in(&mem, NS, 0x30, b"backlog", 0x16, true);
    with_shard(&mem, NS, 0x30, 0, 10_000, 0, COVERAGE_SINCE_CREATE);
    let id = |hi: u8, lo: u8| {
        CommitId::from_bytes([
            hi, lo, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
            0xAA,
        ])
        .unwrap()
    };
    for i in 0u16..4_096 {
        let [hi, lo] = i.to_be_bytes();
        plant_delta_at(&mem, NS, 0x30, id(0x10 + hi, lo), 1);
    }
    plant_delta_at(&mem, NS, 0x30, id(0xF0, 1), -4_096);
    plant_delta_at(&mem, NS, 0x30, id(0xF0, 2), -1);
    let u = usage_of(&mem, actor()).unwrap();
    assert_eq!((u.buckets, u.uncounted_buckets), (1, 1));
    assert_eq!(
        u.committed, 10_000,
        "the shards alone, not 14,096 (shards + the partial rows)"
    );
    assert!(!u.complete());
    assert_eq!(
        (u.owners[0].committed, u.owners[0].counted),
        (10_000, false)
    );
}

/// S4.19 PR-A (nv-stx8 condition (d)): a bucket whose shards sum below zero is corruption: refused for that bucket
/// (uncounted), never clamped to 0 and never subtracted from the namespace's sums. ALLOW: the other bucket is counted.
#[test]
fn s419a_a_negative_shard_sum_is_refused_never_clamped() {
    let mem = owned();
    with_bucket_in(&mem, NS, 0x30, b"bad-sum", OWNER, true);
    with_shard(&mem, NS, 0x30, 0, 5, 0, COVERAGE_SINCE_CREATE);
    with_shard(&mem, NS, 0x30, 6, -9, 0, COVERAGE_UNKNOWN);
    with_bucket_in(&mem, NS, 0x31, b"good", OWNER, true);
    with_shard(&mem, NS, 0x31, 1, 40, 0, COVERAGE_UNKNOWN);
    let u = usage_of(&mem, actor()).unwrap();
    assert_eq!(u.buckets, 2);
    assert_eq!(u.uncounted_buckets, 1);
    assert_eq!(u.committed, 40);
}

/// S4.19 PR-A, SEAM-21 owner nv-stx8's amended (3) (e) DENY: /usage never renders a negative value. A namespace whose
/// only bucket's shards sum below zero (one shard 0 with coverage SINCE_CREATE, so the bucket claimed to be counted)
/// answers 0 committed and 0 reserved with that bucket uncounted and the coverage partial; its owner's row is 0 and not
/// counted. Never the negative sum, and never "complete".
#[test]
fn s419a_e_usage_never_renders_a_negative_sum() {
    let mem = owned();
    with_principal(&mem, 0x16);
    with_bucket_in(&mem, NS, 0x30, b"below-zero", 0x16, true);
    with_shard(&mem, NS, 0x30, 0, -3, 0, COVERAGE_SINCE_CREATE);
    with_shard(&mem, NS, 0x30, 6, -9, 0, COVERAGE_UNKNOWN);
    let u = usage_of(&mem, actor()).unwrap();
    assert_eq!((u.buckets, u.uncounted_buckets), (1, 1));
    assert_eq!((u.committed, u.reserved), (0, 0));
    assert!(!u.complete());
    assert_eq!(
        u.owners,
        vec![OwnerUsage {
            owner: PrincipalId::from_bytes([0x16; 16]).unwrap(),
            buckets: 1,
            committed: 0,
            reserved: 0,
            counted: false,
        }]
    );
}

/// S4.19 PR-A DENY (isolation): another namespace's buckets and shards (same tenant, same bucket IDs) never reach this
/// namespace's usage or owners; ALLOW: this namespace's own do.
#[test]
fn s419a_another_namespaces_shards_are_unreachable() {
    let mem = owned();
    with_principal(&mem, 0x16);
    with_bucket_in(&mem, 3, 0x30, b"theirs", 0x16, true);
    with_shard(&mem, 3, 0x30, 0, 777, 0, COVERAGE_SINCE_CREATE);
    with_shard(&mem, 3, 0x40, 2, 888, 0, COVERAGE_UNKNOWN);
    let u = usage_of(&mem, actor()).unwrap();
    assert_eq!((u.buckets, u.committed, u.reserved), (0, 0, 0));
    assert!(u.owners.is_empty());
    with_bucket_in(&mem, NS, 0x31, b"ours", 0x16, true);
    with_shard(&mem, NS, 0x31, 5, 3, 0, COVERAGE_UNKNOWN);
    let u = usage_of(&mem, actor()).unwrap();
    assert_eq!((u.buckets, u.committed), (1, 3));
    assert!(u.complete());
    assert_eq!(u.owners.len(), 1);
    assert_eq!(u.owners[0].committed, 3);
}

/// S4.19 PR-A DENY (bound): a namespace with more than [`USAGE_BUCKETS_MAX`] buckets is refused `MD_BOUND_EXCEEDED`,
/// never a silently truncated sum; ALLOW: exactly the bound is read.
#[test]
fn s419a_over_the_bucket_bound_is_refused_never_truncated() {
    let mem = owned();
    let s = scope(NS, OWNER, Some(OP_CREATE_BUCKET));
    for i in 0..=USAGE_BUCKETS_MAX {
        let i = u16::try_from(i).unwrap();
        let name = format!("b{i:04}");
        let mut r = create(&s, 1, name.as_bytes(), 1);
        let mut id = [0x30; 16];
        id[..2].copy_from_slice(&i.to_be_bytes());
        r.bucket = BucketId::from_bytes(id).unwrap();
        let mut c = [0xC0; 16];
        c[..2].copy_from_slice(&i.to_be_bytes());
        r.commit_id = nv_stx_types::id::CommitId::from_bytes(c).unwrap();
        r.metered = true;
        block_on(create_bucket(&mem, &r)).unwrap();
        if usize::from(i) + 1 == USAGE_BUCKETS_MAX {
            let u = usage_of(&mem, actor()).unwrap();
            assert_eq!(u.buckets, u64::try_from(USAGE_BUCKETS_MAX).unwrap());
            assert!(u.complete());
        }
    }
    assert_eq!(code(usage_of(&mem, actor())), md::MD_BOUND_EXCEEDED);
}
