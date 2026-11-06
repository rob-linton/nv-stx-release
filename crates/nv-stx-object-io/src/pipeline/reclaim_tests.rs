//! WP-D0-13 task 6 (basic CP-017) over the publication tests' in-memory `MetadataAuthority` double: versions are
//! published and deleted through the real `publish` and `delete_current`, then retired and swept. The store is a fake
//! that reports chosen segments and records every unlink it is asked for; CP-014's own half (the re-read and the
//! unlink, with the filesystem as the oracle) is `providers/cp-014-xfs-store/tests/store_io.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::*;
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{
    EncodedRecord, PfError, ReadRequest, ScannedRecord, SegmentRef, StoreOps, WriteBatch,
};
use nv_stx_errors::{Deadline, pf};
use nv_stx_metadata::authority::{Record, RecordKey, ScopePurpose};
use nv_stx_metadata::records::policy_state::BucketState;
use nv_stx_types::Cbe;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{AllocationId, NamespaceId, ScopedCapabilityId, StagingLeaseId, TenantId};

use crate::pipeline::delete::{DeleteRequest, delete_current};
use crate::pipeline::publication::publish;
use crate::pipeline::publication::tests::{Case, KEY, Mem, block_on, bucket_ctx, context, read};

const DELAY: u64 = 500;
const RETIRED_AT: u64 = 1_000;

fn generation(g: u8) -> InternalGenerationId {
    InternalGenerationId::from_bytes([g; 16]).unwrap()
}

/// The one record of a 5-byte case of generation `g` (the publication tests number a case's records from
/// `0x80 + 8 × (g mod 16)`).
fn record_of(g: u8) -> RecordId {
    RecordId::from_bytes([0x80 + ((g & 0x0F) << 3); 16]).unwrap()
}

fn seed_bucket(md: &Mem, ctx: &RequestContext, versioning: Versioning) {
    let b = bucket_ctx();
    let rec = BucketRecord {
        bucket_id: b.bucket.as_bytes().to_vec(),
        name: b"photos".to_vec(),
        owner_principal: vec![6; 16],
        created_at_ns: 1,
        versioning: versioning as i32,
        encryption_profile: b.encryption.id.as_bytes().to_vec(),
        pipeline_generation: b.pipeline_generation.get(),
        bucket_policy_generation: 1,
        state: BucketState::Active as i32,
        context: b.to_cbe_vec(),
    };
    let key = BucketRecordKey { bucket: b.bucket }
        .encode(&object_io(ctx))
        .unwrap();
    let mut body = Vec::new();
    rec.encode_body(&mut body).unwrap();
    md.0.lock().unwrap().rows.insert(key, (body, 1));
}

fn object_io(ctx: &RequestContext) -> MetadataScope {
    MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap()
}

fn maintenance(ctx: &RequestContext) -> MetadataScope {
    MetadataScope::for_maintenance(
        ctx,
        Deadline::after(Instant::now(), Duration::from_secs(30)),
    )
}

fn put(md: &Mem, ctx: &RequestContext, g: u8) -> crate::pipeline::publication::PublishOutcome {
    let case = Case::new(g, g.wrapping_add(0x40), &[5]);
    block_on(publish(md, &case.req(ctx))).unwrap()
}

fn superseded(g: u8, root: Option<ManifestRootRef>) -> Superseded {
    Superseded {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: generation(g),
        root,
    }
}

/// Fresh commit IDs across every call in the test binary, as storage's CSPRNG mint gives.
fn mint() -> impl FnMut() -> Result<CommitId, NvStxError> {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);
    || {
        let [a, b] = NEXT
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .to_be_bytes();
        Ok(CommitId::from_bytes([0xE0, a, b, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]).unwrap())
    }
}

fn row(md: &Mem, ctx: &RequestContext, r: RecordId) -> RecordDirectoryEntry {
    read::<RecordDirectoryEntry>(md, ctx, &RecordDirectoryKey { record: r })
        .unwrap()
        .record
}

fn state(md: &Mem, ctx: &RequestContext, r: RecordId) -> ProtectionState {
    ProtectionState::try_from(row(md, ctx, r).protection_state).unwrap()
}

/// The store fake: the segments it reports, every unlink it was asked for, and whether it refuses them.
#[derive(Default)]
struct FakeStore {
    segments: Vec<ScannedSegment>,
    reclaimed: Mutex<Vec<(SegmentRef, Vec<RecordId>)>>,
    refuse: bool,
}

impl EncodedStore for FakeStore {
    async fn write_records(
        &self,
        _scope: &StoreScope,
        _batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        Err(NvStxError::builder(pf::PF_IO).build())
    }
    async fn read_record<'b>(
        &self,
        _scope: &StoreScope,
        _req: ReadRequest,
        _buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        Err(NvStxError::builder(pf::PF_IO).build())
    }
    async fn scan_segments(&self, scope: &StoreScope) -> Result<Vec<ScannedSegment>, PfError> {
        scope.ops.check(StoreOps::READ)?;
        Ok(self.segments.clone())
    }
    async fn reclaim_dead_segment(
        &self,
        scope: &StoreScope,
        segment: SegmentRef,
        dead: &[RecordId],
    ) -> Result<(), PfError> {
        scope.ops.check(StoreOps::RECLAIM)?;
        if self.refuse {
            return Err(NvStxError::builder(pf::PF_OWNERSHIP_MISMATCH).build());
        }
        self.reclaimed
            .lock()
            .unwrap()
            .push((segment, dead.to_vec()));
        Ok(())
    }
}

fn segment(n: u8, records: &[RecordId], clean: bool) -> ScannedSegment {
    ScannedSegment {
        segment: SegmentRef {
            segment_id: [n; 16],
            segment_generation: 1,
        },
        records: records
            .iter()
            .map(|r| ScannedRecord {
                record_id: *r,
                staging_lease: StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
            })
            .collect(),
        clean,
    }
}

fn store_scope(ops: StoreOps) -> StoreScope {
    StoreScope {
        capability: ScopedCapabilityId::from_bytes([0xCA; 16]).unwrap(),
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
        allocation: AllocationId::from_bytes([0x32; 16]).unwrap(),
        allocation_generation: 1,
        ops,
        writer_epoch: None,
    }
}

/// Three versions of one key; the first two are overwritten and retired at [`RETIRED_AT`], the third is current.
fn three_versions(md: &Mem, ctx: &RequestContext) {
    seed_bucket(md, ctx, Versioning::Unversioned);
    assert_eq!(put(md, ctx, 0x41).superseded, None);
    assert_eq!(put(md, ctx, 0x42).superseded, Some(generation(0x41)));
    assert_eq!(put(md, ctx, 0x43).superseded, Some(generation(0x42)));
    let scope = maintenance(ctx);
    for g in [0x41, 0x42] {
        let n = block_on(retire(md, &scope, &superseded(g, None), RETIRED_AT, mint())).unwrap();
        assert_eq!(n, 1);
    }
}

/// An unversioned overwrite reports the generation it replaced; retiring it flips exactly its record to `Retiring`
/// (with the time), leaves the current version's record `Protected`, and is idempotent. The current version itself,
/// and a version of a versioned bucket, retire nothing (still reachable).
#[test]
fn retire_flips_only_the_superseded_versions_records() {
    let ctx = context();
    let md = Mem::default();
    three_versions(&md, &ctx);
    assert_eq!(state(&md, &ctx, record_of(0x41)), ProtectionState::Retiring);
    assert_eq!(
        row(&md, &ctx, record_of(0x41)).retiring_since_ts,
        Some(RETIRED_AT)
    );
    assert_eq!(state(&md, &ctx, record_of(0x42)), ProtectionState::Retiring);
    assert_eq!(
        state(&md, &ctx, record_of(0x43)),
        ProtectionState::Protected
    );
    let scope = maintenance(&ctx);
    assert_eq!(
        block_on(retire(&md, &scope, &superseded(0x41, None), 9_999, mint())).unwrap(),
        0,
        "already retiring: nothing flips, the first retirement time stays"
    );
    assert_eq!(
        row(&md, &ctx, record_of(0x41)).retiring_since_ts,
        Some(RETIRED_AT)
    );
    // the head's current version is reachable
    assert_eq!(
        block_on(retire(
            &md,
            &scope,
            &superseded(0x43, None),
            RETIRED_AT,
            mint()
        ))
        .unwrap(),
        0
    );
    assert_eq!(
        state(&md, &ctx, record_of(0x43)),
        ProtectionState::Protected
    );
    // a versioned bucket keeps every version readable by its versionId
    let md2 = Mem::default();
    seed_bucket(&md2, &ctx, Versioning::Enabled);
    put(&md2, &ctx, 0x41);
    put(&md2, &ctx, 0x42);
    assert_eq!(
        block_on(retire(
            &md2,
            &scope,
            &superseded(0x41, None),
            RETIRED_AT,
            mint()
        ))
        .unwrap(),
        0
    );
    assert_eq!(
        state(&md2, &ctx, record_of(0x41)),
        ProtectionState::Protected
    );
}

/// A DELETE reports the removed version's manifest root; with it, the version's record retires. Without it (the
/// version row is gone and nothing names the root) nothing does.
#[test]
fn a_deleted_versions_records_retire_through_the_root_the_delete_read() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, 0x44);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let out = block_on(delete_current(
        &md,
        &DeleteRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: generation(0x44),
            commit_id: CommitId::from_bytes([0xD0; 16]).unwrap(),
        },
    ))
    .unwrap();
    let root = out
        .manifest_root
        .clone()
        .expect("the DELETE read the version's root");
    let scope = maintenance(&ctx);
    assert_eq!(
        block_on(retire(
            &md,
            &scope,
            &superseded(0x44, None),
            RETIRED_AT,
            mint()
        ))
        .unwrap(),
        0,
        "no version row and no root: nothing to retire"
    );
    assert_eq!(
        block_on(retire(
            &md,
            &scope,
            &superseded(0x44, Some(root)),
            RETIRED_AT,
            mint()
        ))
        .unwrap(),
        1
    );
    assert_eq!(state(&md, &ctx, record_of(0x44)), ProtectionState::Retiring);
}

/// The sweep proposes only a clean segment whose every record is `Retiring` past the delay; a segment holding a live
/// record, a record with no row (an orphan, PR-2's path), or an unclean scan is never proposed; nothing is proposed
/// before the delay. The proposal is unlinked under RECLAIM, naming exactly its records.
#[test]
fn the_sweep_reclaims_only_a_segment_whose_every_record_is_dead() {
    let ctx = context();
    let md = Mem::default();
    three_versions(&md, &ctx);
    let orphan = RecordId::from_bytes([0x07; 16]).unwrap();
    let store = FakeStore {
        segments: vec![
            segment(1, &[record_of(0x41)], true),
            segment(2, &[record_of(0x42), record_of(0x43)], true),
            segment(3, &[orphan], true),
            segment(4, &[record_of(0x42)], false),
        ],
        ..FakeStore::default()
    };
    let scope = maintenance(&ctx);
    let read = store_scope(StoreOps::READ);
    let rc = store_scope(StoreOps::RECLAIM);
    let early = block_on(plan_sweep(
        &md,
        &store,
        &scope,
        &read,
        RETIRED_AT + DELAY - 1,
        DELAY,
    ))
    .unwrap();
    assert!(early.is_empty(), "nothing before the reclamation delay");
    let due = RETIRED_AT + DELAY;
    let plan = block_on(plan_sweep(&md, &store, &scope, &read, due, DELAY)).unwrap();
    assert_eq!(
        plan,
        vec![DeadSegment {
            segment: SegmentRef {
                segment_id: [1; 16],
                segment_generation: 1
            },
            records: vec![record_of(0x41)],
        }]
    );
    assert!(block_on(apply_sweep(&md, &store, &scope, &rc, &plan[0], due, DELAY)).unwrap());
    assert_eq!(
        *store.reclaimed.lock().unwrap(),
        vec![(plan[0].segment, vec![record_of(0x41)])]
    );
    // the current version's record was never touched
    assert_eq!(
        state(&md, &ctx, record_of(0x43)),
        ProtectionState::Protected
    );
}

/// The recheck at unlink time: a row that went back to `Protected` between the plan and the apply keeps its segment,
/// and so does a store that refuses (a record written after the scan); neither unlinks anything.
#[test]
fn a_row_back_to_protected_or_a_store_refusal_keeps_the_segment() {
    let ctx = context();
    let md = Mem::default();
    three_versions(&md, &ctx);
    let store = FakeStore {
        segments: vec![segment(1, &[record_of(0x41)], true)],
        ..FakeStore::default()
    };
    let scope = maintenance(&ctx);
    let (read, rc) = (store_scope(StoreOps::READ), store_scope(StoreOps::RECLAIM));
    let due = RETIRED_AT + DELAY;
    let plan = block_on(plan_sweep(&md, &store, &scope, &read, due, DELAY)).unwrap();
    assert_eq!(plan.len(), 1);
    // between the plan and the apply, the row returns to Protected
    let key = RecordDirectoryKey {
        record: record_of(0x41),
    }
    .encode(&object_io(&ctx))
    .unwrap();
    let back = RecordDirectoryEntry {
        protection_state: ProtectionState::Protected as i32,
        retiring_since_ts: None,
        ..row(&md, &ctx, record_of(0x41))
    };
    let mut body = Vec::new();
    back.encode_body(&mut body).unwrap();
    let saved =
        md.0.lock()
            .unwrap()
            .rows
            .insert(key.clone(), (body, 9))
            .unwrap();
    assert!(!block_on(apply_sweep(&md, &store, &scope, &rc, &plan[0], due, DELAY)).unwrap());
    assert!(store.reclaimed.lock().unwrap().is_empty());
    // retiring again, but the store refuses (the segment gained a record after the scan)
    md.0.lock().unwrap().rows.insert(key, saved);
    let refusing = FakeStore {
        segments: vec![segment(1, &[record_of(0x41)], true)],
        refuse: true,
        ..FakeStore::default()
    };
    assert!(
        !block_on(apply_sweep(
            &md, &refusing, &scope, &rc, &plan[0], due, DELAY
        ))
        .unwrap()
    );
    assert!(refusing.reclaimed.lock().unwrap().is_empty());
}
