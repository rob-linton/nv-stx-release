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
    seed_bucket_with(md, ctx, versioning, nv_stx_types::profile::Selection::None);
}

/// (S4.9 slice 1) As [`seed_bucket`], for a bucket created with the built-in CP-009 deduplication: the only kind of
/// bucket whose records a PUT pins.
fn seed_dedup_bucket(md: &Mem, ctx: &RequestContext, versioning: Versioning) {
    use nv_stx_types::profile::{
        BUILTIN_CP009_CHUNKING, BUILTIN_CP009_PROVIDER, DedupSelection, Selection,
    };
    let dedup = DedupSelection::new(BUILTIN_CP009_PROVIDER, BUILTIN_CP009_CHUNKING).unwrap();
    seed_bucket_with(md, ctx, versioning, Selection::Selected(dedup));
}

fn seed_bucket_with(
    md: &Mem,
    ctx: &RequestContext,
    versioning: Versioning,
    deduplication: nv_stx_types::profile::Selection<nv_stx_types::profile::DedupSelection>,
) {
    let b = nv_stx_types::context::BucketContext {
        deduplication,
        ..bucket_ctx()
    };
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
        provider_attachment: Vec::new(),
        folders_ever: false,
        require_whole_sha256: false,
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

/// Publishes a 5-byte case of generation `g` through the real `publish`, which writes its record's RecordOwner intent
/// in the publication transaction, beside its directory entry (D37 K2: the sweep finds the entry through it).
fn put(md: &Mem, ctx: &RequestContext, g: u8) -> crate::pipeline::publication::PublishOutcome {
    let case = Case::new(g, g.wrapping_add(0x40), &[5]);
    block_on(publish(md, &case.req(ctx))).unwrap()
}

/// As [`put`], with the version-lifecycle double bound (S4.6 slice 2: with no provider, a versioned bucket's PUT is
/// refused `ERR_FEATURE_NOT_INSTALLED`).
fn put_versioned(
    md: &Mem,
    ctx: &RequestContext,
    g: u8,
) -> crate::pipeline::publication::PublishOutcome {
    let p = crate::pipeline::versioning::tests::Aws { attachment: false };
    let case = Case::new(g, g.wrapping_add(0x40), &[5]);
    let req = crate::pipeline::publication::PublishRequest {
        versioning: Some(&p),
        ..case.req(ctx)
    };
    block_on(publish(md, &req)).unwrap()
}

/// D37 K2: `r`'s directory entry in the group of the tests' object (`KEY` in the test bucket), where `publish` writes
/// it and the sweep finds it through `r`'s intent.
fn dir_key(r: RecordId) -> RecordDirectoryKey {
    RecordDirectoryKey {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        record: r,
    }
}

/// D37 K2: page `page` of `manifest` in the tests' object group, where `retire` reads a version's (and its parts')
/// pages.
fn page_key(manifest: ManifestId, page: u32) -> ManifestPageKey {
    ManifestPageKey {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        manifest,
        page,
    }
}

/// D37 K2: `r`'s RecordOwner intent, if any.
fn intent(
    md: &Mem,
    ctx: &RequestContext,
    r: RecordId,
) -> Option<nv_stx_metadata::records::record_directory::RecordOwner> {
    read::<nv_stx_metadata::records::record_directory::RecordOwner>(
        md,
        ctx,
        &nv_stx_metadata::authority::RecordOwnerKey { record: r },
    )
    .map(|v| v.record)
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
    read::<RecordDirectoryEntry>(md, ctx, &dir_key(r))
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
                staging_lease: lease(0x41),
            })
            .collect(),
        clean,
    }
}

fn lease(n: u8) -> StagingLeaseId {
    StagingLeaseId::from_bytes([n; 16]).unwrap()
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

/// [`store_scope`] on allocation `[a; 16]`: another pool's allocation of the same namespace.
fn store_scope_on(ops: StoreOps, a: u8) -> StoreScope {
    StoreScope {
        allocation: AllocationId::from_bytes([a; 16]).unwrap(),
        ..store_scope(ops)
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
    put_versioned(&md2, &ctx, 0x41);
    put_versioned(&md2, &ctx, 0x42);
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
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x26; 16]).unwrap(),
            removed_event_id: None,
            now_ns: 1_762_000_000_000_000_000,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            versioning: None,
            marker_generation: None,
            bypass_governance: false,
            metered: false,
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
        None,
    ))
    .unwrap();
    assert!(early.is_empty(), "nothing before the reclamation delay");
    let due = RETIRED_AT + DELAY;
    let plan = block_on(plan_sweep(&md, &store, &scope, &read, due, DELAY, None)).unwrap();
    assert_eq!(
        plan,
        vec![DeadSegment {
            segment: SegmentRef {
                segment_id: [1; 16],
                segment_generation: 1
            },
            records: vec![record_of(0x41)],
            leases: vec![lease(0x41)],
        }]
    );
    assert!(
        block_on(apply_sweep(
            &md, &store, &scope, &rc, &plan[0], due, DELAY, None
        ))
        .unwrap()
    );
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
    let plan = block_on(plan_sweep(&md, &store, &scope, &read, due, DELAY, None)).unwrap();
    assert_eq!(plan.len(), 1);
    // between the plan and the apply, the row returns to Protected
    let key = dir_key(record_of(0x41)).encode(&object_io(&ctx)).unwrap();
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
    assert!(
        !block_on(apply_sweep(
            &md, &store, &scope, &rc, &plan[0], due, DELAY, None
        ))
        .unwrap()
    );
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
            &md, &refusing, &scope, &rc, &plan[0], due, DELAY, None
        ))
        .unwrap()
    );
    assert!(refusing.reclaimed.lock().unwrap().is_empty());
}

// ---- PR-2: orphans (records with no RecordDirectory row) ----------------------------------------------------------

const GRACE: u64 = 700;

/// The segment every publication fixture's receipt locator names (`publication::tests`' receipts).
const ROW_SEGMENT: u8 = 0x33;

// ---- D37 K2: the sweep finds a record's grouped entry through its RecordOwner intent -----------------------------

/// D37 K2 DENY: the current version's record is `Protected` in its object's group with its intent; the sweep, its
/// orphan arm on (no live lease, past the grace), never proposes its segment, and a forged proposal of it is refused at
/// the unlink. Falsifier: were the entry not found through the intent, the record would be a row-less orphan on a
/// dead lease and would be proposed at `first + GRACE`.
#[test]
fn k2_a_live_grouped_entry_with_its_intent_is_kept() {
    let ctx = context();
    let md = Mem::default();
    three_versions(&md, &ctx);
    let live_record = record_of(0x43);
    assert!(intent(&md, &ctx, live_record).is_some());
    assert_eq!(state(&md, &ctx, live_record), ProtectionState::Protected);
    let store = FakeStore {
        // in the segment its row names (S4.3 slice 2: a copy elsewhere would be a moved, stale copy)
        segments: vec![segment(ROW_SEGMENT, &[live_record], true)],
        ..FakeStore::default()
    };
    let (live, clock) = (LiveLeases::default(), OrphanClock::default());
    let o = Orphans {
        live: &live,
        clock: &clock,
        grace_ms: GRACE,
    };
    let (scope, read, rc) = (
        maintenance(&ctx),
        store_scope(StoreOps::READ),
        store_scope(StoreOps::RECLAIM),
    );
    let first = RETIRED_AT + DELAY;
    for t in [first, first + GRACE, first + 100 * GRACE] {
        assert!(
            block_on(plan_sweep(&md, &store, &scope, &read, t, DELAY, Some(o)))
                .unwrap()
                .is_empty(),
            "a live record is kept at {t}"
        );
    }
    let forged = DeadSegment {
        segment: SegmentRef {
            segment_id: [ROW_SEGMENT; 16],
            segment_generation: 1,
        },
        records: vec![live_record],
        leases: vec![lease(0x41)],
    };
    let t = first + 100 * GRACE;
    assert!(
        !block_on(apply_sweep(
            &md,
            &store,
            &scope,
            &rc,
            &forged,
            t,
            DELAY,
            Some(o)
        ))
        .unwrap()
    );
    assert!(store.reclaimed.lock().unwrap().is_empty());

    // the falsifier fires: with the intent gone, the same record is an orphan proposed after its grace
    let owner_key = nv_stx_metadata::authority::RecordOwnerKey {
        record: live_record,
    }
    .encode(&object_io(&ctx))
    .unwrap();
    assert!(md.0.lock().unwrap().rows.remove(&owner_key).is_some());
    let fresh = OrphanClock::default();
    let o = Orphans {
        live: &live,
        clock: &fresh,
        grace_ms: GRACE,
    };
    assert!(
        block_on(plan_sweep(
            &md,
            &store,
            &scope,
            &read,
            first,
            DELAY,
            Some(o)
        ))
        .unwrap()
        .is_empty()
    );
    assert_eq!(
        block_on(plan_sweep(
            &md,
            &store,
            &scope,
            &read,
            first + GRACE,
            DELAY,
            Some(o)
        ))
        .unwrap()
        .len(),
        1,
        "without its intent the Protected entry is an orphan"
    );
}

/// D37 K2 DENY: a `Retiring` entry inside the reclamation delay is kept, and retire's flip left its record's intent in
/// place (an intent outlives every entry of its record). Falsifier: had the flip deleted the intent, the record would be
/// a row-less orphan on a dead lease, proposed at `600 + GRACE` (before the delay ends at `RETIRED_AT + DELAY`).
#[test]
fn k2_a_retiring_entry_inside_the_delay_is_kept_and_keeps_its_intent() {
    let ctx = context();
    let md = Mem::default();
    three_versions(&md, &ctx);
    let r = record_of(0x41);
    assert_eq!(state(&md, &ctx, r), ProtectionState::Retiring);
    let owner = intent(&md, &ctx, r).expect("retire and flip never delete the intent");
    assert_eq!(
        (owner.bucket_id, owner.key, owner.generation),
        (
            bucket_ctx().bucket.as_bytes().to_vec(),
            KEY.to_vec(),
            generation(0x41).as_bytes().to_vec()
        )
    );
    let store = FakeStore {
        // in the segment its row names (S4.3 slice 2: a copy elsewhere would be a moved, stale copy)
        segments: vec![segment(ROW_SEGMENT, &[r], true)],
        ..FakeStore::default()
    };
    let (live, clock) = (LiveLeases::default(), OrphanClock::default());
    let o = Orphans {
        live: &live,
        clock: &clock,
        grace_ms: GRACE,
    };
    let (scope, read, rc) = (
        maintenance(&ctx),
        store_scope(StoreOps::READ),
        store_scope(StoreOps::RECLAIM),
    );
    let (sighted, due) = (600, 600 + GRACE);
    assert!(
        due < RETIRED_AT + DELAY,
        "the orphan grace ends inside the delay"
    );
    for t in [sighted, due] {
        assert!(
            block_on(plan_sweep(&md, &store, &scope, &read, t, DELAY, Some(o)))
                .unwrap()
                .is_empty(),
            "inside the delay at {t}"
        );
    }
    let forged = DeadSegment {
        segment: SegmentRef {
            segment_id: [ROW_SEGMENT; 16],
            segment_generation: 1,
        },
        records: vec![r],
        leases: vec![lease(0x41)],
    };
    assert!(
        !block_on(apply_sweep(
            &md,
            &store,
            &scope,
            &rc,
            &forged,
            due,
            DELAY,
            Some(o)
        ))
        .unwrap()
    );
    assert!(store.reclaimed.lock().unwrap().is_empty());
    assert!(intent(&md, &ctx, r).is_some(), "the sweep writes nothing");

    // the falsifier fires: with the intent gone (a flip that deleted it), the same sightings propose the segment
    let owner_key = nv_stx_metadata::authority::RecordOwnerKey { record: r }
        .encode(&object_io(&ctx))
        .unwrap();
    assert!(md.0.lock().unwrap().rows.remove(&owner_key).is_some());
    let fresh = OrphanClock::default();
    let o = Orphans {
        live: &live,
        clock: &fresh,
        grace_ms: GRACE,
    };
    assert!(
        block_on(plan_sweep(
            &md,
            &store,
            &scope,
            &read,
            sighted,
            DELAY,
            Some(o)
        ))
        .unwrap()
        .is_empty()
    );
    assert_eq!(
        block_on(plan_sweep(&md, &store, &scope, &read, due, DELAY, Some(o)))
            .unwrap()
            .len(),
        1,
        "without its intent the Retiring entry is an orphan"
    );
}

/// D37 K2 ALLOW: a `Retiring` entry past the delay, found through its intent (the orphan arm off, so a record whose
/// entry were not found would be kept), is proposed and `apply_sweep` unlinks its segment; the intent stays (the
/// accepted residual: `apply_sweep` writes nothing).
#[test]
fn k2_a_retiring_entry_past_the_delay_is_found_through_its_intent_and_unlinked() {
    let ctx = context();
    let md = Mem::default();
    three_versions(&md, &ctx);
    let r = record_of(0x42);
    assert!(intent(&md, &ctx, r).is_some());
    let store = FakeStore {
        segments: vec![segment(11, &[r], true)],
        ..FakeStore::default()
    };
    let (scope, read, rc) = (
        maintenance(&ctx),
        store_scope(StoreOps::READ),
        store_scope(StoreOps::RECLAIM),
    );
    let due = RETIRED_AT + DELAY;
    let plan = block_on(plan_sweep(&md, &store, &scope, &read, due, DELAY, None)).unwrap();
    assert_eq!(
        plan,
        vec![DeadSegment {
            segment: SegmentRef {
                segment_id: [11; 16],
                segment_generation: 1
            },
            records: vec![r],
            leases: vec![lease(0x41)],
        }]
    );
    assert!(
        block_on(apply_sweep(
            &md, &store, &scope, &rc, &plan[0], due, DELAY, None
        ))
        .unwrap()
    );
    assert_eq!(
        *store.reclaimed.lock().unwrap(),
        vec![(plan[0].segment, vec![r])]
    );
    assert!(intent(&md, &ctx, r).is_some());
    assert_eq!(state(&md, &ctx, r), ProtectionState::Retiring);

    // the falsifier fires: without its intent the same entry is not found, so the orphan arm off keeps the segment
    let owner_key = nv_stx_metadata::authority::RecordOwnerKey { record: r }
        .encode(&object_io(&ctx))
        .unwrap();
    assert!(md.0.lock().unwrap().rows.remove(&owner_key).is_some());
    assert!(
        block_on(plan_sweep(&md, &store, &scope, &read, due, DELAY, None))
            .unwrap()
            .is_empty()
    );
}

fn with_leases(n: u8, records: &[(RecordId, StagingLeaseId)]) -> ScannedSegment {
    ScannedSegment {
        segment: SegmentRef {
            segment_id: [n; 16],
            segment_generation: 1,
        },
        records: records
            .iter()
            .map(|(r, l)| ScannedRecord {
                record_id: *r,
                staging_lease: *l,
            })
            .collect(),
        clean: true,
    }
}

fn orphan(n: u8) -> RecordId {
    RecordId::from_bytes([n; 16]).unwrap()
}

/// ALLOW: a row-less record on a lease no live request holds is taken once it has been seen absent for the grace,
/// counted from the sweep's own first sighting (never before it); in a segment with a dead `Retiring` record too, the
/// segment goes, naming every record and lease. D37 K2: the orphan has no RecordOwner intent (so no entry); the
/// `Retiring` record beside it is found through its own.
#[test]
fn an_orphan_on_no_live_lease_is_reclaimed_after_its_grace() {
    let ctx = context();
    let md = Mem::default();
    three_versions(&md, &ctx);
    assert!(intent(&md, &ctx, orphan(0x07)).is_none());
    assert!(intent(&md, &ctx, record_of(0x41)).is_some());
    let store = FakeStore {
        segments: vec![with_leases(
            5,
            &[(record_of(0x41), lease(0x41)), (orphan(0x07), lease(0x51))],
        )],
        ..FakeStore::default()
    };
    let (live, clock) = (LiveLeases::default(), OrphanClock::default());
    let o = Orphans {
        live: &live,
        clock: &clock,
        grace_ms: GRACE,
    };
    let (scope, read, rc) = (
        maintenance(&ctx),
        store_scope(StoreOps::READ),
        store_scope(StoreOps::RECLAIM),
    );
    // first sighting long after the write: the grace still starts now
    let first = RETIRED_AT + DELAY + 10_000;
    let plan = |t| block_on(plan_sweep(&md, &store, &scope, &read, t, DELAY, Some(o))).unwrap();
    assert!(
        plan(first).is_empty(),
        "the first sighting starts the grace"
    );
    assert!(
        plan(first + GRACE - 1).is_empty(),
        "nothing before the grace"
    );
    let p = plan(first + GRACE);
    assert_eq!(
        p,
        vec![DeadSegment {
            segment: SegmentRef {
                segment_id: [5; 16],
                segment_generation: 1
            },
            records: vec![record_of(0x41), orphan(0x07)],
            leases: vec![lease(0x41), lease(0x51)],
        }]
    );
    assert!(
        block_on(apply_sweep(
            &md,
            &store,
            &scope,
            &rc,
            &p[0],
            first + GRACE,
            DELAY,
            Some(o)
        ))
        .unwrap()
    );
    assert_eq!(store.reclaimed.lock().unwrap().len(), 1);
}

/// One namespace's clock serves every pool's sweep (storage's reclaimer passes each pool's plan the namespace's clock).
/// A crashed PUT's row-less record on pool B (segment 5) and another on pool A (segment 6) are each sighted by their own
/// pool's pass, and the other pool's pass in between keeps that sighting, so both are reclaimed one grace after it. Once
/// both segments are unlinked, each pool's next pass prunes its own sightings: the clock is empty (bounded).
/// Falsifier: pruning the clock to each pass's own absent records restarts the other pool's grace on every pass, and
/// neither orphan is ever proposed.
#[test]
fn a_crashed_puts_orphan_on_a_second_pool_is_reclaimed_after_its_grace() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let pool_b = FakeStore {
        segments: vec![with_leases(5, &[(orphan(0x07), lease(0x51))])],
        ..FakeStore::default()
    };
    let pool_a = FakeStore {
        segments: vec![with_leases(6, &[(orphan(0x08), lease(0x52))])],
        ..FakeStore::default()
    };
    let (live, clock) = (LiveLeases::default(), OrphanClock::default());
    let o = Orphans {
        live: &live,
        clock: &clock,
        grace_ms: GRACE,
    };
    let scope = maintenance(&ctx);
    let (read_a, rc_a) = (
        store_scope_on(StoreOps::READ, 0xA1),
        store_scope_on(StoreOps::RECLAIM, 0xA1),
    );
    let (read_b, rc_b) = (
        store_scope_on(StoreOps::READ, 0xB1),
        store_scope_on(StoreOps::RECLAIM, 0xB1),
    );
    let plan = |store: &FakeStore, read: &StoreScope, t| {
        block_on(plan_sweep(&md, store, &scope, read, t, DELAY, Some(o))).unwrap()
    };
    let first = 50_000;
    // one reclaimer pass after another, each visiting both pools
    for t in [first, first + GRACE / 2, first + GRACE - 1] {
        assert!(
            plan(&pool_a, &read_a, t).is_empty(),
            "pool A at {t}: inside the grace"
        );
        assert!(
            plan(&pool_b, &read_b, t).is_empty(),
            "pool B at {t}: inside the grace"
        );
    }
    for (store, read, rc, n, r, l) in [
        (&pool_a, &read_a, &rc_a, 6, orphan(0x08), lease(0x52)),
        (&pool_b, &read_b, &rc_b, 5, orphan(0x07), lease(0x51)),
    ] {
        let p = plan(store, read, first + GRACE);
        assert_eq!(
            p,
            vec![DeadSegment {
                segment: SegmentRef {
                    segment_id: [n; 16],
                    segment_generation: 1
                },
                records: vec![r],
                leases: vec![l],
            }],
            "one grace after its first sighting, segment {n}'s orphan is proposed"
        );
        assert!(
            block_on(apply_sweep(
                &md,
                store,
                &scope,
                rc,
                &p[0],
                first + GRACE,
                DELAY,
                Some(o)
            ))
            .unwrap(),
            "segment {n} is unlinked"
        );
    }
    // both segments gone: each pool's next pass prunes its own sightings
    let gone = FakeStore::default();
    assert!(plan(&gone, &read_a, first + GRACE + 1).is_empty());
    assert_eq!(
        clock.first_absent.lock().unwrap().len(),
        1,
        "pool B's sighting waits for pool B's pass"
    );
    assert!(plan(&gone, &read_b, first + GRACE + 1).is_empty());
    assert!(
        clock.first_absent.lock().unwrap().is_empty(),
        "the clock holds nothing reclaimed"
    );
}

/// DENY (the XO's safety condition 1): a row-less record on a live upload's lease, far older than the grace, is never
/// reclaimed: not proposed while the lease is held, and refused at the unlink when the lease is taken between the plan
/// and the apply. (S4.18 T4-3f-2b, nv-stx's condition C5) PRESERVE: while held it accumulates no sighting, so once the
/// request ends (the hold drops) its grace starts then: not taken at the first pass after, taken one grace later.
#[test]
fn an_orphan_on_a_live_uploads_lease_is_never_reclaimed() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let store = FakeStore {
        segments: vec![with_leases(6, &[(orphan(0x08), lease(0x52))])],
        ..FakeStore::default()
    };
    let (live, clock) = (LiveLeases::default(), OrphanClock::default());
    let o = Orphans {
        live: &live,
        clock: &clock,
        grace_ms: GRACE,
    };
    let (scope, read, rc) = (
        maintenance(&ctx),
        store_scope(StoreOps::READ),
        store_scope(StoreOps::RECLAIM),
    );
    let plan = |t| block_on(plan_sweep(&md, &store, &scope, &read, t, DELAY, Some(o))).unwrap();
    {
        let _upload = live.hold(lease(0x52));
        assert!(plan(1).is_empty());
        assert!(
            plan(1 + 100 * GRACE).is_empty(),
            "a live lease keeps it at any age"
        );
    }
    assert!(
        clock.first_absent.lock().unwrap().is_empty(),
        "a held record keeps no sighting"
    );
    assert!(
        plan(2 + 100 * GRACE).is_empty(),
        "the request ended: its grace starts now, not at the first sighting while held"
    );
    assert!(plan(1 + 101 * GRACE).is_empty(), "not before one grace");
    let p = plan(2 + 101 * GRACE);
    assert_eq!(p.len(), 1, "one grace after the lapse: the orphan is taken");
    {
        let _again = live.hold(lease(0x52));
        assert!(
            !block_on(apply_sweep(
                &md,
                &store,
                &scope,
                &rc,
                &p[0],
                2 + 101 * GRACE,
                DELAY,
                Some(o)
            ))
            .unwrap(),
            "the lease is rechecked at the unlink"
        );
        assert!(store.reclaimed.lock().unwrap().is_empty());
    }
    assert!(
        block_on(apply_sweep(
            &md,
            &store,
            &scope,
            &rc,
            &p[0],
            2 + 101 * GRACE,
            DELAY,
            Some(o)
        ))
        .unwrap()
    );
    // without the orphan arm, PR-1's sweep never takes a row-less record
    assert!(
        block_on(plan_sweep(
            &md,
            &store,
            &scope,
            &read,
            3 + 100 * GRACE,
            DELAY,
            None
        ))
        .unwrap()
        .is_empty()
    );
}

/// (S4.18 T4-3f-2b, nv-stx's condition C5) DENY: an [`OrphanClock::monotonic`] clock times the grace on the monotonic
/// clock, never the pass's wall time: a wall clock that jumps far past the grace brings no orphan due. ALLOW: once the
/// grace has passed on the monotonic clock, the same orphan is taken, whatever the wall time says.
#[test]
fn t43f2b_orphan_grace_runs_on_the_monotonic_clock() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let store = FakeStore {
        segments: vec![with_leases(6, &[(orphan(0x0A), lease(0x53))])],
        ..FakeStore::default()
    };
    let (live, clock) = (LiveLeases::default(), OrphanClock::monotonic());
    let o = Orphans {
        live: &live,
        clock: &clock,
        grace_ms: 300,
    };
    let (scope, read) = (maintenance(&ctx), store_scope(StoreOps::READ));
    let plan = |t| block_on(plan_sweep(&md, &store, &scope, &read, t, DELAY, Some(o))).unwrap();
    assert!(plan(1).is_empty(), "first sighting");
    assert!(
        plan(1 + 1_000_000 * GRACE).is_empty(),
        "a wall-clock jump brings nothing due"
    );
    std::thread::sleep(std::time::Duration::from_millis(400));
    assert_eq!(
        plan(2).len(),
        1,
        "one monotonic grace later it is taken, even with the wall clock stepped back"
    );
}

/// The XO's safety condition 2: the clock lives in memory. A new clock (a restart) starts every grace again from its
/// own first sighting, and a record seen with a row (it committed) leaves the clock, so a later absence starts afresh.
#[test]
fn the_orphan_clock_restarts_with_the_process() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let store = FakeStore {
        segments: vec![with_leases(7, &[(orphan(0x09), lease(0x53))])],
        ..FakeStore::default()
    };
    let (scope, read) = (maintenance(&ctx), store_scope(StoreOps::READ));
    let live = LiveLeases::default();
    let before = OrphanClock::default();
    let o = Orphans {
        live: &live,
        clock: &before,
        grace_ms: GRACE,
    };
    assert!(
        block_on(plan_sweep(&md, &store, &scope, &read, 10, DELAY, Some(o)))
            .unwrap()
            .is_empty()
    );
    assert_eq!(before.first(orphan(0x09)), Some(10));
    // restart: a fresh clock, sighted at 10 + GRACE, waits a full grace from there
    let after = OrphanClock::default();
    let o = Orphans {
        live: &live,
        clock: &after,
        grace_ms: GRACE,
    };
    let t = 10 + GRACE;
    assert!(
        block_on(plan_sweep(&md, &store, &scope, &read, t, DELAY, Some(o)))
            .unwrap()
            .is_empty()
    );
    assert!(
        block_on(plan_sweep(
            &md,
            &store,
            &scope,
            &read,
            t + GRACE - 1,
            DELAY,
            Some(o)
        ))
        .unwrap()
        .is_empty()
    );
    assert_eq!(
        block_on(plan_sweep(
            &md,
            &store,
            &scope,
            &read,
            t + GRACE,
            DELAY,
            Some(o)
        ))
        .unwrap()
        .len(),
        1
    );
}

/// The XO's safety condition 3: a row-less record whose request commits between the plan and the apply (its row now
/// exists, `Protected`) keeps its segment; nothing is unlinked.
#[test]
fn an_orphan_that_commits_between_the_plan_and_the_apply_keeps_its_segment() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let store = FakeStore {
        segments: vec![with_leases(8, &[(record_of(0x44), lease(0x54))])],
        ..FakeStore::default()
    };
    let (live, clock) = (LiveLeases::default(), OrphanClock::default());
    let o = Orphans {
        live: &live,
        clock: &clock,
        grace_ms: GRACE,
    };
    let (scope, read, rc) = (
        maintenance(&ctx),
        store_scope(StoreOps::READ),
        store_scope(StoreOps::RECLAIM),
    );
    assert!(
        block_on(plan_sweep(&md, &store, &scope, &read, 1, DELAY, Some(o)))
            .unwrap()
            .is_empty()
    );
    let p = block_on(plan_sweep(
        &md,
        &store,
        &scope,
        &read,
        1 + GRACE,
        DELAY,
        Some(o),
    ))
    .unwrap();
    assert_eq!(p.len(), 1);
    put(&md, &ctx, 0x44);
    assert_eq!(
        state(&md, &ctx, record_of(0x44)),
        ProtectionState::Protected
    );
    assert!(
        !block_on(apply_sweep(
            &md,
            &store,
            &scope,
            &rc,
            &p[0],
            1 + GRACE,
            DELAY,
            Some(o)
        ))
        .unwrap()
    );
    assert!(store.reclaimed.lock().unwrap().is_empty());
}

// ---- the handoffs a lost commit answer or an Abort would otherwise skip (R1, abort) ----------------------------

/// R1 PUT: an overwrite whose answer was lost never read the head it replaced. The version-order index finds the version
/// before it, which then retires; the current version's record stays `Protected`. The first version has none before it.
#[test]
fn a_reconciled_overwrite_finds_and_retires_the_version_before_it() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let first = put(&md, &ctx, 0x41);
    let second = put(&md, &ctx, 0x42);
    let scope = maintenance(&ctx);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let b = bucket_ctx().bucket;
    assert_eq!(
        block_on(previous_version(&md, &scope, b, &key, first.version_seq)).unwrap(),
        None,
        "the first version has no version before it"
    );
    let previous = block_on(previous_version(&md, &scope, b, &key, second.version_seq))
        .unwrap()
        .expect("the version before the overwrite");
    assert_eq!(previous, generation(0x41));
    let n = block_on(retire(
        &md,
        &scope,
        &superseded(0x41, None),
        RETIRED_AT,
        mint(),
    ))
    .unwrap();
    assert_eq!(n, 1);
    assert_eq!(state(&md, &ctx, record_of(0x41)), ProtectionState::Retiring);
    assert_eq!(
        state(&md, &ctx, record_of(0x42)),
        ProtectionState::Protected
    );
}

/// R1 DELETE: the root read before the DELETE retires the removed version's record once the DELETE has committed.
/// Handed while the version is still current (the DELETE not yet applied, or never applied), it retires nothing.
#[test]
fn a_root_read_before_a_delete_retires_only_once_the_delete_has_committed() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, 0x44);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let b = bucket_ctx().bucket;
    let root = block_on(version_root(
        &md,
        &object_io(&ctx),
        b,
        &key,
        generation(0x44),
    ))
    .unwrap()
    .expect("the current version's root");
    let scope = maintenance(&ctx);
    // deny: the version is still live between the read and the DELETE
    assert_eq!(
        block_on(retire(
            &md,
            &scope,
            &superseded(0x44, Some(root.clone())),
            RETIRED_AT,
            mint()
        ))
        .unwrap(),
        0
    );
    assert_eq!(
        state(&md, &ctx, record_of(0x44)),
        ProtectionState::Protected
    );
    block_on(delete_current(
        &md,
        &DeleteRequest {
            ctx: &ctx,
            bucket: b,
            key: &key,
            generation: generation(0x44),
            commit_id: CommitId::from_bytes([0xD1; 16]).unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x26; 16]).unwrap(),
            removed_event_id: None,
            now_ns: 1_762_000_000_000_000_000,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            versioning: None,
            marker_generation: None,
            bypass_governance: false,
            metered: false,
        },
    ))
    .unwrap();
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
    assert_eq!(
        block_on(version_root(
            &md,
            &object_io(&ctx),
            b,
            &key,
            generation(0x44)
        ))
        .unwrap(),
        None,
        "the removed version has no root to read"
    );
}

fn aborted_upload(abort_commit: u8) -> AbortedUpload {
    AbortedUpload {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        upload: crate::pipeline::multipart::tests::upload_id(),
        generation: InternalGenerationId::from_bytes([abort_commit ^ 0x0F; 16]).unwrap(),
    }
}

/// Abort (q87 MP2c: through the upload gate): once the upload is `Aborted` and the low-water mark is past its stamped
/// `abort_ts`, every committed part's records retire (parts 1 and 3 of a sparse upload). While it is still `Initiated`
/// (a live upload that a Complete may still reference) nothing is touched.
#[test]
fn an_aborted_uploads_parts_retire_and_a_live_uploads_never_do() {
    use crate::pipeline::multipart::tests::{abort, create, part, upload_id};
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    part(&md, &ctx, 1, 0x21, 0x31).unwrap();
    part(&md, &ctx, 3, 0x23, 0x33).unwrap();
    let scope = maintenance(&ctx);
    let u = aborted_upload(0xA1);
    // deny: a live upload
    assert_eq!(
        block_on(reclaim_upload(
            &md,
            &scope,
            &u,
            &crate::pipeline::reclaim::LiveLeases::default(),
            u64::MAX,
            RETIRED_AT,
            mint()
        ))
        .unwrap(),
        Some(0)
    );
    for g in [0x21, 0x23] {
        assert_eq!(state(&md, &ctx, record_of(g)), ProtectionState::Protected);
    }
    abort(&md, &ctx, KEY, 0xA1).unwrap();
    // the first pass stamps abort_ts and is not due
    assert_eq!(
        block_on(reclaim_upload(
            &md,
            &scope,
            &u,
            &crate::pipeline::reclaim::LiveLeases::default(),
            0,
            RETIRED_AT,
            mint()
        ))
        .unwrap(),
        None
    );
    let upload_key = MultipartUploadKey {
        bucket: bucket_ctx().bucket,
        upload: upload_id(),
    };
    let ts = read::<MultipartUpload>(&md, &ctx, &upload_key)
        .unwrap()
        .record
        .abort_ts;
    assert_eq!(
        block_on(reclaim_upload(
            &md,
            &scope,
            &u,
            &crate::pipeline::reclaim::LiveLeases::default(),
            ts + 1,
            RETIRED_AT,
            mint()
        ))
        .unwrap(),
        Some(2)
    );
    for g in [0x21, 0x23] {
        assert_eq!(state(&md, &ctx, record_of(g)), ProtectionState::Retiring);
    }
    assert_eq!(
        block_on(reclaim_upload(
            &md,
            &scope,
            &u,
            &crate::pipeline::reclaim::LiveLeases::default(),
            ts + 1,
            9_999,
            mint()
        ))
        .unwrap(),
        Some(0),
        "idempotent: nothing left to flip"
    );
    // another key's upload under the same ID is not this one
    let other = AbortedUpload {
        key: ObjectKey::from_wire_bytes(b"photos/other.jpg").unwrap(),
        ..u
    };
    assert_eq!(
        block_on(reclaim_upload(
            &md,
            &scope,
            &other,
            &crate::pipeline::reclaim::LiveLeases::default(),
            u64::MAX,
            RETIRED_AT,
            mint()
        ))
        .unwrap(),
        Some(0)
    );
}

// ---- multi-page manifests (SEAM-04 §3.13): a > 509-part object's records retire like any other

/// Writes `rec` at `key` as a raw row of the double (one version above the row it replaces).
fn raw_put<R: Record>(md: &Mem, ctx: &RequestContext, key: &R::Key, rec: &R) {
    let k = key.encode(&object_io(ctx)).unwrap();
    let mut body = Vec::new();
    rec.encode_body(&mut body).unwrap();
    let mut store = md.0.lock().unwrap();
    let v = store.rows.get(&k).map_or(0, |(_, v)| *v);
    store.rows.insert(k, (body, v + 1));
}

/// The records of part `p` (two per part, distinct from every case's records).
fn part_record(p: u16, k: u8) -> RecordId {
    let [hi, lo] = p.to_be_bytes();
    RecordId::from_bytes([
        0x31, hi, lo, k, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0x31,
    ])
    .unwrap()
}

/// Turns the published version of generation `g` into a `parts`-part ASSEMBLY of the shared fixture
/// (`paged_manifest_fixture`, the pages GET's tests read): each part's own leaf root page with two records, the
/// assembly's pages at `per_page` entries, each record's `Protected` RecordDirectory row, and the version's (and
/// head's) root naming page 0 with its `page_count`. Returns the part records and the root.
fn make_paged(
    md: &Mem,
    ctx: &RequestContext,
    g: u8,
    parts: u16,
    per_page: usize,
) -> (
    Vec<RecordId>,
    ManifestRootRef,
    crate::pipeline::paged_manifest_fixture::PagedAssembly,
) {
    use crate::pipeline::paged_manifest_fixture::{paged_assembly, sha};
    use nv_stx_format::manifest::{
        LEAF_RECORD_KIND_DATA, LeafEntry, PartEntry, encode_manifest_page,
    };
    let s = ctx.scope();
    let (tenant, namespace) = (*s.tenant.as_bytes(), *s.namespace.as_bytes());
    let template = row(md, ctx, record_of(g));
    let mut records = Vec::new();
    let mut entries = Vec::new();
    for p in 0..parts {
        let [hi, lo] = p.to_be_bytes();
        let pm = [
            0x32, hi, lo, g, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32, 0x32,
        ];
        let leaves: Vec<LeafEntry> = (0..2u8)
            .map(|k| {
                let r = part_record(p, k);
                records.push(r);
                let mut e = template.clone();
                e.record_id = r.as_bytes().to_vec();
                raw_put(md, ctx, &dir_key(r), &e);
                LeafEntry {
                    logical_offset: u64::from(k) * 5,
                    logical_length: 5,
                    record_id: *r.as_bytes(),
                    record_logical_offset: 0,
                    record_logical_length: 5,
                    record_kind: LEAF_RECORD_KIND_DATA,
                }
            })
            .collect();
        let page = encode_manifest_page(
            &ManifestPageV1 {
                page_level: 0,
                root: true,
                assembly: false,
                manifest_id: pm,
                page_number: 0,
                logical_start: 0,
                logical_end: 10,
                object_logical_length: 10,
                tenant_id: tenant,
                namespace_id: namespace,
                entries: Entries::Leaf(leaves),
                auth_tag: None,
            },
            AuthTagPolicy::Absent,
        )
        .unwrap();
        raw_put(
            md,
            ctx,
            &page_key(ManifestId::from_bytes(pm).unwrap(), 0),
            &ManifestPageBody::new(page.clone()).unwrap(),
        );
        let at = u64::from(p) * 10;
        entries.push(PartEntry {
            part_manifest_id: pm,
            logical_start: at,
            logical_end: at + 10,
            part_root_sha256: sha(&page),
        });
    }
    let manifest = [
        0x33, g, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
    ];
    let built = paged_assembly(manifest, tenant, namespace, &entries, per_page);
    for (number, bytes) in &built.pages {
        raw_put(
            md,
            ctx,
            &page_key(ManifestId::from_bytes(manifest).unwrap(), *number),
            &ManifestPageBody::new(bytes.clone()).unwrap(),
        );
    }
    let root = ManifestRootRef {
        manifest_id: manifest.to_vec(),
        page_count: built.page_count,
        root_digest: sha(&built.root).to_vec(),
        page_format_version: 1,
    };
    let vkey = ObjectVersionKey {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: generation(g),
    };
    let mut v = read::<ObjectVersion>(md, ctx, &vkey).unwrap().record;
    v.manifest_root = Some(root.clone());
    raw_put(md, ctx, &vkey, &v);
    let hkey = ObjectHeadKey {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
    };
    let mut h = read::<ObjectHead>(md, ctx, &hkey).unwrap().record;
    if h.manifest_root.is_some() {
        h.manifest_root = Some(root.clone());
        raw_put(md, ctx, &hkey, &h);
    }
    (records, root, built)
}

/// The XO's case (7 November 2026): an unversioned overwrite of nv-stx8's 600-part shape (509 part entries on
/// level-0 page 1 and 91 on page 2, under a level-1 root, `page_count` 3) retires the records of every part on both
/// pages, through the descent GET uses; the new version's record stays `Protected`.
#[test]
fn an_overwritten_600_part_objects_records_retire_from_every_page() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, 0x51);
    let (records, root, built) = make_paged(&md, &ctx, 0x51, 600, 509);
    assert_eq!(
        (built.level0.len(), root.page_count, built.root_level),
        (2, 3, 1)
    );
    assert_eq!(put(&md, &ctx, 0x52).superseded, Some(generation(0x51)));
    let scope = maintenance(&ctx);
    let n = block_on(retire(
        &md,
        &scope,
        &superseded(0x51, None),
        RETIRED_AT,
        mint(),
    ))
    .unwrap();
    assert_eq!(n, 1_200, "two records for each of 600 parts");
    for r in &records {
        assert_eq!(state(&md, &ctx, *r), ProtectionState::Retiring, "{r:?}");
    }
    assert_eq!(
        state(&md, &ctx, record_of(0x52)),
        ProtectionState::Protected
    );
}

/// A DELETE of the 600-part object reports its multi-page root, and with it every page's records retire.
#[test]
fn a_deleted_600_part_objects_records_retire_from_every_page() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, 0x54);
    let (records, root, _) = make_paged(&md, &ctx, 0x54, 600, 509);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let out = block_on(delete_current(
        &md,
        &DeleteRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: generation(0x54),
            commit_id: CommitId::from_bytes([0xD4; 16]).unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x26; 16]).unwrap(),
            removed_event_id: None,
            now_ns: 1_762_000_000_000_000_000,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            versioning: None,
            marker_generation: None,
            bypass_governance: false,
            metered: false,
        },
    ))
    .unwrap();
    assert_eq!(
        out.manifest_root.as_ref(),
        Some(&root),
        "the DELETE read the multi-page root"
    );
    let scope = maintenance(&ctx);
    let n = block_on(retire(
        &md,
        &scope,
        &superseded(0x54, Some(root)),
        RETIRED_AT,
        mint(),
    ))
    .unwrap();
    assert_eq!(n, 1_200);
    for r in &records {
        assert_eq!(state(&md, &ctx, *r), ProtectionState::Retiring, "{r:?}");
    }
}

/// PRESERVE: a level-2 root (20 entries per page: 30 level-0 pages under 2 level-1 pages, `page_count` 33), so the
/// descent pops back up a level and resumes (the path nv-stx8's review named): every record still retires. DENY
/// (SEAM-04 INV-PF-33): one level-0 page whose bytes no longer match its parent's digest fails the walk with
/// `ERR_INTERNAL`, and nothing flips.
#[test]
fn a_level_2_root_retires_every_record_and_a_damaged_page_retires_none() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, 0x56);
    let (records, root, built) = make_paged(&md, &ctx, 0x56, 600, 20);
    assert_eq!(
        (built.level0.len(), root.page_count, built.root_level),
        (30, 33, 2)
    );
    put(&md, &ctx, 0x57);
    let scope = maintenance(&ctx);
    let n = block_on(retire(
        &md,
        &scope,
        &superseded(0x56, None),
        RETIRED_AT,
        mint(),
    ))
    .unwrap();
    assert_eq!(n, 1_200);
    assert!(
        records
            .iter()
            .all(|r| state(&md, &ctx, *r) == ProtectionState::Retiring)
    );

    // DENY: the same shape with level-0 page 17's bytes replaced by page 16's
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, 0x58);
    let (records, root, built) = make_paged(&md, &ctx, 0x58, 600, 20);
    let manifest = ManifestId::from_bytes(root.manifest_id.as_slice().try_into().unwrap()).unwrap();
    raw_put(
        &md,
        &ctx,
        &page_key(manifest, 17),
        &ManifestPageBody::new(built.level0[15].clone()).unwrap(),
    );
    put(&md, &ctx, 0x59);
    let e = block_on(retire(
        &md,
        &scope,
        &superseded(0x58, None),
        RETIRED_AT,
        mint(),
    ))
    .unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL, "{e:?}");
    assert!(
        records
            .iter()
            .all(|r| state(&md, &ctx, *r) == ProtectionState::Protected)
    );
}

/// WP-D0-13 task 6 (XO ruling, 7 November 2026): the durable CP-017 handoff commits inside the transaction that makes
/// the version unreachable, in the object's partition, read back through SEAM-03's outbox codec. A first PUT (nothing
/// replaced) writes none; an unversioned overwrite writes `Superseded` of the replaced generation; a versioned
/// overwrite writes none (the old version stays readable); a DELETE writes `Deleted` with the removed version's root.
#[test]
fn each_unreachable_version_commits_its_gc_handoff_with_the_transaction_that_hides_it() {
    use crate::pipeline::gc_handoff::{Handoff, partition};
    use crate::pipeline::publication::tests::handoffs;
    let ctx = context();
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let p = partition(bucket_ctx().bucket, &key);
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let first = put(&md, &ctx, 0x51);
    assert!(handoffs(&md, &ctx).is_empty(), "a new key replaces nothing");
    let second = put(&md, &ctx, 0x52);
    let audit = second.audit.unwrap();
    assert_eq!(
        audit.partition, p,
        "the audit event and the handoff share the object's partition"
    );
    assert_eq!(first.audit.unwrap().commit_order, 1);
    assert_eq!(
        handoffs(&md, &ctx),
        vec![(
            p,
            audit.commit_order + 1,
            Handoff::Superseded {
                bucket: bucket_ctx().bucket,
                key: key.clone(),
                generation: generation(0x51),
            }
        )],
        "the overwrite's own transaction, the order after its audit event"
    );
    let out = block_on(delete_current(
        &md,
        &DeleteRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: generation(0x52),
            commit_id: CommitId::from_bytes([0xD1; 16]).unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x26; 16]).unwrap(),
            removed_event_id: None,
            now_ns: 1_762_000_000_000_000_000,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            versioning: None,
            marker_generation: None,
            bypass_governance: false,
            metered: false,
        },
    ))
    .unwrap();
    let h = handoffs(&md, &ctx);
    assert_eq!(h.len(), 2);
    assert_eq!(
        h[1],
        (
            p,
            audit.commit_order + 2,
            Handoff::Deleted {
                bucket: bucket_ctx().bucket,
                key: key.clone(),
                generation: generation(0x52),
                root: out.manifest_root.unwrap(),
            }
        )
    );
    // a versioned bucket's overwrite keeps the old version readable: no handoff
    let md2 = Mem::default();
    seed_bucket(&md2, &ctx, Versioning::Enabled);
    put_versioned(&md2, &ctx, 0x51);
    put_versioned(&md2, &ctx, 0x52);
    assert!(handoffs(&md2, &ctx).is_empty());
}

/// WP-D0-13 task 6 PR-2: CP-017's outbox consumer acts on the durable handoffs alone (no in-memory queue): the
/// overwrite's `Superseded` and the DELETE's `Deleted` retire their versions' records, the audit events between are
/// skipped, and the persisted cursor makes the next pass a no-op, as after a restart. A handoff whose version is
/// reachable again retires nothing (the recheck), and the cursor still moves past it.
#[test]
fn the_outbox_consumer_retires_overwritten_and_deleted_versions_from_their_handoffs() {
    use crate::pipeline::gc_handoff::partition;
    use crate::pipeline::reclaim::{LiveLeases, consume_handoffs};
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, 0x61);
    put(&md, &ctx, 0x62);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    block_on(delete_current(
        &md,
        &DeleteRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: generation(0x62),
            commit_id: CommitId::from_bytes([0xD2; 16]).unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x26; 16]).unwrap(),
            removed_event_id: None,
            now_ns: 1_762_000_000_000_000_000,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            versioning: None,
            marker_generation: None,
            bypass_governance: false,
            metered: false,
        },
    ))
    .unwrap();
    assert_eq!(
        state(&md, &ctx, record_of(0x61)),
        ProtectionState::Protected
    );
    assert_eq!(
        state(&md, &ctx, record_of(0x62)),
        ProtectionState::Protected
    );
    let scope = maintenance(&ctx);
    let live = LiveLeases::default();
    let p = partition(bucket_ctx().bucket, &key);
    let c = block_on(consume_handoffs(
        &md,
        &scope,
        p,
        bucket_ctx().bucket,
        &live,
        u64::MAX,
        RETIRED_AT,
        mint(),
    ))
    .unwrap();
    // two audit events, the Superseded handoff and the Deleted handoff
    assert_eq!((c.events, c.retired_rows, c.stopped), (4, 2, false));
    // outbox byte budget (PR-1): the cursor copies the running byte count of the last event it passed (an audit
    // event, not a handoff), which is the head's whole count, since it passed every event
    let cursor = read::<OutboxConsumer>(
        &md,
        &ctx,
        &OutboxConsumerKey {
            consumer_id: crate::pipeline::reclaim::RECLAIM_CONSUMER.into(),
            partition: p,
        },
    )
    .unwrap()
    .record;
    let head = read::<nv_stx_metadata::records::outbox::OutboxPartitionHead>(
        &md,
        &ctx,
        &nv_stx_metadata::authority::OutboxPartitionHeadKey { partition: p },
    )
    .unwrap()
    .record;
    assert!(cursor.mandatory);
    assert!(head.bytes_emitted.is_some());
    assert_eq!(cursor.bytes_acked, head.bytes_emitted);
    assert_eq!(state(&md, &ctx, record_of(0x61)), ProtectionState::Retiring);
    assert_eq!(state(&md, &ctx, record_of(0x62)), ProtectionState::Retiring);
    let again = block_on(consume_handoffs(
        &md,
        &scope,
        p,
        bucket_ctx().bucket,
        &live,
        u64::MAX,
        RETIRED_AT,
        mint(),
    ))
    .unwrap();
    assert_eq!(again, Default::default(), "the cursor persisted");
    // a versioned bucket's overwrite writes no handoff: nothing retires, the audit events are passed
    let md2 = Mem::default();
    seed_bucket(&md2, &ctx, Versioning::Enabled);
    put_versioned(&md2, &ctx, 0x61);
    put_versioned(&md2, &ctx, 0x62);
    let c = block_on(consume_handoffs(
        &md2,
        &scope,
        p,
        bucket_ctx().bucket,
        &live,
        u64::MAX,
        RETIRED_AT,
        mint(),
    ))
    .unwrap();
    assert_eq!((c.events, c.retired_rows), (2, 0));
    assert_eq!(
        state(&md2, &ctx, record_of(0x61)),
        ProtectionState::Protected
    );
}

/// A CompleteMultipartUpload that replaces an existing (record) object commits the `gc.handoff` of the version it
/// supersedes, so CP-017's consumer retires that version's records; the assembled object's part record stays
/// `Protected`. Before, a Complete emitted no handoff and the old version's records leaked.
#[test]
fn a_complete_over_an_object_retires_the_version_it_replaces() {
    use crate::pipeline::gc_handoff::partition;
    use crate::pipeline::multipart::tests::{E1, complete, create, part};
    use crate::pipeline::reclaim::{LiveLeases, consume_handoffs};
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, 0x53);
    create(&md, &ctx, KEY).unwrap();
    part(&md, &ctx, 1, 0x21, 0x31).unwrap();
    complete(&md, &ctx, KEY, &[(1, E1)], 0xC5).unwrap();
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let c = block_on(consume_handoffs(
        &md,
        &maintenance(&ctx),
        partition(bucket_ctx().bucket, &key),
        bucket_ctx().bucket,
        &LiveLeases::default(),
        u64::MAX,
        RETIRED_AT,
        mint(),
    ))
    .unwrap();
    assert_eq!((c.retired_rows, c.stopped), (1, false));
    assert_eq!(state(&md, &ctx, record_of(0x53)), ProtectionState::Retiring);
    assert_eq!(
        state(&md, &ctx, record_of(0x21)),
        ProtectionState::Protected
    );
}

/// Rewrites generation `g`'s version row with `field64` (a direct row write, as no unversioned path writes lock state).
fn set_field64(md: &Mem, ctx: &RequestContext, g: u8, field64: Vec<u8>) {
    let k = ObjectVersionKey {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: generation(g),
    };
    let mut v = read::<ObjectVersion>(md, ctx, &k).unwrap();
    v.record.provider_attachment = field64;
    let encoded = k.encode(&object_io(ctx)).unwrap();
    let mut body = Vec::new();
    v.record.encode_body(&mut body).unwrap();
    md.0.lock()
        .unwrap()
        .rows
        .insert(encoded, (body, v.revision + 1));
}

/// S4.6 Object Lock slice 1, CP-017's backstop of SEAM-03 R5 condition 3 (nv-stx's SEAM-05 shape). DENY: a superseded
/// version whose row still carries lock state (field 64) retires nothing, and its row and record stay. ALLOW: the same
/// version without field 64 retires, as before.
#[test]
fn a_superseded_version_with_lock_state_is_never_retired() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, 0x41);
    assert_eq!(put(&md, &ctx, 0x42).superseded, Some(generation(0x41)));
    set_field64(
        &md,
        &ctx,
        0x41,
        crate::pipeline::versioning::tests::held_field64(),
    );
    let scope = maintenance(&ctx);
    let n = block_on(retire(
        &md,
        &scope,
        &superseded(0x41, None),
        RETIRED_AT,
        mint(),
    ))
    .unwrap();
    assert_eq!(n, 0, "lock state present: still reachable");
    assert_eq!(
        state(&md, &ctx, record_of(0x41)),
        ProtectionState::Protected
    );
    set_field64(&md, &ctx, 0x41, Vec::new());
    let n = block_on(retire(
        &md,
        &scope,
        &superseded(0x41, None),
        RETIRED_AT,
        mint(),
    ))
    .unwrap();
    assert_eq!(n, 1);
    assert_eq!(state(&md, &ctx, record_of(0x41)), ProtectionState::Retiring);
}

/// q87 MP2a DENY (design v2 H1; the MP2a review's HIGH): acked Completes A and B of one upload share part 2, and a
/// PUT P is ordered between them (A 100 < P 150 < B 200), published A, P, B. P hands A off; A is linked to its upload
/// (ObjectVersion field 23), so retire walks none of A's parts and B, the head, keeps every record it names. A DELETE
/// of B hands off its upload (`CompletionRemoved`), never its root, and still retires no part. PRESERVE: P's own
/// version, superseded by B, retires its record as any overwrite's does.
#[test]
fn mp2a_h1_a_put_between_two_completes_never_retires_their_shared_parts() {
    use crate::pipeline::gc_handoff::{Handoff, partition};
    use crate::pipeline::multipart::tests::{
        E1, E2, T0, head_current, ordered, plan, plan_as, two_parts, upload_id,
    };
    use crate::pipeline::publication::tests::handoffs;
    use crate::pipeline::reclaim::{LiveLeases, consume_handoffs};
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    let both = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
    let second = plan_as(&md, &ctx, &[(2, E2)], 0x6C).unwrap();
    ordered(&md, &ctx, &both, 0xD1, 100).unwrap();
    let case = Case::new(0x43, 0x83, &[5]);
    let mut p = case.req(&ctx);
    p.committed_at_ns = T0 + 150;
    p.tso_ordered = true;
    block_on(publish(&md, &p)).unwrap();
    ordered(&md, &ctx, &second, 0xD2, 200).unwrap();
    assert_eq!(head_current(&md, &ctx), vec![0xD2 ^ 0x0F; 16]);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let consume = |md: &Mem| {
        block_on(consume_handoffs(
            md,
            &maintenance(&ctx),
            partition(bucket_ctx().bucket, &key),
            bucket_ctx().bucket,
            &LiveLeases::default(),
            u64::MAX,
            RETIRED_AT,
            mint(),
        ))
        .unwrap()
    };
    consume(&md);
    assert_eq!(state(&md, &ctx, record_of(0x43)), ProtectionState::Retiring);
    assert_eq!(
        state(&md, &ctx, record_of(0x22)),
        ProtectionState::Protected,
        "part 2, the head B's"
    );
    // q87 MP2c: the gate (run by A's Superseded handoff, a linked version) retires part 1, which only A listed
    assert_eq!(state(&md, &ctx, record_of(0x21)), ProtectionState::Retiring);
    block_on(delete_current(
        &md,
        &DeleteRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: InternalGenerationId::from_bytes([0xD2 ^ 0x0F; 16]).unwrap(),
            commit_id: CommitId::from_bytes([0xD3; 16]).unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x28; 16]).unwrap(),
            removed_event_id: None,
            now_ns: T0 + 300,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            marker_generation: None,
            bypass_governance: false,
            versioning: None,
            metered: false,
        },
    ))
    .unwrap();
    let (_, _, last) = handoffs(&md, &ctx)
        .into_iter()
        .max_by_key(|(_, o, _)| *o)
        .unwrap();
    assert!(
        matches!(last, Handoff::CompletionRemoved { upload, .. } if upload == upload_id()),
        "{last:?}"
    );
    // q87 MP2c: with no live completion and no hold, the gate run by the CompletionRemoved handoff retires the rest
    consume(&md);
    assert_eq!(state(&md, &ctx, record_of(0x22)), ProtectionState::Retiring);
}

/// q87 MP2c over S4.6 3c (design v2 H1): a DELETE naming a Complete's version (`?versionId=null`; a Complete is only
/// ever a bucket's null version, multipart being refused while versioned) removes a version that owns no record, so it
/// hands off its upload (`CompletionRemoved`), as a key DELETE of it does, never its root (`Deleted`). With no live
/// completion left, consuming that handoff runs the upload-level gate, which retires the upload's parts.
#[test]
fn mp2c_a_named_delete_of_a_completes_version_hands_off_its_upload() {
    use crate::pipeline::gc_handoff::{Handoff, partition};
    use crate::pipeline::multipart::tests::{
        E1, T0, head_current, ordered, plan, two_parts, upload_id,
    };
    use crate::pipeline::publication::tests::{context_naming, handoffs};
    use crate::pipeline::reclaim::{LiveLeases, consume_handoffs};
    let ctx = context();
    let md = Mem::default();
    two_parts(&md, &ctx);
    // part 2 is uploaded but never listed: only the upload-level gate retires it
    let first = plan(&md, &ctx, &[(1, E1)]).unwrap();
    ordered(&md, &ctx, &first, 0xD1, 100).unwrap();
    let completed = [0xD1 ^ 0x0F; 16];
    assert_eq!(head_current(&md, &ctx), completed.to_vec());
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let named = context_naming(nv_stx_types::PublicVersionSelector::Null);
    block_on(delete_current(
        &md,
        &DeleteRequest {
            ctx: &named,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: InternalGenerationId::from_bytes(completed).unwrap(),
            commit_id: CommitId::from_bytes([0xD3; 16]).unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x28; 16]).unwrap(),
            now_ns: T0 + 300,
            removed_event_id: None,
            marker_generation: None,
            bypass_governance: false,
            versioning: None,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            metered: false,
        },
    ))
    .unwrap();
    let (_, _, last) = handoffs(&md, &ctx)
        .into_iter()
        .max_by_key(|(_, o, _)| *o)
        .unwrap();
    let upload_handoff =
        matches!(&last, Handoff::CompletionRemoved { upload, .. } if *upload == upload_id());
    block_on(consume_handoffs(
        &md,
        &maintenance(&ctx),
        partition(bucket_ctx().bucket, &key),
        bucket_ctx().bucket,
        &LiveLeases::default(),
        u64::MAX,
        RETIRED_AT,
        mint(),
    ))
    .unwrap();
    assert_eq!(
        (
            upload_handoff,
            state(&md, &ctx, record_of(0x21)),
            state(&md, &ctx, record_of(0x22)),
        ),
        (true, ProtectionState::Retiring, ProtectionState::Retiring),
        "handoff {last:?}"
    );
}

/// q79 C7 (nv-stx's SEAM-05 ruling Q3: walk the root): [`mp2c_a_named_delete_of_a_completes_version_hands_off_its_upload`]
/// with part 1 a 40-record part (three leaf pages under an Interior root). The DELETE of the Complete's version hands
/// off its upload (`CompletionRemoved`), and the upload-level gate walks part 1's root to its leaf pages and retires
/// all 40 of its records, and part 2's. DENY: with leaf page 2 missing, the same gate retires nothing of the upload
/// (the handoff stays for a later pass) and counts it.
#[test]
fn c7_a_deleted_completes_paged_part_is_walked_to_every_leaf_record() {
    use crate::pipeline::gc_handoff::partition;
    use crate::pipeline::multipart::tests::c7::{RECORDS, big_case, commit_big, leaf_commits};
    use crate::pipeline::multipart::tests::{
        E1, E2, T0, create, head_current, ordered, page_key_in, part_with, plan, seed_bucket,
    };
    use crate::pipeline::publication::tests::context_naming;
    use crate::pipeline::reclaim::{LiveLeases, PART_LEAVES_UNREADABLE, consume_handoffs};
    use nv_stx_metadata::records::policy_state::Versioning;
    for missing_leaf in [false, true] {
        let ctx = context();
        let md = Mem::default();
        seed_bucket(&md, &ctx, Versioning::Unversioned);
        create(&md, &ctx, KEY).unwrap();
        let case = big_case();
        commit_big(&md, &ctx, &case, 1, &leaf_commits(3, 0xD4)).unwrap();
        // generation 0x26: its record numbers start past part 1's 40
        part_with(&md, &ctx, 2, (0x26, 0x36), 7, E2).unwrap();
        let first = plan(&md, &ctx, &[(1, E1), (2, E2)]).unwrap();
        ordered(&md, &ctx, &first, 0xD1, 100).unwrap();
        let completed = [0xD1 ^ 0x0F; 16];
        assert_eq!(head_current(&md, &ctx), completed.to_vec());
        if missing_leaf {
            let k = page_key_in(KEY, case.manifest, 2)
                .encode(&MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap())
                .unwrap();
            assert!(
                md.0.lock().unwrap().rows.remove(&k).is_some(),
                "harness: page 2"
            );
        }
        let key = ObjectKey::from_wire_bytes(KEY).unwrap();
        let named = context_naming(nv_stx_types::PublicVersionSelector::Null);
        block_on(delete_current(
            &md,
            &DeleteRequest {
                ctx: &named,
                bucket: bucket_ctx().bucket,
                key: &key,
                generation: InternalGenerationId::from_bytes(completed).unwrap(),
                commit_id: CommitId::from_bytes([0xD3; 16]).unwrap(),
                handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x28; 16]).unwrap(),
                now_ns: T0 + 300,
                removed_event_id: None,
                marker_generation: None,
                bypass_governance: false,
                versioning: None,
                withdraw: &[],
                withdraw_ids: &[],
                withdraw_chunks: &[],
                metered: false,
            },
        ))
        .unwrap();
        let unreadable = PART_LEAVES_UNREADABLE.load(std::sync::atomic::Ordering::Relaxed);
        let consumed = block_on(consume_handoffs(
            &md,
            &maintenance(&ctx),
            partition(bucket_ctx().bucket, &key),
            bucket_ctx().bucket,
            &LiveLeases::default(),
            u64::MAX,
            RETIRED_AT,
            mint(),
        ));
        let part1: Vec<ProtectionState> = case
            .receipts
            .iter()
            .map(|r| state(&md, &ctx, r.record_id))
            .collect();
        assert_eq!(part1.len(), RECORDS);
        let part2 = state(&md, &ctx, record_of(0x26));
        if missing_leaf {
            assert!(
                PART_LEAVES_UNREADABLE.load(std::sync::atomic::Ordering::Relaxed) > unreadable,
                "counted"
            );
            assert!(
                part1.iter().all(|s| *s == ProtectionState::Protected)
                    && part2 == ProtectionState::Protected,
                "nothing of the upload retired: {consumed:?}"
            );
        } else {
            consumed.unwrap();
            assert!(
                part1.iter().all(|s| *s == ProtectionState::Retiring),
                "every leaf record of the paged part"
            );
            assert_eq!(part2, ProtectionState::Retiring);
        }
    }
}

/// q79 C7: one consumer pass over KEY's partition with `live` leases; the pass's outcome.
fn c7_consume(
    md: &Mem,
    ctx: &RequestContext,
    live: &crate::pipeline::reclaim::LiveLeases,
) -> Result<crate::pipeline::reclaim::Consumed, NvStxError> {
    use crate::pipeline::gc_handoff::partition;
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    block_on(crate::pipeline::reclaim::consume_handoffs(
        md,
        &maintenance(ctx),
        partition(bucket_ctx().bucket, &key),
        bucket_ctx().bucket,
        live,
        u64::MAX,
        RETIRED_AT,
        mint(),
    ))
}

/// q79 C7 (nv-stx's SEAM-05 ruling Q2, kind 7 `PartStagedPages`): a multipart part over 16 records hands its staged
/// leaf pages to CP-017 in its first leaf transaction, and the consumer retires them only once no part row of a live
/// upload names its manifest, rechecked locked.
/// - ABANDONED: the part commit fails after its three leaves were staged (a stray page 4): its 40 records retire.
/// - STORED: the part committed: nothing retires (the upload gate decides it).
/// - SUPERSEDED: part 1 uploaded again as a one-page part: the first upload's 40 records retire, the new one's stays.
/// - LIVE LEASE: the part's request still holds its lease: not due, the cursor waits, nothing retires.
/// - MISMATCH: the part row names the manifest but its leaf page 2 is another page: nothing retires, it is counted,
///   and the cursor waits.
#[test]
fn c7_a_parts_staged_leaf_pages_retire_only_once_no_part_row_names_them() {
    use crate::pipeline::gc_handoff::Handoff;
    use crate::pipeline::multipart::tests::c7::{big_case, commit_big, leaf_commits};
    use crate::pipeline::multipart::tests::{E2, create, page_key_in, part_with, seed_bucket};
    use crate::pipeline::publication::tests::handoffs;
    use crate::pipeline::reclaim::{LiveLeases, PART_LEAVES_UNREADABLE};
    use ProtectionState::{Protected, Retiring};
    use nv_stx_metadata::records::policy_state::Versioning;
    for case in [
        "abandoned",
        "stored",
        "superseded",
        "live lease",
        "mismatch",
    ] {
        let ctx = context();
        let md = Mem::default();
        seed_bucket(&md, &ctx, Versioning::Unversioned);
        create(&md, &ctx, KEY).unwrap();
        let big = big_case();
        if case == "abandoned" {
            let stray = crate::pipeline::publication::staged_manifest(
                &crate::pipeline::publication::tests::Case::new(0x2A, 0x3A, &[5]).req(&ctx),
            )
            .unwrap()
            .page;
            let k = page_key_in(KEY, big.manifest, 4)
                .encode(&MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap())
                .unwrap();
            let mut body = Vec::new();
            stray.encode_body(&mut body).unwrap();
            md.0.lock().unwrap().rows.insert(k, (body, 1));
            assert_eq!(
                commit_big(&md, &ctx, &big, 1, &leaf_commits(3, 0xD4))
                    .unwrap_err()
                    .code(),
                nv_stx_errors::io::IO_INTEGRITY_FAILURE,
                "harness: the part commit fails after its leaves"
            );
        } else {
            commit_big(&md, &ctx, &big, 1, &leaf_commits(3, 0xD4)).unwrap();
        }
        assert!(
            handoffs(&md, &ctx).iter().any(|(_, _, h)| matches!(
                h,
                Handoff::PartStagedPages {
                    leaves: 3,
                    part_number: 1,
                    ..
                }
            )),
            "{case}: the first leaf transaction committed the kind-7 handoff"
        );
        if case == "superseded" {
            // generation 0x26: its record numbers start past part 1's 40
            part_with(&md, &ctx, 1, (0x26, 0x36), 7, E2).unwrap();
        }
        if case == "mismatch" {
            let k = page_key_in(KEY, big.manifest, 2)
                .encode(&MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap())
                .unwrap();
            let p1 = md.0.lock().unwrap().rows[&page_key_in(KEY, big.manifest, 1)
                .encode(&MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap())
                .unwrap()]
                .0
                .clone();
            md.0.lock().unwrap().rows.insert(k, (p1, 9));
        }
        let live = LiveLeases::default();
        let _held = (case == "live lease").then(|| live.hold(big.receipts[0].staging_lease_id));
        let counted = PART_LEAVES_UNREADABLE.load(std::sync::atomic::Ordering::Relaxed);
        let done = c7_consume(&md, &ctx, &live);
        let states: Vec<ProtectionState> = big
            .receipts
            .iter()
            .map(|r| state(&md, &ctx, r.record_id))
            .collect();
        let all = |s: ProtectionState| states.iter().all(|x| *x == s);
        match case {
            "abandoned" | "superseded" => {
                assert!(!done.unwrap().stopped, "{case}");
                assert!(all(Retiring), "{case}: the 40 leaf records retire");
                if case == "superseded" {
                    assert_eq!(
                        state(&md, &ctx, record_of(0x26)),
                        Protected,
                        "the new part 1"
                    );
                }
            }
            "stored" => {
                assert!(!done.unwrap().stopped);
                assert!(all(Protected), "stored: nothing retires");
            }
            "live lease" => {
                assert!(done.unwrap().stopped, "not due");
                assert!(all(Protected));
            }
            _ => {
                assert!(
                    done.unwrap().stopped,
                    "mismatch: the cursor waits before it"
                );
                assert!(all(Protected), "mismatch: nothing retires");
                assert!(
                    PART_LEAVES_UNREADABLE.load(std::sync::atomic::Ordering::Relaxed) > counted,
                    "mismatch: counted"
                );
            }
        }
    }
}

/// q79 C7 (review M2; the XO's and nv-stx's rulings of 13 November 2026: fixed in C7): an Aborted upload that holds a
/// given-up ordered Complete (q87 design v2 H3: its outcome is unsettled and it may reference any part) keeps its paged
/// part's leaf records: kind 7 counts an upload with any hold as live.
/// - NAMED: the part row names the manifest: kind 7 retires nothing and moves on (the upload gate keeps a held
///   upload's parts and walks the root once the hold is gone).
/// - UNNAMED: the part commit failed after its leaves were staged, so no row names them: kind 7 retires nothing, is
///   counted, and is consumed (nv-stx's ruling (c): nothing clears a hold, so waiting would stop the cursor for good).
/// - Either way a later handoff on the same partition (an overwritten PUT) retires while the hold stands.
/// - ALLOW: once the hold is gone, a kind 7 pass over the same leaves retires them (C8's re-hand-off).
///
/// Without the hold check both cases retired all 40 records the held Complete may reference (the red run in the PR
/// body).
#[test]
fn c7_kind_7_keeps_the_leaves_of_an_aborted_upload_that_holds_a_given_up_complete() {
    use crate::pipeline::multipart::tests::c7::{big_case, commit_big, leaf_commits};
    use crate::pipeline::multipart::tests::{abort, create, page_key_in, seed_bucket, upload_id};
    use crate::pipeline::publication::tests::read;
    use crate::pipeline::reclaim::{LiveLeases, PART_PAGES_HELD};
    use nv_stx_metadata::authority::{MultipartUploadKey, Record};
    use nv_stx_metadata::records::multipart::{MultipartUpload, UploadHold, UploadState};
    use nv_stx_metadata::records::policy_state::Versioning;
    for named in [true, false] {
        let case = if named { "named" } else { "unnamed" };
        let ctx = context();
        let md = Mem::default();
        seed_bucket(&md, &ctx, Versioning::Unversioned);
        create(&md, &ctx, KEY).unwrap();
        let big = big_case();
        if named {
            commit_big(&md, &ctx, &big, 1, &leaf_commits(3, 0xD4)).unwrap();
        } else {
            let stray = crate::pipeline::publication::staged_manifest(
                &crate::pipeline::publication::tests::Case::new(0x2A, 0x3A, &[5]).req(&ctx),
            )
            .unwrap()
            .page;
            let k = page_key_in(KEY, big.manifest, 4)
                .encode(&MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap())
                .unwrap();
            let mut body = Vec::new();
            stray.encode_body(&mut body).unwrap();
            md.0.lock().unwrap().rows.insert(k, (body, 1));
            assert!(
                commit_big(&md, &ctx, &big, 1, &leaf_commits(3, 0xD4)).is_err(),
                "harness: the part commit fails after its leaves"
            );
        }
        abort(&md, &ctx, KEY, 0xA1).unwrap();
        let uk = MultipartUploadKey {
            bucket: bucket_ctx().bucket,
            upload: upload_id(),
        };
        let set_holds = |holds: Vec<UploadHold>| {
            let mut u = read::<MultipartUpload>(&md, &ctx, &uk).unwrap().record;
            assert_eq!(u.state, UploadState::Aborted as i32, "harness: aborted");
            u.holds = holds;
            let k = uk
                .encode(&MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap())
                .unwrap();
            let mut body = Vec::new();
            u.encode_body(&mut body).unwrap();
            let mut st = md.0.lock().unwrap();
            let rev = st.rows.get(&k).map_or(1, |(_, r)| r + 1);
            st.rows.insert(k, (body, rev));
        };
        set_holds(vec![UploadHold {
            commit_id: vec![0xC9; 16],
            order_ts: 50,
        }]);
        let states = |md: &Mem| -> Vec<ProtectionState> {
            big.receipts
                .iter()
                .map(|r| state(md, &ctx, r.record_id))
                .collect()
        };
        let held_before = PART_PAGES_HELD.load(core::sync::atomic::Ordering::Relaxed);
        // a later handoff on the same partition: an overwrite (record numbers 0xE0, 0xE8: clear of part 1's)
        put(&md, &ctx, 0x6C);
        put(&md, &ctx, 0x6D);
        let done = c7_consume(&md, &ctx, &LiveLeases::default()).unwrap();
        assert!(!done.stopped, "{case}: a held part never stops the cursor");
        assert_eq!(done.retired_rows, 1, "{case}: only the overwritten version");
        assert_eq!(
            state(&md, &ctx, record_of(0x6C)),
            ProtectionState::Retiring,
            "{case}: the later handoff retired while the hold stands"
        );
        assert!(
            states(&md).iter().all(|s| *s == ProtectionState::Protected),
            "{case}: a held upload's paged part keeps its leaf records"
        );
        if !named {
            assert!(PART_PAGES_HELD.load(core::sync::atomic::Ordering::Relaxed) > held_before);
        }
        // durable, not only the WARN: every leaf page stays under the key and manifest, and every record its row
        for n in 1..=3 {
            assert!(
                read::<ManifestPageBody>(&md, &ctx, &page_key_in(KEY, big.manifest, n)).is_some(),
                "{case}: leaf page {n} is still findable"
            );
        }
        assert!(
            big.receipts
                .iter()
                .all(|r| row(&md, &ctx, r.record_id).protection_state
                    == ProtectionState::Protected as i32),
            "{case}"
        );
        // ALLOW: the hold gone, a kind 7 pass over the leaves retires them
        set_holds(Vec::new());
        let retired = {
            let p = crate::pipeline::reclaim::PartStagedPages {
                bucket: bucket_ctx().bucket,
                key: ObjectKey::from_wire_bytes(KEY).unwrap(),
                generation: big.put.generation,
                upload: upload_id(),
                part_number: 1,
                manifest: big.manifest,
                lease: big.receipts[0].staging_lease_id,
                leaves: 3,
            };
            block_on(crate::pipeline::reclaim::retire_part_pages(
                &md,
                &maintenance(&ctx),
                &p,
                &LiveLeases::default(),
                RETIRED_AT,
                mint(),
            ))
            .unwrap()
            .unwrap()
        };
        assert_eq!(retired, 40, "{case}");
        assert!(
            states(&md).iter().all(|s| *s == ProtectionState::Retiring),
            "{case}"
        );
    }
}

/// q79 C8a (review M1; nv-stx's ruling, condition 4): a part re-upload hands the manifest its part row replaced to CP-017
/// (kind 8, in the replacing transaction), and the consumer retires that whole manifest while the new one survives:
/// - SMALL: a one-page part (Leaf root) replaced by another;
/// - PAGED: a 40-record part (Interior root over three leaves, its kind 7 already consumed while its row named it)
///   replaced by a one-page part;
/// - BY ORDER: an order-ruled (q87 MP1) part replaced by a later stamp.
///
/// Before C8a nothing named the replaced manifest once its row moved on: its records stayed `Protected` for good.
#[test]
fn c8a_a_replaced_parts_manifest_retires_whole_and_the_new_one_stays() {
    use crate::pipeline::multipart::tests::c7::{big_case, commit_big, leaf_commits};
    use crate::pipeline::multipart::tests::{E1, E2, create, part_at, part_with, seed_bucket};
    use crate::pipeline::reclaim::LiveLeases;
    use nv_stx_metadata::records::policy_state::Versioning;
    for case in ["small", "paged", "by order"] {
        let ctx = context();
        let md = Mem::default();
        seed_bucket(&md, &ctx, Versioning::Unversioned);
        create(&md, &ctx, KEY).unwrap();
        let old: Vec<RecordId> = match case {
            "small" => {
                part_with(&md, &ctx, 1, (0x21, 0x31), 7, E1).unwrap();
                vec![record_of(0x21)]
            }
            "paged" => {
                let big = big_case();
                commit_big(&md, &ctx, &big, 1, &leaf_commits(3, 0xD4)).unwrap();
                big.receipts.iter().map(|r| r.record_id).collect()
            }
            _ => {
                part_at(&md, &ctx, 1, 0x21, 0x31, 10);
                vec![record_of(0x21)]
            }
        };
        // every handoff so far is consumed (a paged part's kind 7 while its row named it)
        let first = c7_consume(&md, &ctx, &LiveLeases::default()).unwrap();
        assert!(!first.stopped, "{case}");
        assert_eq!(
            first.retired_rows, 0,
            "{case}: the stored part is referenced"
        );
        // generation 0x26: its record (0xB0) is clear of part 1's
        let new = record_of(0x26);
        if case == "by order" {
            part_at(&md, &ctx, 1, 0x26, 0x36, 20);
        } else {
            part_with(&md, &ctx, 1, (0x26, 0x36), 7, E2).unwrap();
        }
        let done = c7_consume(&md, &ctx, &LiveLeases::default()).unwrap();
        assert!(!done.stopped, "{case}");
        assert_eq!(
            done.retired_rows,
            old.len(),
            "{case}: the replaced manifest, whole"
        );
        assert!(
            old.iter()
                .all(|r| state(&md, &ctx, *r) == ProtectionState::Retiring),
            "{case}: every record of the replaced manifest retires"
        );
        assert_eq!(
            state(&md, &ctx, new),
            ProtectionState::Protected,
            "{case}: the new part stays"
        );
    }
}

/// q79 C8a (review M1 HIGH; nv-stx's SEAM-05 ruling of 13 November 2026): an answered one-sync Complete pins part 1's
/// manifest M1 in its carrier before its answer, and publishes that pinned ASSEMBLY later without re-reading the part
/// rows; a re-upload of part 1 (M2) in between hands M1 to kind 8. M1 must survive on either side of the publication:
/// - PENDING: kind 8 runs while this process still holds the answered Complete unpublished: it waits (the cursor stops;
///   `LiveLeases::completes_pending`), and once the Complete publishes it reads M1 as Named;
/// - PUBLISHED: kind 8 runs only after the publication: the completion's ASSEMBLY names M1, so it is Named;
/// - ALLOW: a Complete planned after the re-upload pins M2: M1 retires.
///
/// The published object then reads M1's records: its ASSEMBLY names M1 and every one of them stays `Protected`.
#[test]
fn c8a_an_answered_completes_part_survives_its_re_upload_before_and_after_publication() {
    use crate::pipeline::multipart::tests::{
        E1, E2, create, head_current, ordered, part_with, plan, seed_bucket, upload_id,
    };
    use crate::pipeline::reclaim::LiveLeases;
    use nv_stx_metadata::records::policy_state::Versioning;
    for case in ["pending", "published", "allow"] {
        let ctx = context();
        let md = Mem::default();
        seed_bucket(&md, &ctx, Versioning::Unversioned);
        create(&md, &ctx, KEY).unwrap();
        part_with(&md, &ctx, 1, (0x21, 0x31), 7, E1).unwrap();
        let live = LiveLeases::default();
        // the answer: the plan pins M1 (or, ALLOW, is made after the re-upload)
        let pinned = (case != "allow").then(|| plan(&md, &ctx, &[(1, E1)]).unwrap());
        let hold = (case == "pending").then(|| live.hold_complete(upload_id()));
        // generation 0x26: its record (0xB0) is clear of part 1's (0x88)
        part_with(&md, &ctx, 1, (0x26, 0x36), 7, E2).unwrap();
        if case == "pending" {
            let waited = c7_consume(&md, &ctx, &live).unwrap();
            assert!(
                waited.stopped,
                "{case}: kind 8 waits for the answered Complete"
            );
            assert_eq!(waited.retired_rows, 0, "{case}");
            assert_eq!(
                state(&md, &ctx, record_of(0x21)),
                ProtectionState::Protected
            );
        }
        let p = pinned.unwrap_or_else(|| plan(&md, &ctx, &[(1, E2)]).unwrap());
        ordered(&md, &ctx, &p, 0xD1, 10).unwrap();
        drop(hold);
        let done = c7_consume(&md, &ctx, &live).unwrap();
        assert!(!done.stopped, "{case}");
        let (old, new) = (record_of(0x21), record_of(0x26));
        if case == "allow" {
            assert_eq!(done.retired_rows, 1, "{case}: no completion names M1");
            assert_eq!(state(&md, &ctx, old), ProtectionState::Retiring);
            assert_eq!(state(&md, &ctx, new), ProtectionState::Protected);
            continue;
        }
        assert_eq!(
            done.retired_rows, 0,
            "{case}: the completion's ASSEMBLY names M1"
        );
        assert_eq!(
            state(&md, &ctx, old),
            ProtectionState::Protected,
            "{case}: the published object's part survives"
        );
        assert_eq!(
            head_current(&md, &ctx),
            vec![0xD1 ^ 0x0F; 16],
            "{case}: published"
        );
    }
}

/// q79 C8a (iii): a pending one-sync Complete is held per upload, counted (two holds of one upload need both
/// dropped), released on drop, and travels with its job (owned); another upload is never pending.
#[test]
fn c8a_a_complete_hold_is_counted_per_upload_and_released_on_drop() {
    use crate::pipeline::reclaim::LiveLeases;
    use nv_stx_types::id::UploadId;
    let live = LiveLeases::default();
    let (a, b) = (
        UploadId::from_bytes([0x5A; 16]).unwrap(),
        UploadId::from_bytes([0x5B; 16]).unwrap(),
    );
    assert!(!live.completes_pending(a));
    let first = live.hold_complete(a);
    // never `h2`: a whole-word confined crate name in code fails check-deps (INV-WS-57)
    let second = std::sync::Arc::new(live.hold_complete(a));
    assert!(live.completes_pending(a) && !live.completes_pending(b));
    let moved = std::thread::spawn(move || drop(second));
    moved.join().unwrap();
    assert!(live.completes_pending(a), "one hold left");
    drop(first);
    assert!(!live.completes_pending(a), "released");
}

/// q79 C8d: another storage node's window, as the bed's barrier answers it: `pending` while that node's row lists the
/// bucket unsettled (a fake: the test flips it when node A publishes).
#[derive(Debug, Default)]
struct PeerWindow(std::sync::atomic::AtomicBool);

impl crate::pipeline::reclaim::RemoteWindows for PeerWindow {
    fn pending<'a>(
        &'a self,
        _ns: nv_stx_types::NamespaceScope,
        _bucket: BucketId,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = bool> + Send + 'a>> {
        let p = self.0.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move { p })
    }
}

/// q79 C8d (nv-stx's SEAM-05 ruling of 13 November 2026), the two-node case: node A answered a one-sync Complete that
/// pins part 1's M1 (its window lists the bucket); part 1 is re-uploaded (M2) and node B's CP-017 consumes the kind 8
/// for M1. B's process holds no pending Complete of its own, so only the cross-node barrier stops it:
/// - while A's row lists the bucket, B's kind 8 waits (the cursor stops) and every upload-level retire does too: an
///   Aborted upload's gate (kind 3) neither stamps nor retires;
/// - A publishes and its row settles: B's kind 8 reads M1 as Named (the completions guard) and M1 survives;
/// - one storage node (no hook installed) is unchanged.
///
/// Without the barrier B retired M1 at once (the red run in the PR body).
#[test]
fn c8d_another_nodes_answered_complete_holds_this_nodes_upload_level_retires() {
    use crate::pipeline::multipart::tests::{
        E1, E2, abort, create, head_current, ordered, part_with, plan, seed_bucket, upload_id,
    };
    use crate::pipeline::publication::tests::read;
    use crate::pipeline::reclaim::{LiveLeases, REMOTE_WINDOW_WAITS};
    use nv_stx_metadata::authority::MultipartUploadKey;
    use nv_stx_metadata::records::multipart::MultipartUpload;
    use nv_stx_metadata::records::policy_state::Versioning;
    let peer = std::sync::Arc::new(PeerWindow::default());
    let live = LiveLeases::default();
    assert!(live.set_remote(peer.clone()));
    // kind 8
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    part_with(&md, &ctx, 1, (0x21, 0x31), 7, E1).unwrap();
    let on_a = plan(&md, &ctx, &[(1, E1)]).unwrap();
    peer.0.store(true, std::sync::atomic::Ordering::SeqCst);
    part_with(&md, &ctx, 1, (0x26, 0x36), 7, E2).unwrap();
    let waits = REMOTE_WINDOW_WAITS.load(std::sync::atomic::Ordering::Relaxed);
    let waited = c7_consume(&md, &ctx, &live).unwrap();
    assert!(waited.stopped, "B's kind 8 waits on A's window");
    assert_eq!(waited.retired_rows, 0);
    assert_eq!(
        state(&md, &ctx, record_of(0x21)),
        ProtectionState::Protected
    );
    assert!(
        REMOTE_WINDOW_WAITS.load(std::sync::atomic::Ordering::Relaxed) > waits,
        "counted"
    );
    ordered(&md, &ctx, &on_a, 0xD1, 10).unwrap();
    peer.0.store(false, std::sync::atomic::Ordering::SeqCst);
    let done = c7_consume(&md, &ctx, &live).unwrap();
    assert!(!done.stopped);
    assert_eq!(done.retired_rows, 0, "A's completion names M1");
    assert_eq!(
        state(&md, &ctx, record_of(0x21)),
        ProtectionState::Protected
    );
    assert_eq!(head_current(&md, &ctx), vec![0xD1 ^ 0x0F; 16]);
    // kind 3: an Aborted upload's gate waits too (nothing stamped)
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    part_with(&md, &ctx, 1, (0x21, 0x31), 7, E1).unwrap();
    abort(&md, &ctx, KEY, 0xA1).unwrap();
    let abort_ts = |md: &Mem| {
        read::<MultipartUpload>(
            md,
            &ctx,
            &MultipartUploadKey {
                bucket: bucket_ctx().bucket,
                upload: upload_id(),
            },
        )
        .unwrap()
        .record
        .abort_ts
    };
    peer.0.store(true, std::sync::atomic::Ordering::SeqCst);
    let waited = c7_consume(&md, &ctx, &live).unwrap();
    assert!(waited.stopped, "the upload gate waits on A's window");
    assert_eq!(
        abort_ts(&md),
        0,
        "nothing stamped while A's row lists the bucket"
    );
    peer.0.store(false, std::sync::atomic::Ordering::SeqCst);
    c7_consume(&md, &ctx, &live).unwrap();
    assert_ne!(abort_ts(&md), 0, "the gate runs once A's row settled");
    // one storage node: no hook, unchanged (the stamp pass runs at once)
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    part_with(&md, &ctx, 1, (0x21, 0x31), 7, E1).unwrap();
    abort(&md, &ctx, KEY, 0xA1).unwrap();
    c7_consume(&md, &ctx, &LiveLeases::default()).unwrap();
    assert_ne!(abort_ts(&md), 0, "one node: no barrier");
}

/// q79 C8a DENY (nv-stx's ruling, conditions 2 and 3): a kind 8 retires nothing when
/// - NAMED: the part row still names the manifest (a replay or an idempotent re-commit): `Some(0)`;
/// - HELD: the upload, aborted, holds a given-up ordered Complete (ruling (c)): consumed (`Some(0)`), counted, left;
/// - DAMAGED: the root is not the one the handoff's digest names: `ERR_INTERNAL`, counted, nothing flipped.
#[test]
fn c8a_a_kind_8_retires_nothing_while_named_held_or_damaged() {
    use crate::pipeline::multipart::tests::{
        E1, E2, abort, create, part_with, seed_bucket, upload_id,
    };
    use crate::pipeline::publication::tests::read;
    use crate::pipeline::reclaim::{
        PART_LEAVES_UNREADABLE, PART_PAGES_HELD, PartReplaced, retire_replaced_part,
    };
    use nv_stx_metadata::authority::{MultipartPartKey, MultipartUploadKey, Record};
    use nv_stx_metadata::records::multipart::{MultipartPart, MultipartUpload, UploadHold};
    use nv_stx_metadata::records::policy_state::Versioning;
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    part_with(&md, &ctx, 1, (0x21, 0x31), 7, E1).unwrap();
    let pk = MultipartPartKey {
        bucket: bucket_ctx().bucket,
        upload: upload_id(),
        part: 1,
    };
    let named = ManifestId::from_bytes(
        read::<MultipartPart>(&md, &ctx, &pk)
            .unwrap()
            .record
            .staged_manifest_id[..]
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let root = read::<nv_stx_metadata::records::record_directory::ManifestPageBody>(
        &md,
        &ctx,
        &page_key(named, 0),
    )
    .unwrap();
    let digest: [u8; 32] = crate::pipeline::publication::sha256(root.record.as_bytes())
        .as_slice()
        .try_into()
        .unwrap();
    let p = |manifest: ManifestId, root_digest: [u8; 32]| PartReplaced {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: generation(0x26),
        upload: upload_id(),
        part_number: 1,
        manifest,
        root_digest,
    };
    let run = |p: &PartReplaced| {
        block_on(retire_replaced_part(
            &md,
            &maintenance(&ctx),
            p,
            &crate::pipeline::reclaim::LiveLeases::default(),
            RETIRED_AT,
            mint(),
        ))
    };
    // NAMED
    assert_eq!(run(&p(named, digest)).unwrap(), Some(0));
    assert_eq!(
        state(&md, &ctx, record_of(0x21)),
        ProtectionState::Protected
    );
    // the part replaced, so the old manifest is no longer named
    part_with(&md, &ctx, 1, (0x26, 0x36), 7, E2).unwrap();
    // DAMAGED: another digest
    let bad_before = PART_LEAVES_UNREADABLE.load(core::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        run(&p(named, [0x5D; 32])).unwrap_err().code(),
        nv_stx_errors::err::ERR_INTERNAL
    );
    assert!(PART_LEAVES_UNREADABLE.load(core::sync::atomic::Ordering::Relaxed) > bad_before);
    assert_eq!(
        state(&md, &ctx, record_of(0x21)),
        ProtectionState::Protected
    );
    // HELD: aborted, then a hold from a given-up ordered Complete
    abort(&md, &ctx, KEY, 0xA1).unwrap();
    let uk = MultipartUploadKey {
        bucket: bucket_ctx().bucket,
        upload: upload_id(),
    };
    let mut u = read::<MultipartUpload>(&md, &ctx, &uk).unwrap().record;
    u.holds = vec![UploadHold {
        commit_id: vec![0xC9; 16],
        order_ts: 50,
    }];
    let k = uk
        .encode(&MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap())
        .unwrap();
    let mut body = Vec::new();
    u.encode_body(&mut body).unwrap();
    {
        let mut st = md.0.lock().unwrap();
        let rev = st.rows.get(&k).map_or(1, |(_, r)| r + 1);
        st.rows.insert(k, (body, rev));
    }
    let held_before = PART_PAGES_HELD.load(core::sync::atomic::Ordering::Relaxed);
    assert_eq!(run(&p(named, digest)).unwrap(), Some(0));
    assert!(PART_PAGES_HELD.load(core::sync::atomic::Ordering::Relaxed) > held_before);
    assert_eq!(
        state(&md, &ctx, record_of(0x21)),
        ProtectionState::Protected
    );
}

/// q79 C8a: kind 8 round-trips; a part number outside 1..=10,000 never encodes and never decodes.
#[test]
fn c8a_kind_8_part_replaced_round_trips_within_its_bounds() {
    use crate::pipeline::gc_handoff::Handoff;
    let h = |part_number: u16| Handoff::PartReplaced {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: generation(0x26),
        upload: nv_stx_types::id::UploadId::from_bytes([0x55; 16]).unwrap(),
        part_number,
        manifest: ManifestId::from_bytes([0x81; 16]).unwrap(),
        root_digest: [0x3C; 32],
    };
    for n in [1u16, 10_000, 7] {
        let b = h(n).encode().unwrap();
        assert_eq!(b[1], 8, "kind 8");
        assert_eq!(Handoff::decode(&b), Some(h(n)));
        assert_eq!(Handoff::decode(&b[..b.len() - 1]), None, "short");
    }
    for n in [0u16, 10_001] {
        assert!(h(n).encode().is_none(), "{n}");
        let mut b = h(1).encode().unwrap();
        let at = b.len() - 32 - 16 - 2;
        b[at..at + 2].copy_from_slice(&n.to_be_bytes());
        assert_eq!(Handoff::decode(&b), None, "{n}");
    }
}

/// q79 C7: kind 7 round-trips; a part number outside 1..=10,000 or a leaf count of 0 or above 509 never encodes, and
/// never decodes (a payload edited to carry one is `None`, never a default).
#[test]
fn c7_kind_7_part_staged_pages_round_trips_within_its_bounds() {
    use crate::pipeline::gc_handoff::Handoff;
    let h = |part_number: u16, leaves: u16| Handoff::PartStagedPages {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: generation(0x21),
        upload: nv_stx_types::id::UploadId::from_bytes([0x55; 16]).unwrap(),
        part_number,
        manifest: ManifestId::from_bytes([0x81; 16]).unwrap(),
        lease: nv_stx_types::id::StagingLeaseId::from_bytes([0x4E; 16]).unwrap(),
        leaves,
    };
    for (n, l) in [(1u16, 1u16), (10_000, 509), (7, 80)] {
        let b = h(n, l).encode().unwrap();
        assert_eq!(b[1], 7, "kind 7");
        assert_eq!(Handoff::decode(&b), Some(h(n, l)));
    }
    for (n, l) in [(0u16, 3u16), (10_001, 3), (1, 0), (1, 510)] {
        assert!(h(n, l).encode().is_none(), "{n} {l}");
        let mut b = h(1, 3).encode().unwrap();
        let at = b.len() - 2 - 16 - 16 - 2;
        b[at..at + 2].copy_from_slice(&n.to_be_bytes());
        let end = b.len() - 2;
        b[end..].copy_from_slice(&l.to_be_bytes());
        assert_eq!(Handoff::decode(&b), None, "{n} {l}");
    }
}

/// S4.12 M3: names `record` (a data member, its row already published) as member 0 of a k = 1, m = 1 stripe `stripe`
/// whose descriptor lists `data` as its data member and `parity` as its parity member, and writes the parity's
/// directory entry (a copy of `record`'s, member 1) and the descriptor row, as an erasure-coded publication would.
#[cfg(feature = "ec-provisional")]
fn stamp_stripe(
    md: &Mem,
    ctx: &RequestContext,
    record: RecordId,
    stripe: [u8; 16],
    data: RecordId,
    parity: RecordId,
) {
    stamp_stripe_with(md, ctx, record, stripe, data, parity, false);
}

/// [`stamp_stripe`], its descriptor (S4.12b C2b-2) a sealed stripe's tagged v2 one when `tagged`.
#[cfg(feature = "ec-provisional")]
fn stamp_stripe_with(
    md: &Mem,
    ctx: &RequestContext,
    record: RecordId,
    stripe: [u8; 16],
    data: RecordId,
    parity: RecordId,
    tagged: bool,
) {
    use nv_stx_format::stripe::{
        CODING_MATRIX_VERSION_1, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, STRIPE_AUTH_TAG_LEN,
        StripeAuthKey, StripeDescriptorV1, StripeFragment, StripeMember, encode_stripe_descriptor,
        encode_stripe_descriptor_v2,
    };
    use nv_stx_metadata::authority::StripeDescriptorKey;
    use nv_stx_metadata::records::record_directory::{StripeDescriptorBody, StripeRef};
    let mut entry = row(md, ctx, record);
    entry.stripe = Some(StripeRef {
        stripe_id: stripe.to_vec(),
        member_index: 0,
    });
    raw_put(md, ctx, &dir_key(record), &entry);
    let parity_entry = RecordDirectoryEntry {
        record_id: parity.as_bytes().to_vec(),
        stripe: Some(StripeRef {
            stripe_id: stripe.to_vec(),
            member_index: 1,
        }),
        ..entry
    };
    raw_put(md, ctx, &dir_key(parity), &parity_entry);
    let member = |r: RecordId, i: u8| StripeMember {
        record_id: *r.as_bytes(),
        group_offset: u64::from(i) * 5,
        span: 5,
    };
    let d = StripeDescriptorV1 {
        k: 1,
        m: 1,
        coding_scheme: CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
        coding_matrix_version: CODING_MATRIX_VERSION_1,
        stripe_id: stripe,
        tenant_id: [1; 16],
        namespace_id: [2; 16],
        security_domain_id: [15; 16],
        stripe_generation: 1,
        topology_generation: 1,
        stripe_data_length: 5,
        fragment_length: 5,
        members: vec![member(data, 0), member(parity, 1)],
        fragments: vec![
            StripeFragment {
                fragment_index: 0,
                fragment_crc32c: 7,
            },
            StripeFragment {
                fragment_index: 1,
                fragment_crc32c: 7,
            },
        ],
        group_sha256: [9; 32],
    };
    let descriptor = if tagged {
        let key = StripeAuthKey {
            key_id: [0x4b; 16],
            key_version: 1,
        };
        encode_stripe_descriptor_v2(&d, key, |_| Ok::<_, ()>([0x7a; STRIPE_AUTH_TAG_LEN]))
            .unwrap()
            .unwrap()
    } else {
        encode_stripe_descriptor(&d).unwrap()
    };
    raw_put(
        md,
        ctx,
        &StripeDescriptorKey {
            stripe: nv_stx_types::id::EcGroupId::from_bytes(stripe).unwrap(),
        },
        &StripeDescriptorBody::new(descriptor).unwrap(),
    );
}

/// S4.12 M3 (cargo feature `ec-provisional`): an erasure-coded version's parity records, which no manifest names, retire
/// with it. ALLOW: version 0x41's record is the data member of its stripe, so retiring 0x41 flips its record and the
/// stripe's parity record (2 rows). DENY: version 0x42's record names a stripe whose descriptor lists another record
/// (0x41's) as its data member: the version does not own that stripe, so retiring 0x42 flips its own record only and
/// the parity stays `Protected`. PRESERVE: the current version 0x43's record stays `Protected`.
#[cfg(feature = "ec-provisional")]
#[test]
fn m3_a_retired_versions_parity_retires_only_with_a_stripe_it_owns() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    for g in [0x41, 0x42, 0x43] {
        put(&md, &ctx, g);
    }
    let (owned, foreign) = (
        RecordId::from_bytes([0xD1; 16]).unwrap(),
        RecordId::from_bytes([0xD2; 16]).unwrap(),
    );
    stamp_stripe(
        &md,
        &ctx,
        record_of(0x41),
        [0xEA; 16],
        record_of(0x41),
        owned,
    );
    stamp_stripe(
        &md,
        &ctx,
        record_of(0x42),
        [0xEB; 16],
        record_of(0x41),
        foreign,
    );
    let scope = maintenance(&ctx);
    let retire_g = |g| {
        block_on(retire(
            &md,
            &scope,
            &superseded(g, None),
            RETIRED_AT,
            mint(),
        ))
        .unwrap()
    };
    assert_eq!(retire_g(0x41), 2, "0x41's record and its stripe's parity");
    assert_eq!(state(&md, &ctx, record_of(0x41)), ProtectionState::Retiring);
    assert_eq!(state(&md, &ctx, owned), ProtectionState::Retiring);
    assert_eq!(retire_g(0x42), 1, "0x42's own record only");
    assert_eq!(state(&md, &ctx, record_of(0x42)), ProtectionState::Retiring);
    assert_eq!(
        state(&md, &ctx, foreign),
        ProtectionState::Protected,
        "a stripe the version does not own keeps its parity"
    );
    assert_eq!(
        state(&md, &ctx, record_of(0x43)),
        ProtectionState::Protected
    );
}

/// S4.12b C2b-2 (cargo feature `ec-provisional`): a sealed stripe's descriptor is a tagged v2 one, and its parity
/// retires with the version that owns it as a raw stripe's does. ALLOW: version 0x44's record is the data member of a
/// stripe with a v2 descriptor, so retiring 0x44 flips its record and the parity (2 rows). DENY: version 0x45's record
/// names a v2 stripe whose data member is 0x44's: the parity stays `Protected`. Before C2b-2 the v2 descriptor did not
/// decode for reclamation and the owned parity was never freed.
#[cfg(feature = "ec-provisional")]
#[test]
fn c2b2_a_sealed_stripes_tagged_descriptor_frees_its_parity_with_its_owner() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    for g in [0x44, 0x45, 0x46] {
        put(&md, &ctx, g);
    }
    let (owned, foreign) = (
        RecordId::from_bytes([0xD4; 16]).unwrap(),
        RecordId::from_bytes([0xD5; 16]).unwrap(),
    );
    stamp_stripe_with(
        &md,
        &ctx,
        record_of(0x44),
        [0xEE; 16],
        record_of(0x44),
        owned,
        true,
    );
    stamp_stripe_with(
        &md,
        &ctx,
        record_of(0x45),
        [0xEF; 16],
        record_of(0x44),
        foreign,
        true,
    );
    let scope = maintenance(&ctx);
    let retire_g = |g| {
        block_on(retire(
            &md,
            &scope,
            &superseded(g, None),
            RETIRED_AT,
            mint(),
        ))
        .unwrap()
    };
    assert_eq!(
        retire_g(0x44),
        2,
        "0x44's record and its sealed stripe's parity"
    );
    assert_eq!(state(&md, &ctx, owned), ProtectionState::Retiring);
    assert_eq!(retire_g(0x45), 1, "0x45's own record only");
    assert_eq!(
        state(&md, &ctx, foreign),
        ProtectionState::Protected,
        "a sealed stripe the version does not own keeps its parity"
    );
}

/// S4.12 B1 (plan review M-2, cargo feature `ec-provisional`): a multipart object whose parts mix copied and coded parts
/// frees every coded part's parity, part by part. Version 0x51 is a 2-part ASSEMBLY: part 0's records are plain (the
/// lowest record IDs of the object, so the M3 rule, which let the lowest ID decide for the whole version, found no
/// stripe), part 1's first record is the data member of a stripe with one parity record. ALLOW: retiring 0x51 flips its
/// four part records and that parity record (5 rows), and drops the stripe's StripeDescriptor `0x25` row once every
/// member is `Retiring`; running it again flips and drops nothing and fails nothing (the missing descriptor of a retired
/// stripe is not a fault). PRESERVE: the current version 0x52's own stripe keeps its parity `Protected` and its `0x25`
/// row.
#[cfg(feature = "ec-provisional")]
#[test]
fn b1_a_retired_assemblys_coded_part_frees_its_parity_behind_a_plain_part_and_drops_its_descriptor()
{
    use nv_stx_metadata::authority::StripeDescriptorKey;
    use nv_stx_metadata::records::record_directory::StripeDescriptorBody;
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, 0x51);
    let (records, _, _) = make_paged(&md, &ctx, 0x51, 2, 509);
    assert_eq!(put(&md, &ctx, 0x52).superseded, Some(generation(0x51)));
    let (coded, parity) = (part_record(1, 0), RecordId::from_bytes([0xD5; 16]).unwrap());
    assert!(
        records.iter().all(|r| *r >= part_record(0, 0)) && part_record(0, 0) < coded,
        "harness: the plain part's records are the object's lowest"
    );
    stamp_stripe(&md, &ctx, coded, [0xEC; 16], coded, parity);
    let live_parity = RecordId::from_bytes([0xD6; 16]).unwrap();
    stamp_stripe(
        &md,
        &ctx,
        record_of(0x52),
        [0xED; 16],
        record_of(0x52),
        live_parity,
    );
    let descriptor = |b: u8| {
        read::<StripeDescriptorBody>(
            &md,
            &ctx,
            &StripeDescriptorKey {
                stripe: nv_stx_types::id::EcGroupId::from_bytes([b; 16]).unwrap(),
            },
        )
    };
    let scope = maintenance(&ctx);
    let retire_51 = || {
        block_on(retire(
            &md,
            &scope,
            &superseded(0x51, None),
            RETIRED_AT,
            mint(),
        ))
        .unwrap()
    };
    assert_eq!(
        retire_51(),
        5,
        "four part records and the coded part's parity"
    );
    for r in records.iter().chain([&parity]) {
        assert_eq!(state(&md, &ctx, *r), ProtectionState::Retiring, "{r:?}");
    }
    assert!(
        descriptor(0xEC).is_none(),
        "the retired stripe's 0x25 row is dropped"
    );
    assert_eq!(retire_51(), 0, "idempotent: nothing left to flip");
    assert_eq!(
        state(&md, &ctx, live_parity),
        ProtectionState::Protected,
        "the current version's parity"
    );
    assert!(
        descriptor(0xED).is_some(),
        "the current version's 0x25 row stays"
    );
}

/// S4.3 slice 2, the moved rule: the current version's record also sits in segment 9, but its `Protected` row names
/// segment [`ROW_SEGMENT`] (a compaction switched it there), so the copy in segment 9 is stale. KEPT: before the grace
/// from its first moved sighting, and always without the orphan arm (no clock). TAKEN: at the grace, proposed and
/// unlinked under the locked recheck; the row is untouched. Falsifier: without `moved` the copy pins segment 9 forever.
#[test]
fn s43_a_copy_whose_row_names_another_segment_is_reclaimed_after_the_grace() {
    let ctx = context();
    let md = Mem::default();
    three_versions(&md, &ctx);
    let live_record = record_of(0x43);
    let store = FakeStore {
        segments: vec![segment(9, &[live_record], true)],
        ..FakeStore::default()
    };
    let (live, clock) = (LiveLeases::default(), OrphanClock::default());
    let o = Orphans {
        live: &live,
        clock: &clock,
        grace_ms: GRACE,
    };
    let (scope, read, rc) = (
        maintenance(&ctx),
        store_scope(StoreOps::READ),
        store_scope(StoreOps::RECLAIM),
    );
    let first = RETIRED_AT + DELAY;
    assert!(
        block_on(plan_sweep(
            &md,
            &store,
            &scope,
            &read,
            first + 100 * GRACE,
            DELAY,
            None
        ))
        .unwrap()
        .is_empty(),
        "no orphan arm, no clock: a moved copy is kept"
    );
    assert!(
        block_on(plan_sweep(
            &md,
            &store,
            &scope,
            &read,
            first,
            DELAY,
            Some(o)
        ))
        .unwrap()
        .is_empty(),
        "first moved sighting: kept"
    );
    assert!(
        block_on(plan_sweep(
            &md,
            &store,
            &scope,
            &read,
            first + GRACE - 1,
            DELAY,
            Some(o)
        ))
        .unwrap()
        .is_empty(),
        "inside the grace: kept"
    );
    let plan = block_on(plan_sweep(
        &md,
        &store,
        &scope,
        &read,
        first + GRACE,
        DELAY,
        Some(o),
    ))
    .unwrap();
    assert_eq!(plan.len(), 1, "at the grace: proposed");
    assert!(
        block_on(apply_sweep(
            &md,
            &store,
            &scope,
            &rc,
            &plan[0],
            first + GRACE,
            DELAY,
            Some(o)
        ))
        .unwrap(),
        "the stale copy's segment is unlinked"
    );
    assert_eq!(
        state(&md, &ctx, live_record),
        ProtectionState::Protected,
        "the row, which names the live copy, is untouched"
    );
}

/// S4.32 S6r part 2 (M1, XO MAJOR): a record a C4 peer stage on this node pins ([`StagePins`]) is never taken, as a
/// moved copy or as an orphan, however long past the grace (a stale sighting included), in the plan and again under the
/// lock in the apply; once the pin is released the same copy is taken as before.
/// - DENY (moved): segment 9 holds a copy of 0x43 whose row names [`ROW_SEGMENT`] (a re-protect copy its coordinator has
///   not committed): sighted, then due, then pinned: never proposed; and a proposal made before the pin is refused under
///   the lock (nothing unlinked).
/// - DENY (orphan): a row-less record on an ended lease, pinned: never proposed.
/// - ALLOW: the pins dropped (the stage abandoned), both segments are proposed and the moved one unlinked.
///
/// Falsifier: without the pin checks in `moved_taken` and `taken`, the DENY plans propose both segments and the apply
/// unlinks segment 9.
#[test]
fn s432_s6r_a_pinned_record_is_never_taken_moved_or_orphan() {
    let ctx = context();
    let md = Mem::default();
    three_versions(&md, &ctx);
    let live_record = record_of(0x43);
    let stray = orphan(0x0A);
    let store = FakeStore {
        segments: vec![
            segment(9, &[live_record], true),
            with_leases(6, &[(stray, lease(0x5A))]),
        ],
        ..FakeStore::default()
    };
    let (live, clock) = (LiveLeases::default(), OrphanClock::default());
    let o = Orphans {
        live: &live,
        clock: &clock,
        grace_ms: GRACE,
    };
    let (scope, read, rc) = (
        maintenance(&ctx),
        store_scope(StoreOps::READ),
        store_scope(StoreOps::RECLAIM),
    );
    let first = RETIRED_AT + DELAY;
    let plan = |t| block_on(plan_sweep(&md, &store, &scope, &read, t, DELAY, Some(o))).unwrap();
    assert!(plan(first).is_empty(), "first sightings: kept");
    // a proposal made while nothing was pinned (the stale sighting is due)
    let due = plan(first + GRACE);
    assert_eq!(due.len(), 2, "harness: unpinned, both are due: {due:?}");
    let pins = live.stage_pins();
    let pin = pins.pin(&[live_record, stray], Duration::from_secs(600));
    assert!(live.is_pinned(live_record) && live.is_pinned(stray));
    assert!(
        plan(first + 100 * GRACE).is_empty(),
        "pinned: neither the moved copy nor the orphan is proposed"
    );
    for d in &due {
        assert!(
            !block_on(apply_sweep(
                &md,
                &store,
                &scope,
                &rc,
                d,
                first + 100 * GRACE,
                DELAY,
                Some(o)
            ))
            .unwrap(),
            "a proposal made before the pin is refused under the lock"
        );
    }
    assert!(
        store.reclaimed.lock().unwrap().is_empty(),
        "nothing unlinked while pinned"
    );
    // a pin whose time ended holds nothing
    let short = pins.pin(&[live_record], Duration::ZERO);
    assert!(!short.holds());
    drop(pin);
    assert!(!live.is_pinned(live_record), "an ended pin holds nothing");
    drop(short);
    assert_eq!(pins.pinned(), 0);
    // ALLOW: released (the stage abandoned), the same copies are taken
    let due = plan(first + 101 * GRACE);
    assert_eq!(due.len(), 2, "released: both proposed");
    let moved = due
        .iter()
        .find(|d| d.records == vec![live_record])
        .expect("the moved copy's segment");
    assert!(
        block_on(apply_sweep(
            &md,
            &store,
            &scope,
            &rc,
            moved,
            first + 101 * GRACE,
            DELAY,
            Some(o)
        ))
        .unwrap(),
        "released: the stale copy's segment is unlinked"
    );
    assert_eq!(
        state(&md, &ctx, live_record),
        ProtectionState::Protected,
        "the row is untouched"
    );
}

/// S4.3 slice 2, XO-promoted review M1: a compacted source holding k = 3 moved copies (each `Protected` row names its
/// copy in segment [`ROW_SEGMENT`]) frees after ONE grace from the pass that first sees it, not one grace per copy. The
/// first pass sights every copy (the sweep reads on past a moved copy not yet due); inside the grace the source is kept;
/// at the grace it is proposed and unlinked under the locked recheck. Falsifier: with the sweep stopping at the first
/// moved copy not yet due, only that copy is sighted, the second and third start their grace a pass later each, and the
/// source is not proposed at `first + GRACE`.
#[test]
fn s43_a_compacted_source_with_three_moved_copies_frees_after_one_grace() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let copies: Vec<RecordId> = [0x44, 0x45, 0x46]
        .into_iter()
        .map(|g| {
            put(&md, &ctx, g);
            record_of(g)
        })
        .collect();
    for r in &copies {
        assert_eq!(
            state(&md, &ctx, *r),
            ProtectionState::Protected,
            "harness: a live row"
        );
    }
    let store = FakeStore {
        segments: vec![segment(9, &copies, true)],
        ..FakeStore::default()
    };
    let (live, clock) = (LiveLeases::default(), OrphanClock::default());
    let o = Orphans {
        live: &live,
        clock: &clock,
        grace_ms: GRACE,
    };
    let (scope, read, rc) = (
        maintenance(&ctx),
        store_scope(StoreOps::READ),
        store_scope(StoreOps::RECLAIM),
    );
    let first = 10_000;
    let plan = |t| block_on(plan_sweep(&md, &store, &scope, &read, t, DELAY, Some(o))).unwrap();
    assert!(plan(first).is_empty(), "first sighting: kept");
    assert!(plan(first + GRACE - 1).is_empty(), "inside the grace: kept");
    let due = plan(first + GRACE);
    assert_eq!(
        due.len(),
        1,
        "one grace after the first pass: the source is proposed"
    );
    assert_eq!(due[0].records, copies);
    assert!(
        block_on(apply_sweep(
            &md,
            &store,
            &scope,
            &rc,
            &due[0],
            first + GRACE,
            DELAY,
            Some(o)
        ))
        .unwrap(),
        "the source is unlinked"
    );
    for r in &copies {
        assert_eq!(
            state(&md, &ctx, *r),
            ProtectionState::Protected,
            "every row is untouched"
        );
    }
}

/// One namespace's clock serves every pool's sweep. A copy moved to another pool (segment 9 here, every row naming its
/// copy in [`ROW_SEGMENT`]) is sighted by its own allocation's pass, and another allocation's pass in between keeps that
/// sighting, so the source frees one grace after it. Falsifier: pruning the moved sightings to each pass's own restarts
/// the grace on every pass of the other pool, and the source is never proposed.
#[test]
fn another_pools_pass_keeps_a_moved_copys_sighting() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let copies: Vec<RecordId> = [0x47, 0x48]
        .into_iter()
        .map(|g| {
            put(&md, &ctx, g);
            record_of(g)
        })
        .collect();
    let source = FakeStore {
        segments: vec![segment(9, &copies, true)],
        ..FakeStore::default()
    };
    let other = FakeStore {
        segments: vec![with_leases(6, &[(orphan(0x09), lease(0x53))])],
        ..FakeStore::default()
    };
    let (live, clock) = (LiveLeases::default(), OrphanClock::default());
    let o = Orphans {
        live: &live,
        clock: &clock,
        grace_ms: GRACE,
    };
    let scope = maintenance(&ctx);
    let (read, read_other) = (
        store_scope(StoreOps::READ),
        store_scope_on(StoreOps::READ, 0xB1),
    );
    let first = 20_000;
    let plan = |store: &FakeStore, read: &StoreScope, t| {
        block_on(plan_sweep(&md, store, &scope, read, t, DELAY, Some(o))).unwrap()
    };
    assert!(
        plan(&source, &read, first).is_empty(),
        "first sighting: kept"
    );
    assert!(
        plan(&other, &read_other, first + 1).is_empty(),
        "the other pool's pass"
    );
    assert!(
        plan(&other, &read_other, first + GRACE - 1).is_empty(),
        "the other pool's pass"
    );
    let due = plan(&source, &read, first + GRACE);
    assert_eq!(
        due.len(),
        1,
        "one grace after the first sighting: the source is proposed"
    );
    assert_eq!(due[0].records, copies);
}

/// S4.4 slice 1 (SEAM-24 INV-BAK-05, SEAM-05 INV-IO-41): while a reclaim floor exists (a backup's unfinished checkpoint
/// may still read an old locator), nothing is compacted and no moved copy is taken. A moved copy carries no retirement
/// time to compare with the floor, so the floor's mere presence keeps it.
/// - DENY (compaction): segment [`ROW_SEGMENT`] holds two dead records (0x41, 0x42, retiring past the delay and at or
///   below the floor) and one live relocatable record (0x43): with a floor, no compaction is proposed.
/// - DENY (moved): segment 9 holds a stale copy of 0x43 (its row names [`ROW_SEGMENT`]): with a floor it is never
///   proposed, however long past the grace; and a proposal made with no floor, its sighting due, is refused under the
///   lock once a floor exists (nothing unlinked).
/// - ALLOW: with no floor, the same segment is proposed for compaction with its live record and bytes, and the stale
///   copy is proposed one grace after its first sighting and unlinked.
///
/// Falsifier: without the plan's floor guard the DENY plans equal the ALLOW plans; without the lock's, the due proposal
/// is unlinked under the floor.
#[test]
fn s44_a_reclaim_floor_stops_compaction_and_keeps_moved_copies() {
    let ctx = context();
    let md = Mem::default();
    three_versions(&md, &ctx);
    let (r41, r42, r43) = (record_of(0x41), record_of(0x42), record_of(0x43));
    let (scope, read, rc) = (
        maintenance(&ctx),
        store_scope(StoreOps::READ),
        store_scope(StoreOps::RECLAIM),
    );
    let now = RETIRED_AT + DELAY;
    let floor = Some(u64::MAX);
    // compaction
    let mostly_dead = FakeStore {
        segments: vec![segment(ROW_SEGMENT, &[r41, r42, r43], true)],
        ..FakeStore::default()
    };
    let plan = |floor| {
        block_on(plan_pass_floored(
            &md,
            &mostly_dead,
            &scope,
            &read,
            now,
            DELAY,
            None,
            true,
            FloorSource::Given(floor),
            0,
        ))
        .unwrap()
    };
    let denied = plan(floor);
    assert!(denied.compact.is_empty(), "DENY: a floor, no compaction");
    assert!(denied.dead.is_empty(), "a live record keeps the segment");
    let allowed = plan(None);
    assert_eq!(allowed.compact.len(), 1, "ALLOW: no floor, compacted");
    let c = &allowed.compact[0];
    assert_eq!(c.segment.segment_id, [ROW_SEGMENT; 16]);
    assert_eq!(
        c.live.iter().map(|l| l.record_id).collect::<Vec<_>>(),
        vec![r43]
    );
    assert_eq!((c.dead, c.live_bytes), (2, 8192));
    // moved copies
    let stale = FakeStore {
        segments: vec![segment(9, &[r43], true)],
        ..FakeStore::default()
    };
    let (live, clock) = (LiveLeases::default(), OrphanClock::default());
    let o = Orphans {
        live: &live,
        clock: &clock,
        grace_ms: GRACE,
    };
    let sweep = |t, floor| {
        block_on(plan_pass_floored(
            &md,
            &stale,
            &scope,
            &read,
            t,
            DELAY,
            Some(o),
            true,
            FloorSource::Given(floor),
            0,
        ))
        .unwrap()
        .dead
    };
    for t in [now, now + GRACE, now + 100 * GRACE] {
        assert!(
            sweep(t, floor).is_empty(),
            "DENY: a floor keeps the copy at {t}"
        );
    }
    let t = now + 200 * GRACE;
    assert!(
        sweep(t, None).is_empty(),
        "ALLOW: first sighting with no floor"
    );
    let due = sweep(t + GRACE, None);
    assert_eq!(due.len(), 1, "ALLOW: one grace later, proposed");
    assert!(
        !block_on(apply_sweep_floored(
            &md,
            &stale,
            &scope,
            &rc,
            &due[0],
            t + GRACE,
            DELAY,
            Some(o),
            FloorSource::Given(floor)
        ))
        .unwrap(),
        "DENY: a floor that appeared after the plan refuses the due proposal under the lock"
    );
    assert!(
        stale.reclaimed.lock().unwrap().is_empty(),
        "nothing unlinked"
    );
    assert!(
        block_on(apply_sweep_floored(
            &md,
            &stale,
            &scope,
            &rc,
            &due[0],
            t + GRACE,
            DELAY,
            Some(o),
            FloorSource::Given(None)
        ))
        .unwrap(),
        "ALLOW: the stale copy's segment is unlinked"
    );
    assert_eq!(state(&md, &ctx, r43), ProtectionState::Protected);
}

/// q79 C8c (nv-stx's SEAM-05 rulings (a)-(c) and the direct-retire rules of 13 November 2026): an Aborted upload holding
/// a given-up ordered Complete records a paged part attempt no row names (kind 7 meets Held) on its own row; the gate
/// drops the hold only on a terminal marker and then retires the recorded attempt directly.
/// - DENY (c): an absent marker keeps the hold; nothing retires and the attempt stays listed.
/// - DENY (a): `Committed` with no completion of that commit recorded keeps the hold, is counted, retires nothing.
/// - DENY rule 3: the last hold dropped and a new hold added before the attempts pass: nothing retires, the attempt
///   stays listed, and the pass answers the wake (`HeldAgain`).
/// - ALLOW: `Abandoned` (the S6.23 DELETE withdrawal) drops the hold; the attempt's 40 leaf records retire and it is
///   unlisted; a published version of the same key (another write) survives: only the upload's own list is read.
///
/// Before C8c a hold was never dropped, so these leaves stayed `Protected` for good.
#[test]
fn c8c_a_terminal_marker_clears_the_hold_and_the_gate_retires_the_attempts_recorded_while_held() {
    use crate::pipeline::multipart::tests::c7::{big_case, commit_big, leaf_commits};
    use crate::pipeline::multipart::tests::{abort, create, page_key_in, seed_bucket, upload_id};
    use crate::pipeline::reclaim::{HOLDS_COMMITTED_UNRECORDED, LiveLeases};
    use nv_stx_metadata::authority::{MultipartUploadKey, PublicationMarkerKey, Record};
    use nv_stx_metadata::records::multipart::{MultipartUpload, UploadHold};
    use nv_stx_metadata::records::policy_state::Versioning;
    use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
    let ctx = context();
    let md = Mem::default();
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let big = big_case();
    // the part commit fails after its leaves are staged: no row names them (a page in the way of leaf 4)
    let stray = crate::pipeline::publication::staged_manifest(
        &crate::pipeline::publication::tests::Case::new(0x2A, 0x3A, &[5]).req(&ctx),
    )
    .unwrap()
    .page;
    let k = page_key_in(KEY, big.manifest, 4).encode(&scope).unwrap();
    let mut body = Vec::new();
    stray.encode_body(&mut body).unwrap();
    md.0.lock().unwrap().rows.insert(k, (body, 1));
    assert!(commit_big(&md, &ctx, &big, 1, &leaf_commits(3, 0xD4)).is_err());
    abort(&md, &ctx, KEY, 0xA1).unwrap();
    let uk = MultipartUploadKey {
        bucket: bucket_ctx().bucket,
        upload: upload_id(),
    };
    let raw = |k: Vec<u8>, body: Vec<u8>| {
        let mut st = md.0.lock().unwrap();
        let rev = st.rows.get(&k).map_or(1, |(_, r)| r + 1);
        st.rows.insert(k, (body, rev));
    };
    let upload = || read::<MultipartUpload>(&md, &ctx, &uk).unwrap().record;
    let set_holds = |holds: Vec<UploadHold>| {
        let mut u = upload();
        u.holds = holds;
        let mut body = Vec::new();
        u.encode_body(&mut body).unwrap();
        raw(uk.encode(&scope).unwrap(), body);
    };
    let held = CommitId::from_bytes([0xC9; 16]).unwrap();
    let hold = |c: CommitId| UploadHold {
        commit_id: c.as_bytes().to_vec(),
        order_ts: 50,
    };
    let set_marker = |outcome: MarkerOutcome| {
        let m = PublicationMarker {
            commit_id: held.as_bytes().to_vec(),
            outcome: outcome as i32,
            bucket_id: bucket_ctx().bucket.as_bytes().to_vec(),
            key: KEY.to_vec(),
            generation: vec![0x6A; 16],
            expires_after_ns: 0,
        };
        let k = PublicationMarkerKey::Object {
            bucket: bucket_ctx().bucket,
            key: ObjectKey::from_wire_bytes(KEY).unwrap(),
            commit: held,
        };
        let mut body = Vec::new();
        m.encode_body(&mut body).unwrap();
        raw(k.encode(&scope).unwrap(), body);
    };
    set_holds(vec![hold(held)]);
    // another write of the key: a published version, which no gate pass of this upload may touch
    put(&md, &ctx, 0x6C);
    let leaves = |md: &Mem| -> Vec<ProtectionState> {
        big.receipts
            .iter()
            .map(|r| state(md, &ctx, r.record_id))
            .collect()
    };
    // kind 7 meets Held: recorded on the upload's own row, consumed
    let done = c7_consume(&md, &ctx, &LiveLeases::default()).unwrap();
    assert!(!done.stopped);
    assert_eq!(upload().held_attempts.len(), 1, "the attempt is recorded");
    assert_eq!(
        upload().held_attempts[0].manifest_id,
        big.manifest.as_bytes()
    );
    let u = aborted_upload(0xA1);
    let gate = |md: &Mem| {
        block_on(reclaim_upload(
            md,
            &maintenance(&ctx),
            &u,
            &LiveLeases::default(),
            u64::MAX,
            RETIRED_AT,
            mint(),
        ))
        .unwrap()
    };
    let kept = |why: &str| {
        assert_eq!(upload().holds.len(), 1, "{why}: the hold is kept");
        assert_eq!(
            upload().held_attempts.len(),
            1,
            "{why}: the attempt stays listed"
        );
        assert!(
            leaves(&md).iter().all(|s| *s == ProtectionState::Protected),
            "{why}: nothing retires"
        );
    };
    // DENY (c): no marker
    assert_eq!(gate(&md), Some(0));
    kept("absent marker");
    // DENY (a): Committed, no completion recorded
    set_marker(MarkerOutcome::Committed);
    let faults = HOLDS_COMMITTED_UNRECORDED.load(core::sync::atomic::Ordering::Relaxed);
    assert_eq!(gate(&md), Some(0));
    kept("committed without its completion");
    assert!(HOLDS_COMMITTED_UNRECORDED.load(core::sync::atomic::Ordering::Relaxed) > faults);
    // DENY rule 3: the hold dropped, a new one taken before the attempts pass (the pass's list read before it)
    set_marker(MarkerOutcome::Abandoned);
    set_holds(Vec::new());
    let listed = upload().held_attempts;
    set_holds(vec![hold(CommitId::from_bytes([0xCA; 16]).unwrap())]);
    let again = block_on(retire_held_attempts(
        &md,
        &maintenance(&ctx),
        &u,
        &listed,
        &LiveLeases::default(),
        RETIRED_AT,
        &mut mint(),
    ))
    .unwrap();
    assert_eq!(again, Attempts::HeldAgain);
    kept("held again");
    // ALLOW: Abandoned clears the hold, and the gate retires the recorded attempt
    set_holds(vec![hold(held)]);
    let flipped = gate(&md);
    assert!(flipped.is_some(), "{flipped:?}");
    assert!(upload().holds.is_empty(), "the Abandoned hold is dropped");
    assert!(upload().held_attempts.is_empty(), "the attempt is unlisted");
    assert!(
        leaves(&md).iter().all(|s| *s == ProtectionState::Retiring),
        "the attempt's 40 leaf records retire: {:?}",
        leaves(&md)
    );
    assert_eq!(
        state(&md, &ctx, record_of(0x6C)),
        ProtectionState::Protected,
        "another write of the key survives"
    );
}

/// q79 C8b: kind 9 `AnsweredPartStagedPages` round-trips (kind 7's fields then the part's commit), and its bounds are
/// kind 7's; a zero commit or a short payload decodes as `None`.
#[test]
fn c8b_kind_9_answered_part_staged_pages_round_trips_within_its_bounds() {
    use crate::pipeline::gc_handoff::Handoff;
    let h = |part_number: u16, leaves: u16| Handoff::AnsweredPartStagedPages {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: generation(0x21),
        upload: nv_stx_types::id::UploadId::from_bytes([0x55; 16]).unwrap(),
        part_number,
        manifest: ManifestId::from_bytes([0x81; 16]).unwrap(),
        lease: nv_stx_types::id::StagingLeaseId::from_bytes([0x4E; 16]).unwrap(),
        leaves,
        commit: CommitId::from_bytes([0x31; 16]).unwrap(),
    };
    for (n, l) in [(1u16, 1u16), (10_000, 509), (7, 80)] {
        let b = h(n, l).encode().unwrap();
        assert_eq!(b[1], 9, "kind 9");
        assert_eq!(Handoff::decode(&b), Some(h(n, l)));
        assert_eq!(Handoff::decode(&b[..b.len() - 1]), None, "short");
        let mut z = b.clone();
        let end = z.len();
        z[end - 16..].fill(0);
        assert_eq!(Handoff::decode(&z), None, "zero commit");
    }
    for (n, l) in [(0u16, 3u16), (10_001, 3), (1, 0), (1, 510)] {
        assert!(h(n, l).encode().is_none(), "{n} {l}");
    }
}

/// q79 C8b (lane nv-stx's SEAM-05 ruling of 13 November 2026): an ANSWERED part's staged leaves retire only once its
/// own marker is terminal and nothing names its manifest.
/// - ABSENT: the part's staging stopped after its leaves (a stray page 4 refuses its commit): its marker is absent, so
///   kind 9 is consumed as a skip (counted), the cursor moves on, and the 40 leaf records stay Protected.
/// - ORPHANED: the part publishes after its upload was aborted: the marker alone commits, with a second kind 9 in that
///   same transaction; consumed, the 40 records retire, exactly once (the first kind 9 flips nothing more).
/// - COMPLETED: the part is stored and the upload completed over it: its kind 9 consumed, nothing flips.
#[test]
fn c8b_an_answered_parts_leaves_retire_only_once_its_marker_is_terminal() {
    use crate::pipeline::gc_handoff::Handoff;
    use crate::pipeline::multipart::PartFate;
    use crate::pipeline::multipart::tests::c7::{big_case, commit_big_ordered, leaf_commits};
    use crate::pipeline::multipart::tests::{
        E1, abort, complete, create, page_key_in, seed_bucket,
    };
    use crate::pipeline::publication::tests::handoffs;
    use crate::pipeline::reclaim::{ANSWERED_PART_SKIPS, LiveLeases};
    use ProtectionState::{Protected, Retiring};
    use nv_stx_metadata::records::policy_state::Versioning;
    for case in ["absent", "orphaned", "completed"] {
        let ctx = context();
        let md = Mem::default();
        seed_bucket(&md, &ctx, Versioning::Unversioned);
        create(&md, &ctx, KEY).unwrap();
        let big = big_case();
        let leaves = leaf_commits(3, 0xD4);
        match case {
            "absent" => {
                let stray = crate::pipeline::publication::staged_manifest(
                    &crate::pipeline::publication::tests::Case::new(0x2A, 0x3A, &[5]).req(&ctx),
                )
                .unwrap()
                .page;
                let k = page_key_in(KEY, big.manifest, 4)
                    .encode(&MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap())
                    .unwrap();
                let mut body = Vec::new();
                stray.encode_body(&mut body).unwrap();
                md.0.lock().unwrap().rows.insert(k, (body, 1));
                assert!(commit_big_ordered(&md, &ctx, &big, 1, &leaves).is_err());
            }
            "orphaned" => {
                abort(&md, &ctx, KEY, 0xA1).unwrap();
                let (_, fate) = commit_big_ordered(&md, &ctx, &big, 1, &leaves).unwrap();
                assert_eq!(fate, PartFate::Orphaned);
            }
            _ => {
                let (_, fate) = commit_big_ordered(&md, &ctx, &big, 1, &leaves).unwrap();
                assert_eq!(fate, PartFate::Stored);
                complete(&md, &ctx, KEY, &[(1, E1)], 0xC5).unwrap();
            }
        }
        let nines = handoffs(&md, &ctx)
            .into_iter()
            .filter(|(_, _, h)| matches!(h, Handoff::AnsweredPartStagedPages { .. }))
            .count();
        assert_eq!(
            nines,
            if case == "orphaned" { 2 } else { 1 },
            "{case}: kind 9 count"
        );
        assert!(
            handoffs(&md, &ctx)
                .iter()
                .all(|(_, _, h)| !matches!(h, Handoff::PartStagedPages { .. })),
            "{case}: an answered part never hands its leaves off as kind 7"
        );
        let skips = ANSWERED_PART_SKIPS.load(core::sync::atomic::Ordering::Relaxed);
        let done = c7_consume(&md, &ctx, &LiveLeases::default()).unwrap();
        assert!(!done.stopped, "{case}: never stops the cursor");
        let states: Vec<ProtectionState> = big
            .receipts
            .iter()
            .map(|r| state(&md, &ctx, r.record_id))
            .collect();
        match case {
            "orphaned" => {
                assert!(states.iter().all(|s| *s == Retiring), "{case}: {states:?}");
                assert!(done.retired_rows >= 40, "{case}");
            }
            _ => assert!(states.iter().all(|s| *s == Protected), "{case}: {states:?}"),
        }
        if case == "absent" {
            assert!(ANSWERED_PART_SKIPS.load(core::sync::atomic::Ordering::Relaxed) > skips);
        }
    }
}

/// q79 C8b (writer (b) of nv-stx's ruling): a given-up answered part (its leaves staged, its own marker absent: kind 9
/// skipped) is withdrawn by a DELETE of its key, whose transaction writes its `Abandoned` marker and emits kind 9 for its
/// one manifest; consumed, the 40 leaf records retire. Before the withdrawal they stay Protected.
#[test]
fn c8b_a_withdrawn_given_up_part_hands_its_leaves_over_in_the_withdrawal() {
    use crate::pipeline::delete::{WithdrawRequest, WithdrawalIds, withdraw_given_up_only};
    use crate::pipeline::gc_handoff::{AnsweredChunks, AnsweredPart};
    use crate::pipeline::multipart::tests::c7::{big_case, commit_big_ordered, leaf_commits};
    use crate::pipeline::multipart::tests::{create, page_key_in, seed_bucket, upload_id};
    use crate::pipeline::reclaim::LiveLeases;
    use nv_stx_metadata::records::policy_state::Versioning;
    use nv_stx_types::id::{AuditEventId, OutboxEventId};
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let big = big_case();
    let stray = crate::pipeline::publication::staged_manifest(
        &crate::pipeline::publication::tests::Case::new(0x2A, 0x3A, &[5]).req(&ctx),
    )
    .unwrap()
    .page;
    let k = page_key_in(KEY, big.manifest, 4)
        .encode(&MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap())
        .unwrap();
    let mut body = Vec::new();
    stray.encode_body(&mut body).unwrap();
    md.0.lock().unwrap().rows.insert(k, (body, 1));
    assert!(commit_big_ordered(&md, &ctx, &big, 1, &leaf_commits(3, 0xD4)).is_err());
    c7_consume(&md, &ctx, &LiveLeases::default()).unwrap();
    let protected = |md: &Mem| {
        big.receipts
            .iter()
            .all(|r| state(md, &ctx, r.record_id) == ProtectionState::Protected)
    };
    assert!(
        protected(&md),
        "the given-up part's leaves stay before its withdrawal"
    );
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let w = [(big.commit, big.put.generation)];
    let ids = [WithdrawalIds {
        audit_event_id: AuditEventId::from_bytes([0xA9; 16]).unwrap(),
        outbox_event_id: OutboxEventId::from_bytes([0x29; 16]).unwrap(),
        wake: None,
    }];
    let chunks = [AnsweredChunks {
        commit: big.commit,
        lease: big.receipts[0].staging_lease_id,
        chunks: vec![big.manifest],
        event_id: OutboxEventId::from_bytes([0x2B; 16]).unwrap(),
        time_ns: 1,
        part: Some(AnsweredPart {
            upload: upload_id(),
            part_number: 1,
            leaves: 3,
        }),
    }];
    block_on(withdraw_given_up_only(
        &md,
        &WithdrawRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            withdraw: &w,
            withdraw_ids: &ids,
            withdraw_chunks: &chunks,
            now_ns: 1_762_000_000_000_000_000,
        },
    ))
    .unwrap();
    let done = c7_consume(&md, &ctx, &LiveLeases::default()).unwrap();
    assert!(!done.stopped);
    assert!(
        big.receipts
            .iter()
            .all(|r| state(&md, &ctx, r.record_id) == ProtectionState::Retiring),
        "withdrawn: the leaves retire"
    );
}

/// S4.12b R1e (XO MAJOR M1, 16 November 2026). Consecutive passes take consecutive scrub windows of an allocation's
/// scanned records, each SCRUB_RECORDS_PER_PASS long, wrapping at the end, so 20 records are all sampled within
/// ceil(20 / 8) = 3 passes; an allocation of fewer records is sampled whole every pass, and an empty one not at all.
#[test]
fn s412b_r1e_consecutive_passes_scrub_consecutive_windows() {
    let records: Vec<RecordId> = (1..=20u8)
        .map(|i| RecordId::from_bytes([i; 16]).unwrap())
        .collect();
    let mut cursor = 0;
    let mut seen = Vec::new();
    let mut windows = Vec::new();
    for _ in 0..3 {
        let (w, next) = scrub_window(&records, cursor);
        assert_eq!(w.len(), SCRUB_RECORDS_PER_PASS);
        windows.push(w.clone());
        seen.extend(w);
        cursor = next;
    }
    assert_eq!(windows[0], records[0..8].to_vec(), "pass 1: records 0..8");
    assert_eq!(windows[1], records[8..16].to_vec(), "pass 2: the next 8");
    assert_eq!(
        windows[2],
        [&records[16..20], &records[0..4]].concat(),
        "pass 3: the last 4, then wrapping"
    );
    assert_eq!(cursor, 4, "pass 4 starts after the wrap");
    seen.sort_by_key(|r| *r.as_bytes());
    seen.dedup();
    assert_eq!(
        seen.len(),
        records.len(),
        "every record sampled in 3 passes"
    );

    let few = &records[..5];
    assert_eq!(
        scrub_window(few, 3),
        ([&few[3..], &few[..3]].concat(), 3),
        "fewer than 8: all of them, every pass"
    );
    assert_eq!(scrub_window(&[], 7), (Vec::new(), 0), "none: nothing");
}

/// WP-D3-04 (XO ruling of 16 November 2026, "24 h / 32"; plan note #2793). The sample per pass is sized so a sweep ends
/// within 24 h at one pass a minute: ceil(n × 60 / 86,400), at least 8 and at most 32, never more than n. Oracle: the
/// figures below, worked by hand from that rule (46,000 records: 2,760,000 / 86,400 = 31.9 → 32; 46,081 → 32.0007 → 33,
/// capped at 32).
#[test]
fn wp_d3_04_the_scrub_sample_scales_with_capacity_within_its_bounds() {
    for (n, per, sweep_s) in [
        (0usize, 0usize, 0u64),
        (5, 5, 60),
        (20, 8, 180),
        (11_520, 8, 86_400),
        (11_521, 9, 76_860),
        (46_000, 32, 86_280),
        (46_080, 32, 86_400),
        (46_081, 32, 86_460),
        (100_000, 32, 187_500),
    ] {
        assert_eq!(scrub_per_pass(n), per, "per pass at {n} records");
        assert_eq!(scrub_sweep_s(n), sweep_s, "sweep seconds at {n} records");
        assert_eq!(
            scrub_sweep_s(n) > SCRUB_SWEEP_TARGET_S,
            n > 46_080,
            "past the target at {n} records"
        );
    }
}

/// WP-D3-04: at the capped rate the consecutive windows still visit every record of a large allocation, each once per
/// sweep of ceil(n / 32) passes, and the cursor comes back to where the sweep began.
#[test]
fn wp_d3_04_a_capped_sweep_visits_every_record_once() {
    let n = 50_000usize;
    let records: Vec<RecordId> = (0..n)
        .map(|i| {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            RecordId::from_bytes(b).unwrap()
        })
        .collect();
    let mut seen = vec![0u32; n];
    let mut cursor = 7;
    let passes = n.div_ceil(32);
    for _ in 0..passes {
        let (w, next) = scrub_window(&records, cursor);
        assert_eq!(w.len(), 32);
        for r in w {
            let i = u64::from_le_bytes(r.as_bytes()[..8].try_into().unwrap()) - 1;
            seen[i as usize] += 1;
        }
        cursor = next;
    }
    // 1,563 passes × 32 = 50,016: every record once, the first 16 after the start twice (the wrap)
    assert_eq!(
        seen.iter().filter(|&&c| c == 0).count(),
        0,
        "every record visited"
    );
    assert_eq!(seen.iter().filter(|&&c| c == 2).count(), passes * 32 - n);
    assert_eq!(cursor, (7 + passes * 32) % n);
}

// ---- S4.18 the backup reclaim floor (SEAM-24 §3.12, INV-BAK-05), read from the namespace's BackupState rows

/// A PD TSO at physical milliseconds `ms` (logical 0).
const fn tso_at(ms: u64) -> u64 {
    ms << 18
}

fn barrier_at(ms: u64) -> nv_stx_metadata::records::backup_state::BarrierBody {
    nv_stx_metadata::records::backup_state::BarrierBody {
        barrier_ts: tso_at(ms),
        partitions: 1,
        last_order: vec![0],
    }
}

/// Writes policy `p`'s BackupState row: with `accepted_ms`, an accepted Full at that barrier; with `open_ms`, an open
/// Full ticket at that barrier (its predecessor the accepted one).
fn backup_state(
    md: &Mem,
    ctx: &RequestContext,
    p: u8,
    accepted_ms: Option<u64>,
    open_ms: Option<u64>,
) {
    use nv_stx_metadata::records::backup_state::{AcceptedRefBody, ENCRYPTION_NONE, TicketBody};
    let accepted = accepted_ms.map(|ms| AcceptedRefBody {
        seq: 1,
        barrier: Some(barrier_at(ms)),
        manifest_digest: vec![0xD9; 32],
        accepted_commit_ts: tso_at(ms) + 1,
    });
    let seq = if accepted.is_some() { 2 } else { 1 };
    let open = open_ms.map(|ms| TicketBody {
        attempt: vec![0xBA; 16],
        checkpoint_id: vec![0xC4; 16],
        policy_generation: 1,
        repository_id: vec![0xB2; 16],
        seq,
        kind: KIND_FULL,
        base_seq: seq,
        barrier: Some(barrier_at(ms)),
        prev: accepted.clone(),
        snapshot_lease: vec![0x5E; 16],
        builder_fence: 1,
        encryption: ENCRYPTION_NONE,
        expires_at_tso_ms: ms + 60_000,
        profile_version: 0,
        provider_profile_generation: 0,
    });
    let policy = nv_stx_types::id::BackupPolicyId::from_bytes([p; 16]).unwrap();
    raw_put(
        md,
        ctx,
        &nv_stx_metadata::authority::BackupStateKey { policy },
        &BackupState {
            policy_id: vec![p; 16],
            accepted,
            open,
            builder_fence: 1,
        },
    );
}

/// The 0x41 record (retired at [`RETIRED_AT`], storage clock) alone in segment 1, the plan and apply time, and the
/// segment's proposal as a plan with no floor makes it.
fn floor_case() -> (
    std::sync::Arc<RequestContext>,
    Mem,
    FakeStore,
    u64,
    DeadSegment,
) {
    let ctx = context();
    let md = Mem::default();
    three_versions(&md, &ctx);
    let store = FakeStore {
        segments: vec![segment(1, &[record_of(0x41)], true)],
        ..FakeStore::default()
    };
    let proposal = DeadSegment {
        segment: SegmentRef {
            segment_id: [1; 16],
            segment_generation: 1,
        },
        records: vec![record_of(0x41)],
        leases: vec![lease(0x41)],
    };
    (ctx, md, store, RETIRED_AT + DELAY, proposal)
}

/// S4.18 F4/F5 (SEAM-24 INV-BAK-05): an open backup ticket at `T` keeps every record retired after
/// `tso_ms(T) − RECLAIM_FLOOR_SKEW_MARGIN_MS`, and only those.
/// - DENY: a ticket whose `T` is before the retirement keeps it, and so does one whose `T` is after it by less than the
///   margin (the two clocks); neither the plan nor an apply of a proposal made with no floor unlinks it. With two
///   policies, the lower floor holds.
/// - ALLOW: a ticket whose `T` is a full margin after the retirement admits it (planned and unlinked); and an accepted
///   checkpoint with no open ticket does not pin (v1 has no incremental chain to read from it).
///
/// Falsifier: with the stub floor (`None`) every DENY case is unlinked; with `+` margin the second DENY case is.
#[test]
fn s418_a_record_retired_after_the_floor_is_kept_and_one_retired_before_it_is_reclaimed() {
    let scope_of = |ctx: &RequestContext| maintenance(ctx);
    let (read, rc) = (store_scope(StoreOps::READ), store_scope(StoreOps::RECLAIM));
    let margin = RECLAIM_FLOOR_SKEW_MARGIN_MS;
    for (what, states) in [
        (
            "T before the retirement",
            vec![(None, Some(RETIRED_AT - 1))],
        ),
        (
            "T after the retirement, inside the margin",
            vec![(None, Some(RETIRED_AT + margin - 1))],
        ),
        (
            "two policies, the lower floor holds",
            vec![
                (None, Some(RETIRED_AT + 10 * margin)),
                (None, Some(RETIRED_AT + margin - 1)),
            ],
        ),
    ] {
        let (ctx, md, store, now, proposal) = floor_case();
        for (i, (acc, open)) in states.into_iter().enumerate() {
            backup_state(&md, &ctx, 0xB1 + u8::try_from(i).unwrap(), acc, open);
        }
        let scope = scope_of(&ctx);
        let plan = block_on(plan_sweep(&md, &store, &scope, &read, now, DELAY, None)).unwrap();
        assert!(plan.is_empty(), "DENY ({what}): not planned");
        assert!(
            !block_on(apply_sweep(
                &md, &store, &scope, &rc, &proposal, now, DELAY, None
            ))
            .unwrap(),
            "DENY ({what}): a proposal is refused under the lock"
        );
        assert!(
            store.reclaimed.lock().unwrap().is_empty(),
            "DENY ({what}): nothing unlinked"
        );
    }
    for (what, acc, open) in [
        (
            "T a full margin after the retirement",
            None,
            Some(RETIRED_AT + margin),
        ),
        (
            "an accepted checkpoint, no open ticket",
            Some(RETIRED_AT - 1),
            None,
        ),
    ] {
        let (ctx, md, store, now, proposal) = floor_case();
        backup_state(&md, &ctx, 0xB1, acc, open);
        let scope = scope_of(&ctx);
        let plan = block_on(plan_sweep(&md, &store, &scope, &read, now, DELAY, None)).unwrap();
        assert_eq!(plan, vec![proposal.clone()], "ALLOW ({what}): planned");
        assert!(
            block_on(apply_sweep(
                &md, &store, &scope, &rc, &plan[0], now, DELAY, None
            ))
            .unwrap(),
            "ALLOW ({what}): unlinked"
        );
        assert_eq!(
            *store.reclaimed.lock().unwrap(),
            vec![(proposal.segment, vec![record_of(0x41)])]
        );
    }
}

/// S4.18 F2/F5 (SEAM-24 INV-BAK-05): a BackupState read that fails reclaims nothing this pass, never read as "no
/// floor". DENY: a row that does not decode fails the plan and the apply of a proposal made before it appeared;
/// and a node clock behind the TSO by more than the margin, with a ticket pinning, does too. ALLOW: the same proposal
/// with the bad row gone and the clocks agreeing is unlinked.
///
/// Falsifier: mapping the read's error to `None` unlinks the segment in the DENY cases.
#[test]
fn s418_a_failed_backup_state_read_reclaims_nothing() {
    let (read, rc) = (store_scope(StoreOps::READ), store_scope(StoreOps::RECLAIM));
    let (ctx, md, store, now, proposal) = floor_case();
    let scope = maintenance(&ctx);
    let bad = nv_stx_metadata::authority::BackupStateKey {
        policy: nv_stx_types::id::BackupPolicyId::from_bytes([0xB9; 16]).unwrap(),
    }
    .encode(&object_io(&ctx))
    .unwrap();
    md.0.lock()
        .unwrap()
        .rows
        .insert(bad.clone(), (vec![0xFF, 0xFF, 0xFF], 1));
    assert!(
        block_on(plan_sweep(&md, &store, &scope, &read, now, DELAY, None)).is_err(),
        "DENY: a failed read plans nothing"
    );
    assert!(
        block_on(apply_sweep(
            &md, &store, &scope, &rc, &proposal, now, DELAY, None
        ))
        .is_err(),
        "DENY: a failed read applies nothing"
    );
    md.0.lock().unwrap().rows.remove(&bad);
    // a ticket whose floor would admit the record, read by a node whose clock is a margin and more behind the TSO
    backup_state(
        &md,
        &ctx,
        0xB1,
        None,
        Some(RETIRED_AT + 10 * RECLAIM_FLOOR_SKEW_MARGIN_MS),
    );
    md.0.lock().unwrap().tso_ms = now + RECLAIM_FLOOR_SKEW_MARGIN_MS + 1;
    assert!(
        block_on(plan_sweep(&md, &store, &scope, &read, now, DELAY, None)).is_err(),
        "DENY: a node clock behind the TSO plans nothing"
    );
    assert!(
        block_on(apply_sweep(
            &md, &store, &scope, &rc, &proposal, now, DELAY, None
        ))
        .is_err(),
        "DENY: a node clock behind the TSO applies nothing"
    );
    assert!(
        store.reclaimed.lock().unwrap().is_empty(),
        "nothing unlinked"
    );
    md.0.lock().unwrap().tso_ms = now;
    assert!(
        block_on(apply_sweep(
            &md, &store, &scope, &rc, &proposal, now, DELAY, None
        ))
        .unwrap(),
        "ALLOW: read, and the floor admits it"
    );
}

/// S4.18 F3/F5 (SEAM-05 INV-IO-33, SEAM-24 INV-BAK-05): the apply re-reads the floor in its own transaction, never the
/// plan's. A plan made with no BackupState row proposes the segment; then a backup ticket opens.
/// - DENY: its `T` is at the retirement, so the floor (`T` less the margin) is below it: the apply refuses, nothing is
///   unlinked.
/// - ALLOW: its `T` is a full margin after the retirement: the apply unlinks.
///
/// Falsifier: an apply that used the plan's floor (`None`) unlinks in the DENY case.
#[test]
fn s418_a_ticket_opened_between_the_plan_and_the_apply_keeps_the_row() {
    let (read, rc) = (store_scope(StoreOps::READ), store_scope(StoreOps::RECLAIM));
    for (open_ms, kept) in [
        (RETIRED_AT, true),
        (RETIRED_AT + RECLAIM_FLOOR_SKEW_MARGIN_MS, false),
    ] {
        let (ctx, md, store, now, proposal) = floor_case();
        let scope = maintenance(&ctx);
        let plan = block_on(plan_sweep(&md, &store, &scope, &read, now, DELAY, None)).unwrap();
        assert_eq!(plan, vec![proposal], "no ticket at the plan: proposed");
        backup_state(&md, &ctx, 0xB1, None, Some(open_ms));
        let unlinked = block_on(apply_sweep(
            &md, &store, &scope, &rc, &plan[0], now, DELAY, None,
        ))
        .unwrap();
        assert_eq!(unlinked, !kept, "T at {open_ms}: kept {kept}");
        assert_eq!(store.reclaimed.lock().unwrap().is_empty(), kept);
        assert_eq!(state(&md, &ctx, record_of(0x41)), ProtectionState::Retiring);
    }
}

// ---- S4.9 slice 1: the retire flip honours reuse pins (CP-009 dedup, single node, one bucket)

use nv_stx_metadata::record_pins::{PinRequest, pin_record};
use nv_stx_metadata::records::record_directory::RecordPin;

/// The reusing version's key, in the tests' bucket beside `KEY` (the owner's).
const REUSER: &[u8] = b"photos/b.jpg";

fn reuser_key() -> ObjectKey {
    ObjectKey::from_wire_bytes(REUSER).unwrap()
}

/// Removes the raw row at `key` from the double.
fn raw_remove<R: Record>(md: &Mem, ctx: &RequestContext, key: &R::Key) {
    let k = key.encode(&object_io(ctx)).unwrap();
    md.0.lock().unwrap().rows.remove(&k);
}

/// The version pin generation `g` holds on `r`.
fn version_pin(r: RecordId, g: u8) -> RecordPinKey {
    RecordPinKey {
        record: r,
        kind: PinKind::Version,
        holder: *generation(g).as_bytes(),
    }
}

/// Writes the RecordPin row `pin` directly (no hint update).
fn seed_pin(md: &Mem, ctx: &RequestContext, pin: &RecordPinKey) {
    raw_put(
        md,
        ctx,
        pin,
        &RecordPin {
            live_generation_at_pin: 1,
            created_ns: 1,
            expires_ns: None,
        },
    );
}

fn holds(md: &Mem, ctx: &RequestContext, pin: &RecordPinKey) -> bool {
    read::<RecordPin>(md, ctx, pin).is_some()
}

/// Publishes a 5-byte case of generation `g` at `key` through the real `publish`; with `record`, its one record is
/// `record` (so two keys' versions can name one record).
fn put_at(
    md: &Mem,
    ctx: &RequestContext,
    g: u8,
    key: &[u8],
    record: Option<RecordId>,
) -> crate::pipeline::publication::PublishOutcome {
    let mut case = Case::new(g, g.wrapping_add(0x40), &[5]);
    case.put.key = ObjectKey::from_wire_bytes(key).unwrap();
    if let Some(r) = record {
        case.receipts[0].record_id = r;
    }
    block_on(publish(md, &case.req(ctx))).unwrap()
}

fn superseded_at(key: ObjectKey, g: u8) -> Superseded {
    Superseded {
        bucket: bucket_ctx().bucket,
        key,
        generation: generation(g),
        root: None,
    }
}

/// The rows a dedup PUT of `REUSER` leaves on a record `KEY` owns: the owner version 0x41 writes `record_of(0x41)` and
/// self-pins it; the reusing version 0x52 names the same record in its manifest with no directory entry of its own
/// (its row is the owner's, reached through the record's RecordOwner row, which names `KEY`) and its own version pin;
/// the hint counts both. Both keys are then overwritten (0x44 at `KEY`, 0x53 at `REUSER`), so 0x41 and 0x52 are
/// superseded. Returns the shared record. The bucket selects deduplication (only such a bucket's records are pinned).
fn shared_record(md: &Mem, ctx: &RequestContext) -> RecordId {
    seed_dedup_bucket(md, ctx, Versioning::Unversioned);
    let r = record_of(0x41);
    put_at(md, ctx, 0x41, KEY, None);
    let owner = intent(md, ctx, r).unwrap();
    // the reuser is published through `publish` naming the owner's record; the entry and intent it writes for it are
    // then taken out again, as a dedup PUT writes neither
    raw_remove::<RecordOwner>(md, ctx, &RecordOwnerKey { record: r });
    put_at(md, ctx, 0x52, REUSER, Some(r));
    raw_remove::<RecordDirectoryEntry>(
        md,
        ctx,
        &RecordDirectoryKey {
            bucket: bucket_ctx().bucket,
            key: reuser_key(),
            record: r,
        },
    );
    raw_put(md, ctx, &RecordOwnerKey { record: r }, &owner);
    let mut e = row(md, ctx, r);
    e.pin_count_hint = 2;
    raw_put(md, ctx, &dir_key(r), &e);
    seed_pin(md, ctx, &version_pin(r, 0x41));
    seed_pin(md, ctx, &version_pin(r, 0x52));
    assert_eq!(
        put_at(md, ctx, 0x44, KEY, None).superseded,
        Some(generation(0x41))
    );
    assert_eq!(
        put_at(md, ctx, 0x53, REUSER, None).superseded,
        Some(generation(0x52))
    );
    r
}

fn retire_owner(md: &Mem, ctx: &RequestContext) -> usize {
    block_on(retire(
        md,
        &maintenance(ctx),
        &superseded(0x41, None),
        RETIRED_AT,
        mint(),
    ))
    .unwrap()
}

fn retire_reuser(md: &Mem, ctx: &RequestContext) -> usize {
    block_on(retire(
        md,
        &maintenance(ctx),
        &superseded_at(reuser_key(), 0x52),
        RETIRED_AT,
        mint(),
    ))
    .unwrap()
}

/// The sweep then proposes and unlinks the segment holding only `r`.
fn sweep_reclaims(md: &Mem, ctx: &RequestContext, r: RecordId) {
    let store = FakeStore {
        segments: vec![segment(1, &[r], true)],
        ..FakeStore::default()
    };
    let scope = maintenance(ctx);
    let due = RETIRED_AT + DELAY;
    let read = store_scope(StoreOps::READ);
    let plan = block_on(plan_sweep(md, &store, &scope, &read, due, DELAY, None)).unwrap();
    assert_eq!(plan.len(), 1, "{plan:?}");
    assert_eq!(plan[0].records, vec![r]);
    let rc = store_scope(StoreOps::RECLAIM);
    assert!(
        block_on(apply_sweep(
            md, &store, &scope, &rc, &plan[0], due, DELAY, None
        ))
        .unwrap()
    );
    assert_eq!(
        *store.reclaimed.lock().unwrap(),
        vec![(plan[0].segment, vec![r])]
    );
}

/// S4.9 slice 1 (XO durability rule, owner deleted first): the owner's retire releases its own version pin and keeps
/// the shared row `Protected` with the hint decremented, the reuser's pin intact. The reuser's retire, which reaches
/// the owner's row through the record's RecordOwner row, then releases the last pin and the row goes `Retiring`; the
/// sweep reclaims it.
#[test]
fn dedup_last_delete_retires_and_sweep_reclaims_owner_last_reuser_first() {
    let ctx = context();
    let md = Mem::default();
    let r = shared_record(&md, &ctx);
    assert_eq!(retire_reuser(&md, &ctx), 0, "the owner still holds its pin");
    let e = row(&md, &ctx, r);
    assert_eq!(e.protection_state, ProtectionState::Protected as i32);
    assert_eq!(e.retiring_since_ts, None);
    assert_eq!(e.pin_count_hint, 1);
    assert!(
        !holds(&md, &ctx, &version_pin(r, 0x52)),
        "the reuser's pin is released"
    );
    assert!(
        holds(&md, &ctx, &version_pin(r, 0x41)),
        "the owner's pin is intact"
    );
    // idempotent: a second retire of the reuser releases nothing and keeps the row as it is
    assert_eq!(retire_reuser(&md, &ctx), 0);
    assert_eq!(row(&md, &ctx, r).pin_count_hint, 1);
    assert_eq!(
        retire_owner(&md, &ctx),
        1,
        "the last holder retires the row"
    );
    let e = row(&md, &ctx, r);
    assert_eq!(e.protection_state, ProtectionState::Retiring as i32);
    assert_eq!(e.retiring_since_ts, Some(RETIRED_AT));
    assert_eq!(e.pin_count_hint, 0);
    assert!(!holds(&md, &ctx, &version_pin(r, 0x41)));
    sweep_reclaims(&md, &ctx, r);
}

/// S4.9 slice 1 (XO durability rule, reuser deleted last): the owner retired first with the reuser's pin keeps the
/// row `Protected`, its own pin gone and the hint decremented, the reuser's pin intact; the reuser's retire then
/// releases the last pin, the row goes `Retiring` and the sweep reclaims it.
#[test]
fn dedup_last_delete_retires_and_sweep_reclaims_reuser_last_owner_first() {
    let ctx = context();
    let md = Mem::default();
    let r = shared_record(&md, &ctx);
    assert_eq!(retire_owner(&md, &ctx), 0, "the reuser still holds its pin");
    let e = row(&md, &ctx, r);
    assert_eq!(e.protection_state, ProtectionState::Protected as i32);
    assert_eq!(e.retiring_since_ts, None);
    assert_eq!(e.pin_count_hint, 1);
    assert!(
        !holds(&md, &ctx, &version_pin(r, 0x41)),
        "the owner's pin is released"
    );
    assert!(
        holds(&md, &ctx, &version_pin(r, 0x52)),
        "the reuser's pin is intact"
    );
    assert_eq!(
        retire_reuser(&md, &ctx),
        1,
        "the last holder retires the row"
    );
    let e = row(&md, &ctx, r);
    assert_eq!(e.protection_state, ProtectionState::Retiring as i32);
    assert_eq!(e.retiring_since_ts, Some(RETIRED_AT));
    assert_eq!(e.pin_count_hint, 0);
    assert!(!holds(&md, &ctx, &version_pin(r, 0x52)));
    sweep_reclaims(&md, &ctx, r);
}

/// S4.9 slice 1 DENY (SEAM-03 co-owner nv-stx2's ruling: the pin read, not the hint, is the proof): a RecordPin row
/// written WITHOUT a hint update still keeps the row `Protected`, and the retire writes nothing. PRESERVE: once the pin
/// is gone the record retires.
#[test]
fn deny_s49_a_pin_row_without_its_hint_still_blocks_the_flip() {
    let ctx = context();
    let md = Mem::default();
    seed_dedup_bucket(&md, &ctx, Versioning::Unversioned);
    let r = record_of(0x41);
    put_at(&md, &ctx, 0x41, KEY, None);
    assert_eq!(
        put_at(&md, &ctx, 0x42, KEY, None).superseded,
        Some(generation(0x41))
    );
    let other = version_pin(r, 0x52);
    seed_pin(&md, &ctx, &other);
    assert_eq!(row(&md, &ctx, r).pin_count_hint, 0, "the hint says nothing");
    let commits = md.0.lock().unwrap().commits;
    assert_eq!(retire_owner(&md, &ctx), 0);
    assert_eq!(state(&md, &ctx, r), ProtectionState::Protected);
    assert!(holds(&md, &ctx, &other));
    assert_eq!(md.0.lock().unwrap().commits, commits, "nothing written");
    raw_remove::<RecordPin>(&md, &ctx, &other);
    assert_eq!(retire_owner(&md, &ctx), 1);
    assert_eq!(state(&md, &ctx, r), ProtectionState::Retiring);
}

/// S4.9 slice 1 DENY: a pin read that fails (a RecordPin row that does not decode) fails the retire; the record is
/// kept, never retired.
#[test]
fn deny_s49_a_failed_pin_read_fails_the_retire_and_keeps_the_record() {
    let ctx = context();
    let md = Mem::default();
    seed_dedup_bucket(&md, &ctx, Versioning::Unversioned);
    let r = record_of(0x41);
    put_at(&md, &ctx, 0x41, KEY, None);
    put_at(&md, &ctx, 0x42, KEY, None);
    let k = version_pin(r, 0x52).encode(&object_io(&ctx)).unwrap();
    md.0.lock().unwrap().rows.insert(k, (vec![0xFF; 7], 1));
    let e = block_on(retire(
        &md,
        &maintenance(&ctx),
        &superseded(0x41, None),
        RETIRED_AT,
        mint(),
    ));
    assert!(e.is_err(), "{e:?}");
    assert_eq!(state(&md, &ctx, r), ProtectionState::Protected);
}

/// S4.9 slice 1 PRESERVE: a record of a non-dedup bucket (no pins) retires exactly as before: `Retiring` at the retire
/// time with its hint 0, a 1 200-record version in 200-record transactions (six commits). DENY: with every record
/// version-pinned (in a dedup bucket, the only kind whose records are pinned), each transaction stays within SEAM-03
/// §3.23's mutation bound (127 records of entry + pin release, so ten commits), every pin is released and every record
/// retires.
#[test]
fn preserve_s49_a_non_dedup_record_retires_as_before_and_pinned_batches_stay_in_bounds() {
    let ctx = context();
    for pinned in [false, true] {
        let md = Mem::default();
        if pinned {
            seed_dedup_bucket(&md, &ctx, Versioning::Unversioned);
        } else {
            seed_bucket(&md, &ctx, Versioning::Unversioned);
        }
        put(&md, &ctx, 0x51);
        let (records, _, _) = make_paged(&md, &ctx, 0x51, 600, 509);
        if pinned {
            for r in &records {
                let mut e = row(&md, &ctx, *r);
                e.pin_count_hint = 1;
                raw_put(&md, &ctx, &dir_key(*r), &e);
                seed_pin(&md, &ctx, &version_pin(*r, 0x51));
            }
        }
        assert_eq!(put(&md, &ctx, 0x52).superseded, Some(generation(0x51)));
        let commits = md.0.lock().unwrap().commits;
        let n = block_on(retire(
            &md,
            &maintenance(&ctx),
            &superseded(0x51, None),
            RETIRED_AT,
            mint(),
        ))
        .unwrap();
        assert_eq!(n, 1_200, "pinned {pinned}");
        let txns = md.0.lock().unwrap().commits - commits;
        assert_eq!(txns, if pinned { 10 } else { 6 }, "pinned {pinned}");
        for r in &records {
            let e = row(&md, &ctx, *r);
            assert_eq!(e.protection_state, ProtectionState::Retiring as i32);
            assert_eq!(e.retiring_since_ts, Some(RETIRED_AT));
            assert_eq!(e.pin_count_hint, 0);
            assert!(!holds(&md, &ctx, &version_pin(*r, 0x51)));
        }
        assert_eq!(
            state(&md, &ctx, record_of(0x52)),
            ProtectionState::Protected
        );
    }
}

/// The pin a dedup PUT of `REUSER` (generation 0x77) takes on `r`, in its own transaction (not committed).
fn open_pin(
    md: &Mem,
    ctx: &RequestContext,
    r: RecordId,
) -> crate::pipeline::publication::tests::MemTxn {
    let scope = object_io(ctx);
    let mut txn = block_on(md.begin(&scope, TxnOptions::publication(scope.deadline()))).unwrap();
    let live = row(md, ctx, r).live_generation;
    block_on(pin_record(
        &mut txn,
        &PinRequest {
            record: r,
            kind: PinKind::Version,
            holder: *generation(0x77).as_bytes(),
            live_generation: live,
            created_ns: 1,
            expires_ns: None,
        },
    ))
    .unwrap();
    txn
}

fn pin_marker() -> PublicationMarker {
    PublicationMarker {
        commit_id: [0xC7; 16].to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: bucket_ctx().bucket.as_bytes().to_vec(),
        key: REUSER.to_vec(),
        generation: generation(0x77).as_bytes().to_vec(),
        expires_after_ns: 0,
    }
}

/// A record `KEY`'s superseded version 0x41 owns, and its overwrite 0x42, in a dedup bucket; no pins yet.
fn retirable(md: &Mem, ctx: &RequestContext) -> RecordId {
    seed_dedup_bucket(md, ctx, Versioning::Unversioned);
    put_at(md, ctx, 0x41, KEY, None);
    put_at(md, ctx, 0x42, KEY, None);
    record_of(0x41)
}

/// S4.9 slice 1 race (SEAM-05 INV-IO-34): a reuse pin (`record_pins::pin_record`) commits between the flip's locked
/// read of the entry and its commit. The flip's conditional write of the entry conflicts and nothing of it is applied;
/// the pin stands. The retried retire sees the pin and keeps the row.
#[test]
fn pin_vs_flip_exactly_one_commits_pin_wins() {
    let ctx = context();
    let md = Mem::default();
    let r = retirable(&md, &ctx);
    // the pin's transaction, run on a copy of the store: the rows it commits are applied to the live store at the
    // flip's commit, after the flip read the entry
    let twin = Mem::default();
    twin.0.lock().unwrap().rows = md.0.lock().unwrap().rows.clone();
    let txn = open_pin(&twin, &ctx, r);
    block_on(commit_placed(txn, MarkerPut::object, pin_marker())).unwrap();
    let pinned_rows = twin.0.lock().unwrap().rows.clone();
    let scope = object_io(&ctx);
    let keys = [
        dir_key(r).encode(&scope).unwrap(),
        RecordPinKey {
            record: r,
            kind: PinKind::Version,
            holder: *generation(0x77).as_bytes(),
        }
        .encode(&scope)
        .unwrap(),
    ];
    let at = md.0.lock().unwrap().commits + 1;
    md.0.lock().unwrap().before_commit = Some(Box::new(move |n, rows| {
        if n == at {
            for k in &keys {
                rows.insert(k.clone(), pinned_rows[k].clone());
            }
        }
    }));
    let e = block_on(retire(
        &md,
        &maintenance(&ctx),
        &superseded(0x41, None),
        RETIRED_AT,
        mint(),
    ));
    assert!(e.is_err(), "the flip loses: {e:?}");
    md.0.lock().unwrap().before_commit = None;
    let entry = row(&md, &ctx, r);
    assert_eq!(entry.protection_state, ProtectionState::Protected as i32);
    assert_eq!(entry.retiring_since_ts, None);
    assert_eq!(entry.pin_count_hint, 1, "the pin's write stands");
    let pin = version_pin(r, 0x77);
    assert!(holds(&md, &ctx, &pin));
    // the retried flip sees the pin and keeps the row
    assert_eq!(retire_owner(&md, &ctx), 0);
    assert_eq!(state(&md, &ctx, r), ProtectionState::Protected);
    assert!(holds(&md, &ctx, &pin));
}

/// S4.9 slice 1 race (SEAM-05 INV-IO-34): the flip commits while a reuse pin's transaction holds its locked read of
/// the entry. The pin's commit then conflicts and nothing of it is applied; the row is `Retiring` with no pin.
#[test]
fn pin_vs_flip_exactly_one_commits_flip_wins() {
    let ctx = context();
    let md = Mem::default();
    let r = retirable(&md, &ctx);
    let txn = open_pin(&md, &ctx, r);
    md.0.lock().unwrap().locked_reads_conflict = true;
    assert_eq!(retire_owner(&md, &ctx), 1, "the flip commits");
    let e = block_on(commit_placed(txn, MarkerPut::object, pin_marker()));
    assert!(e.is_err(), "the pin loses: {e:?}");
    let entry = row(&md, &ctx, r);
    assert_eq!(entry.protection_state, ProtectionState::Retiring as i32);
    assert_eq!(entry.pin_count_hint, 0);
    assert!(!holds(&md, &ctx, &version_pin(r, 0x77)));
}

// ---- S4.9 slice 1 (XO review): a non-dedup bucket's retire pays no RecordPin read

use nv_stx_metadata::authority::{FAMILY_BUCKET_RECORD, FAMILY_RECORD_OWNER, FAMILY_RECORD_PIN};

/// Clears the double's per-family read counts.
fn reset_reads(md: &Mem) {
    md.0.lock().unwrap().reads_by_family.clear();
}

/// The reads of family `f` since [`reset_reads`].
fn family_reads(md: &Mem, f: u8) -> usize {
    md.0.lock()
        .unwrap()
        .reads_by_family
        .get(&f)
        .copied()
        .unwrap_or(0)
}

/// DENY of the cost (XO review of S4.9 slice 1): the retire of a 1 200-record version in a bucket created without
/// deduplication reads no RecordPin `0x23` row and no RecordOwner `0x2B` row, and still retires every record. Against
/// the same retire in a dedup bucket with no pins, every other family is read exactly as often (the BucketRecord read
/// included), and the dedup retire reads two pin rows per record (its own version pin, locked, and the record's pin
/// prefix): the only difference is the pin reads.
#[test]
fn deny_s49_cost_a_non_dedup_retire_reads_no_record_pin() {
    let ctx = context();
    let mut seen = Vec::new();
    for dedup in [false, true] {
        let md = Mem::default();
        if dedup {
            seed_dedup_bucket(&md, &ctx, Versioning::Unversioned);
        } else {
            seed_bucket(&md, &ctx, Versioning::Unversioned);
        }
        put(&md, &ctx, 0x51);
        let (records, _, _) = make_paged(&md, &ctx, 0x51, 600, 509);
        assert_eq!(put(&md, &ctx, 0x52).superseded, Some(generation(0x51)));
        reset_reads(&md);
        let n = block_on(retire(
            &md,
            &maintenance(&ctx),
            &superseded(0x51, None),
            RETIRED_AT,
            mint(),
        ))
        .unwrap();
        assert_eq!(n, 1_200, "dedup {dedup}");
        for r in &records {
            assert_eq!(
                state(&md, &ctx, *r),
                ProtectionState::Retiring,
                "dedup {dedup}"
            );
        }
        seen.push(md.0.lock().unwrap().reads_by_family.clone());
    }
    let (plain, dedup) = (&seen[0], &seen[1]);
    assert_eq!(plain.get(&FAMILY_RECORD_PIN), None, "{plain:?}");
    assert_eq!(plain.get(&FAMILY_RECORD_OWNER), None, "{plain:?}");
    assert_eq!(dedup.get(&FAMILY_RECORD_PIN), Some(&2_400), "{dedup:?}");
    assert!(plain.get(&FAMILY_BUCKET_RECORD).is_some_and(|n| *n > 0));
    let rest = |m: &std::collections::BTreeMap<u8, usize>| {
        m.iter()
            .filter(|(f, _)| **f != FAMILY_RECORD_PIN && **f != FAMILY_RECORD_OWNER)
            .map(|(f, n)| (*f, *n))
            .collect::<Vec<_>>()
    };
    assert_eq!(rest(plain), rest(dedup));
}

/// DENY of the cost (pilot review LOW): a version naming a record with no directory entry under its own object (the
/// shape a dedup reuse leaves) retires nothing in a non-dedup bucket, as before slice 1: no RecordOwner `0x2B` read, no
/// pin read, and the record's row elsewhere is left exactly as it is. In a dedup bucket the same retire follows the
/// owner row (the counter sees it), releases nothing it does not hold and keeps the owner-pinned row.
#[test]
fn deny_s49_cost_a_non_dedup_retire_follows_no_owner_row() {
    let ctx = context();
    for dedup in [false, true] {
        let md = Mem::default();
        if dedup {
            seed_dedup_bucket(&md, &ctx, Versioning::Unversioned);
        } else {
            seed_bucket(&md, &ctx, Versioning::Unversioned);
        }
        let r = record_of(0x41);
        put_at(&md, &ctx, 0x41, KEY, None);
        let owner = intent(&md, &ctx, r).unwrap();
        raw_remove::<RecordOwner>(&md, &ctx, &RecordOwnerKey { record: r });
        put_at(&md, &ctx, 0x52, REUSER, Some(r));
        raw_remove::<RecordDirectoryEntry>(
            &md,
            &ctx,
            &RecordDirectoryKey {
                bucket: bucket_ctx().bucket,
                key: reuser_key(),
                record: r,
            },
        );
        raw_put(&md, &ctx, &RecordOwnerKey { record: r }, &owner);
        if dedup {
            let mut e = row(&md, &ctx, r);
            e.pin_count_hint = 1;
            raw_put(&md, &ctx, &dir_key(r), &e);
            seed_pin(&md, &ctx, &version_pin(r, 0x41));
        }
        assert_eq!(
            put_at(&md, &ctx, 0x53, REUSER, None).superseded,
            Some(generation(0x52))
        );
        let before = row(&md, &ctx, r);
        reset_reads(&md);
        assert_eq!(retire_reuser(&md, &ctx), 0, "dedup {dedup}");
        assert_eq!(row(&md, &ctx, r), before, "dedup {dedup}");
        let (owners, pins) = (
            family_reads(&md, FAMILY_RECORD_OWNER),
            family_reads(&md, FAMILY_RECORD_PIN),
        );
        if dedup {
            assert_eq!(owners, 1, "the reuser's retire follows the owner row");
            assert!(pins >= 1, "{pins}");
            assert!(holds(&md, &ctx, &version_pin(r, 0x41)));
        } else {
            assert_eq!((owners, pins), (0, 0));
        }
    }
}

/// PRESERVE: a dedup bucket's retire still reads the pins: it releases its own version pin (the hint decremented) and
/// keeps a record another holder pins `Protected`; once that pin is gone the record retires.
#[test]
fn preserve_s49_a_dedup_bucket_retire_still_honours_pins() {
    let ctx = context();
    let md = Mem::default();
    seed_dedup_bucket(&md, &ctx, Versioning::Unversioned);
    let r = record_of(0x41);
    put_at(&md, &ctx, 0x41, KEY, None);
    assert_eq!(
        put_at(&md, &ctx, 0x42, KEY, None).superseded,
        Some(generation(0x41))
    );
    let mut e = row(&md, &ctx, r);
    e.pin_count_hint = 1;
    raw_put(&md, &ctx, &dir_key(r), &e);
    seed_pin(&md, &ctx, &version_pin(r, 0x41));
    let other = version_pin(r, 0x52);
    seed_pin(&md, &ctx, &other);
    reset_reads(&md);
    assert_eq!(retire_owner(&md, &ctx), 0);
    assert_eq!(
        family_reads(&md, FAMILY_RECORD_PIN),
        2,
        "own pin + pin prefix"
    );
    let e = row(&md, &ctx, r);
    assert_eq!(e.protection_state, ProtectionState::Protected as i32);
    assert_eq!(e.pin_count_hint, 0);
    assert!(!holds(&md, &ctx, &version_pin(r, 0x41)), "own pin released");
    assert!(holds(&md, &ctx, &other), "the other holder's pin stands");
    raw_remove::<RecordPin>(&md, &ctx, &other);
    assert_eq!(retire_owner(&md, &ctx), 1);
    assert_eq!(state(&md, &ctx, r), ProtectionState::Retiring);
}

/// FAIL-SAFE: a flip whose bucket has no BucketRecord, or one that does not read, reads the pins and keeps a pinned
/// record. A version's retire cannot show it (its reachability recheck keeps every version of a bucket with no
/// BucketRecord, so the flip never runs), so this drives the flip with a staged-chunks recheck, which reads no
/// BucketRecord: a record of `KEY` pinned by another holder, with no hint. The contrast arms: a dedup bucket keeps it
/// too, and a non-dedup bucket (where nothing ever pins) retires it with no pin read.
#[test]
fn failsafe_s49_a_missing_or_unreadable_bucket_record_keeps_the_pin_reads() {
    let ctx = context();
    for case in ["missing", "unreadable", "dedup", "none"] {
        let md = Mem::default();
        if case == "dedup" {
            seed_dedup_bucket(&md, &ctx, Versioning::Unversioned);
        } else {
            seed_bucket(&md, &ctx, Versioning::Unversioned);
        }
        let r = record_of(0x41);
        put_at(&md, &ctx, 0x41, KEY, None);
        let other = version_pin(r, 0x52);
        seed_pin(&md, &ctx, &other);
        let bucket = BucketRecordKey {
            bucket: bucket_ctx().bucket,
        };
        match case {
            "missing" => raw_remove::<BucketRecord>(&md, &ctx, &bucket),
            "unreadable" => {
                let k = bucket.encode(&object_io(&ctx)).unwrap();
                md.0.lock().unwrap().rows.insert(k, (vec![0xFF; 7], 1));
            }
            _ => {}
        }
        let staged = StagedChunks {
            bucket: bucket_ctx().bucket,
            key: ObjectKey::from_wire_bytes(KEY).unwrap(),
            generation: generation(0x6A),
            lease: lease(1),
            chunks: Vec::new(),
        };
        reset_reads(&md);
        let mut m = mint();
        let n = block_on(flip(
            &md,
            &maintenance(&ctx),
            &[r],
            RETIRED_AT,
            &mut m,
            Recheck::Staged(&staged),
        ))
        .unwrap();
        let pins = family_reads(&md, FAMILY_RECORD_PIN);
        assert_eq!(family_reads(&md, FAMILY_BUCKET_RECORD), 1, "{case}");
        if case == "none" {
            assert_eq!((n, pins), (1, 0), "{case}");
            assert_eq!(state(&md, &ctx, r), ProtectionState::Retiring);
        } else {
            assert_eq!(n, 0, "{case}");
            assert!(pins >= 1, "{case}: {pins}");
            assert_eq!(state(&md, &ctx, r), ProtectionState::Protected, "{case}");
            assert!(holds(&md, &ctx, &other), "{case}");
        }
    }
}
