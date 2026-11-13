//! S6.27: the PUT write path on the drives' own threads (the XO's default, any pool count) and an object striped over
//! two real CP-014 stores, written, published and read back through the GET engine under the kernel's per-pool READ
//! scopes (the SEAM-04 owner's Q1 ruling). Every scope here comes from serve.rs's own kernel path (`scope_of`,
//! `write_scopes`, `read_scopes`), and every plan from `drive_plan` with [`DEFAULT_STRIPE`], as the PUT arm builds them.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use nv_stx_cp_014_xfs_store::store::{BaselineRepr, SegmentIdSource, XfsStore, XfsStoreConfig};
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{
    EncodedRecord, EncodedStore, PfError, ReadRequest, StoreOps, StoreScope, WriteBatch,
};
use nv_stx_errors::{NvStxError, err};
use nv_stx_format::desc::{FlushProfile, Qualification};
use nv_stx_format::locator::RecordLocatorV1;
use nv_stx_metadata::authority::{
    MdError, MetadataScope, ReadSnapshot, SnapshotRecord, Versioned, snapshot_key, snapshot_scope,
};
use nv_stx_object_io::pipeline::drive_io::DriveId;
use nv_stx_object_io::pipeline::engine::{
    EngineLimits, GetRequest, PutCondition, PutMetadata, PutRequest, VersionSelector,
};
use nv_stx_object_io::pipeline::get::{GetEngine, GetError, ReadScopes, SnapshotSource};
use nv_stx_object_io::pipeline::publication::{PublishRequest, publish};
use nv_stx_object_io::pipeline::put::{PutSession, RecordIds};
use nv_stx_object_io::pipeline::read::ReadConfig;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::generation::ExecutionGeneration;
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{
    AuditEventId, CommitId, InternalGenerationId, ManifestId, NodeId, OutboxEventId, RecordId,
    StagingLeaseId,
};
use nv_stx_types::name::ObjectKey;

use super::{
    Allocation, DEFAULT_STRIPE, PoolData, allocated, drive_plan, placement, read_scopes, scope_of,
    write_scopes,
};
use crate::drives::{DriveConfig, DriveSet, PoolIdOf};
use crate::exec::audit_sealer::run_tests::{Mem, bucket, ctx};

const CAP: [u8; 16] = [0x5C; 16];

// S4.12 slice 1: a 4+2 erasure-coded object over six real CP-014 pools, on this module's test pools
#[cfg(test)]
pub(in crate::exec) mod ec_tests;

// WP-M0-20 4c slice 2b: CP-011 sealed PUT and GET against a real KMS serve, on this module's real pools
#[cfg(feature = "provider-cp-011")]
#[cfg(test)]
mod cp011_e2e;

/// Record IDs `[tag, n, ...]`, distinct per session.
struct Ids(u8, u8);

impl RecordIds for Ids {
    fn record_id(&mut self) -> Result<RecordId, NvStxError> {
        self.1 += 1;
        let mut id = [0x77; 16];
        id[0] = self.0;
        id[1] = self.1;
        Ok(RecordId::from_bytes(id).unwrap())
    }
}

/// The context's namespace allocation `id` (placed: it takes writes).
fn allocation(id: [u8; 16]) -> Allocation {
    let c = ctx();
    let s = c.scope();
    Allocation {
        tenant: *s.tenant.as_bytes(),
        namespace: *s.namespace.as_bytes(),
        id,
        generation: 1,
        gate: Arc::new(placement::WriteGate::new(Ok(()), std::time::Instant::now())),
    }
}

fn put_req(len: u64, key: &[u8]) -> PutRequest {
    PutRequest {
        bucket: bucket(),
        key: ObjectKey::from_wire_bytes(key).unwrap(),
        len,
        conditional: PutCondition::None,
        generation: InternalGenerationId::from_bytes([0x11; 16]).unwrap(),
        metadata: PutMetadata::default(),
    }
}

// ---- the default path is not inline (the XO's requirement 3) ---------------------------------------------------

/// Holds every arriving write until `want` have arrived, or `timeout` passes (then it reports false).
struct Gate {
    arrived: Mutex<usize>,
    cv: Condvar,
    want: usize,
    timeout: Duration,
}

impl Gate {
    fn arrive_and_wait(&self) -> bool {
        let mut n = self.arrived.lock().unwrap();
        *n += 1;
        self.cv.notify_all();
        let (n, _) = self
            .cv
            .wait_timeout_while(n, self.timeout, |n| *n < self.want)
            .unwrap();
        *n >= self.want
    }
}

/// One pool whose `write_records` blocks its thread (as CP-014's `pwritev` + `fdatasync` do) until two writes are in
/// it at once, and records the thread each write ran on.
struct Blocking {
    id: DriveId,
    gate: Gate,
    threads: Mutex<Vec<String>>,
    writes: AtomicUsize,
}

impl PoolIdOf for Blocking {
    fn pool_id(&self) -> DriveId {
        self.id
    }
}

/// `Arc` so the test keeps a handle on the pool the set owns.
struct Shared(Arc<Blocking>);

impl PoolIdOf for Shared {
    fn pool_id(&self) -> DriveId {
        self.0.id
    }
}

impl EncodedStore for Shared {
    async fn write_records(
        &self,
        scope: &StoreScope,
        batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        let b = &self.0;
        b.writes.fetch_add(1, Ordering::SeqCst);
        b.threads.lock().unwrap().push(
            std::thread::current()
                .name()
                .unwrap_or("unnamed")
                .to_string(),
        );
        if !b.gate.arrive_and_wait() {
            // the other session's write never started while this one held its thread: the writes ran inline
            return Err(NvStxError::builder(err::ERR_INTERNAL).build());
        }
        Ok(batch
            .records
            .iter()
            .map(|r| DurabilityReceipt {
                receipt_version: 1,
                record_id: r.record_id,
                tenant: scope.tenant,
                namespace: scope.namespace,
                security_domain: r.security_domain,
                node: NodeId::from_bytes([8; 16]).unwrap(),
                locator: RecordLocatorV1 {
                    span_len: 8192,
                    offset: 8192,
                    segment_generation: 1,
                    pool_id: b.id,
                    allocation_id: *scope.allocation.as_bytes(),
                    segment_id: [0x33; 16],
                    prefix_crc: 7,
                },
                allocation_generation: scope.allocation_generation,
                logical_length: r.logical_length,
                stored_length: r.logical_length,
                prefix_crc32c: 1,
                payload_crc32c: 2,
                representation: r.representation,
                flush_profile: FlushProfile::XfsBufferedFdatasync,
                qualification: Qualification::DevelopmentOnly,
                sync_seq: 1,
                writer_epoch: scope.writer_epoch.unwrap(),
                staging_lease_id: r.staging_lease,
                provider_digest: ArtifactDigest::from_cbe([0x42; 32]),
                scope_capability: scope.capability,
            })
            .collect())
    }

    async fn read_record<'b>(
        &self,
        _: &StoreScope,
        _: ReadRequest,
        _: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        Err(NvStxError::builder(err::ERR_UNSUPPORTED).build())
    }
}

const SMALL: EngineLimits = EngineLimits {
    record_size: 4096,
    max_inline_records: 16,
    inline_max: 0,
};

/// Two PUT sessions of three records each over ONE pool, written concurrently on one current-thread task; through the
/// drive plan when `drives`, else inline through the set's own `write_records`. Each session's `finish`.
fn two_sessions(drives: bool) -> (Arc<Blocking>, Vec<Result<usize, NvStxError>>) {
    let pool = Arc::new(Blocking {
        id: [0x91; 16],
        gate: Gate {
            arrived: Mutex::new(0),
            cv: Condvar::new(),
            want: 2,
            timeout: Duration::from_secs(2),
        },
        threads: Mutex::new(Vec::new()),
        writes: AtomicUsize::new(0),
    });
    let set = DriveSet::new(vec![Shared(Arc::clone(&pool))], DriveConfig::GENERIC).unwrap();
    let alloc = [0x21; 16];
    set.bind_allocation(alloc, pool.id).unwrap();
    let ctx = ctx();
    let scope = scope_of(&allocation(alloc), &ctx, CAP, StoreOps::WRITE).unwrap();
    let body: Vec<u8> = (0..3 * 4096).map(|i| (i % 251) as u8).collect();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let out = rt.block_on(async {
        let mut sessions = Vec::new();
        for key in [&b"one"[..], &b"two"[..]] {
            let mut s = PutSession::begin(
                &ctx,
                &set,
                scope.clone(),
                &put_req(body.len() as u64, key),
                &SMALL,
                StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
            )
            .unwrap();
            if drives {
                // the plan the PUT arm hands every PUT (serve.rs `drive_plan`, the default variant)
                let plan = drive_plan(&set, vec![(pool.id, scope.clone())], 0, DEFAULT_STRIPE);
                assert!(s.set_stripe(&ctx, plan).unwrap(), "the drives take it");
            }
            sessions.push(s);
        }
        let [mut a, mut b] = <[_; 2]>::try_from(sessions).ok().unwrap();
        let (mut ia, mut ib) = (Ids(0xA0, 0), Ids(0xB0, 0));
        let both = async { tokio::join!(a.write(&body, &mut ia), b.write(&body, &mut ib)) };
        // a guard against a real hang; the gate's own timeout fails an inline run first
        let (ra, rb) = tokio::time::timeout(Duration::from_secs(30), both)
            .await
            .expect("the two writes finished");
        vec![
            ra.and_then(|()| a.finish().map(|r| r.receipts().len())),
            rb.and_then(|()| b.finish().map(|r| r.receipts().len())),
        ]
    });
    (pool, out)
}

/// The XO's requirement 3 (12 November 2026), ALLOW: with ONE pool, two concurrent PUTs on one task both complete,
/// because the drive plan (what every PUT takes with `drive_writers = true`; on by default, see config's
/// `s627_drive_writers_is_on_by_default`) writes each PUT's records on the drive's own
/// worker threads: the pool held each write until
/// both were in it at once, and both ran on `storage-drive-*` threads. The control proves the gate bites: the same two
/// sessions written inline (no plan: the set's own `write_records` on the calling task) cannot both be in the pool at
/// once, so the gate times out and a PUT fails.
#[test]
fn s627_the_default_put_writes_on_the_drive_threads_never_inline() {
    let (pool, out) = two_sessions(true);
    assert!(
        out.iter().all(|r| matches!(r, Ok(3))),
        "both PUTs complete: {out:?}"
    );
    assert_eq!(pool.writes.load(Ordering::SeqCst), 2);
    let threads = pool.threads.lock().unwrap().clone();
    assert!(
        threads.iter().all(|t| t.starts_with("storage-drive-")),
        "{threads:?}"
    );
    // control: inline, the first write holds the only thread until the gate gives up
    let (_, out) = two_sessions(false);
    assert!(
        out.iter()
            .any(|r| r.as_ref().is_err_and(|e| e.code() == err::ERR_INTERNAL)),
        "the inline control must time out: {out:?}"
    );
}

// ---- a 64 MiB object over two real CP-014 pools (design §3 item 8) -----------------------------------------------

/// A pool root for one real CP-014 store; removed on drop.
struct Root(std::path::PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Segment IDs for the real stores (distinct, non-zero; a test source, never a CSPRNG claim).
struct SegIds(AtomicU64);

impl SegmentIdSource for SegIds {
    fn segment_id(&self) -> Result<[u8; 16], PfError> {
        let n = self.0.fetch_add(1, Ordering::Relaxed) + 1;
        let mut id = [0x5E; 16];
        id[8..].copy_from_slice(&n.to_le_bytes());
        Ok(id)
    }
}

impl PoolIdOf for XfsStore {
    fn pool_id(&self) -> DriveId {
        self.config().pool_id
    }
}

/// A real CP-014 store over a fresh plain directory (what `bed_plain_dir` opens) holding the context's namespace
/// allocation `alloc`, granted under [`CAP`].
fn real_pool(tag: &str, pool_id: DriveId, alloc: [u8; 16], ids: &Arc<SegIds>) -> (Root, XfsStore) {
    real_pool_sized(tag, pool_id, alloc, ids, 1 << 26)
}

/// [`real_pool`] whose segments roll over past `target` bytes (S4.12 M3: a target that holds one fragment record gives
/// each fragment a segment of its own).
fn real_pool_sized(
    tag: &str,
    pool_id: DriveId,
    alloc: [u8; 16],
    ids: &Arc<SegIds>,
    target: u64,
) -> (Root, XfsStore) {
    use nv_stx_cp_014_xfs_store::lane::allocation_dir;
    use nv_stx_format::desc::{
        AllocationDescriptorV1, AllocationState, encode_allocation_descriptor,
    };
    let path = std::env::temp_dir().join(format!("nvstx-s627-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(path.join(allocation_dir(&alloc))).unwrap();
    let a = allocation(alloc);
    let image = encode_allocation_descriptor(&AllocationDescriptorV1 {
        optional_features: 0,
        xfs_project_id: 0,
        allocation_id: alloc,
        pool_id,
        tenant_id: a.tenant,
        namespace_id: a.namespace,
        allocation_generation: 1,
        segment_generation_reserved_to: 1024,
        state: AllocationState::Active,
        granted_by_capability: CAP,
        descriptor_seq: 1,
        tlvs: Vec::new(),
    })
    .unwrap();
    std::fs::write(
        path.join(format!("{}/ALLOC.desc", allocation_dir(&alloc))),
        image,
    )
    .unwrap();
    std::fs::create_dir(path.join("t")).unwrap();
    let store = open_store(&path, pool_id, ids, target);
    (Root(path), store)
}

/// A real CP-014 store over the pool root `path` as it is on disk (q79 slice 3: reopened after a crash).
fn open_store(
    path: &std::path::Path,
    pool_id: DriveId,
    ids: &Arc<SegIds>,
    target: u64,
) -> XfsStore {
    let root = std::os::fd::OwnedFd::from(std::fs::File::open(path).unwrap());
    XfsStore::new(
        root,
        XfsStoreConfig {
            node: NodeId::from_bytes([8; 16]).unwrap(),
            pool_id,
            flush_profile: FlushProfile::XfsBufferedFdatasync,
            qualification: Qualification::DevelopmentOnly,
            provider_digest: ArtifactDigest::from_cbe([0x42; 32]),
            record_alignment: 4096,
            check_block_size: 4096,
            target_size_bytes: target,
            first_segment_generation: 1,
        },
        Arc::clone(ids) as Arc<dyn SegmentIdSource>,
        Arc::new(BaselineRepr),
    )
}

/// S6.29-AIS-L1 option C, the input of the reserve-time decline. ALLOW: a node with two pools, the namespace allocated
/// on the second only, holds it (a reservation is granted). DENY: a node whose pools hold another namespace only, or
/// that has no open pool, does not (a Write reservation is declined `DECLINED_INELIGIBLE`). Read from the allocation
/// tables alone: no placement verdict is consulted.
#[test]
fn ais_l1_allocated_reads_the_open_pools_allocation_tables() {
    let c = ctx();
    let scope = c.scope();
    let mut other = allocation([0xB1; 16]);
    other.namespace = [0xEE; 16];
    let pools = vec![
        PoolData {
            id: [0x90; 16],
            allocations: vec![other.clone()],
            placement: None,
        },
        PoolData {
            id: [0x91; 16],
            allocations: vec![allocation([0xA1; 16])],
            placement: None,
        },
    ];
    assert!(allocated(&pools, scope), "allocated on pool b");
    let foreign = vec![PoolData {
        id: [0x90; 16],
        allocations: vec![other],
        placement: None,
    }];
    assert!(!allocated(&foreign, scope), "another namespace only");
    assert!(!allocated(&[], scope), "no open pool");
}

/// Design §3 item 8, ALLOW: a 64 MiB PUT (16 records of 4 MiB) on a node with two real CP-014 pools lands on both,
/// batch `b` on pool `(h + b) mod 2` under the default variant (ii), every receipt naming its pool; published, its GET
/// reads it back whole and by a range across the two pools, each record under its own pool's kernel READ scope
/// (`read_scopes`, the SEAM-04 owner's Q1 Option A). PRESERVE the control: one pool's scope alone reads none of it,
/// refused before any read with the concealed answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s627_a_64_mib_put_lands_on_both_pools_and_its_get_reads_both() {
    const LEN: usize = 64 << 20;
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let (p0, a0) = ([0x90; 16], [0xA0; 16]);
    let (p1, a1) = ([0x91; 16], [0xA1; 16]);
    let (root0, s0) = real_pool("p0", p0, a0, &ids);
    let (root1, s1) = real_pool("p1", p1, a1, &ids);
    let set = Arc::new(DriveSet::new(vec![s0, s1], DriveConfig::GENERIC).unwrap());
    let pools = vec![
        PoolData {
            id: p0,
            allocations: vec![allocation(a0)],
            placement: None,
        },
        PoolData {
            id: p1,
            allocations: vec![allocation(a1)],
            placement: None,
        },
    ];
    for p in &pools {
        for a in &p.allocations {
            set.bind_allocation(a.id, p.id).unwrap();
        }
    }
    let ctx = ctx();
    let scopes = write_scopes(&pools, &ctx, CAP).unwrap();
    assert_eq!(scopes.len(), 2, "both pools take the namespace's writes");
    let home = scopes[0].1.clone();
    let body: Vec<u8> = (0..LEN)
        .map(|i| (i % 251) as u8 ^ (i >> 20) as u8)
        .collect();
    let req = put_req(LEN as u64, b"striped-64m");
    let mut s = PutSession::begin(
        &ctx,
        &*set,
        home,
        &req,
        &EngineLimits::DEFAULT,
        StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
    )
    .unwrap();
    assert!(
        s.set_stripe(&ctx, drive_plan(&*set, scopes, 0, DEFAULT_STRIPE))
            .unwrap()
    );
    assert!(s.striped(), "a 16-record PUT spreads over both pools");
    let mut rids = Ids(0xC0, 0);
    for w in body.chunks(1 << 20) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    let pools_of: Vec<DriveId> = ready.receipts().iter().map(|r| r.locator.pool_id).collect();
    let want: Vec<DriveId> = (0..16).map(|k| [p0, p1][(k / 4) % 2]).collect();
    assert_eq!(pools_of, want, "batch b on pool (h + b) mod 2");
    // both pools hold segment bytes on disk
    for root in [&root0, &root1] {
        let used: u64 = walk(&root.0);
        assert!(used >= 32 << 20, "{}: {used} bytes", root.0.display());
    }
    let sha = *ready.sha256();
    let verdict = ready
        .verdict(
            CommitId::from_bytes([0x61; 16]).unwrap(),
            [0x5A; 16],
            LEN as u64,
            &sha,
        )
        .unwrap();
    let md = Mem::default();
    publish(
        &md,
        &PublishRequest {
            retention: nv_stx_object_io::pipeline::publication::RetentionJudgement::InTransaction(
                None,
            ),
            tso_ordered: false,
            ctx: &ctx,
            put: &req,
            verdict: &verdict,
            commit_id: CommitId::from_bytes([0x61; 16]).unwrap(),
            manifest_id: ManifestId::from_bytes([0x71; 16]).unwrap(),
            receipts: ready.receipts(),
            inline: ready.inline(),
            etag: b"\"e\"".to_vec(),
            committed_at_ns: 1,
            placement_generation: 1,
            chunks: &[],
            audit_event_id: AuditEventId::from_bytes([0xA3; 16]).unwrap(),
            outbox_event_id: OutboxEventId::from_bytes([0x22; 16]).unwrap(),
            handoff_event_id: OutboxEventId::from_bytes([0x23; 16]).unwrap(),
            staged_event_id: Some(OutboxEventId::from_bytes([0x24; 16]).unwrap()),
            committed_event_id: None,
            metering_event_id: None,
            gate: None,
            job: None,
            versioning: None,
            writer: None,
            quota: None,
            ec: None,
            release: None,
        },
    )
    .await
    .unwrap();
    let slots = nv_stx_kernel::resources::buffers::HostPool::new(
        nv_stx_kernel::resources::buffers::PoolConfig {
            slots: 8,
            slot_bytes: crate::pools::GET_SLOT_BYTES,
            align: 64,
        },
    )
    .unwrap();
    let engine = GetEngine::start(
        Snaps(md),
        Arc::clone(&set),
        slots,
        ReadConfig {
            read_workers: 2,
            verify_workers: 2,
            decode_workers: 1,
            depth: 4,
            max_streams: 2,
            readahead: 2,
            respawn: nv_stx_object_io::pipeline::stage::DEFAULT_RESPAWN,
        },
    );
    let get = |range: Option<ByteRange>| GetRequest {
        bucket: req.bucket,
        key: req.key.clone(),
        version: VersionSelector::Current,
        range: range.into(),
    };
    let exec = ExecutionGeneration::new(1).unwrap();
    // records 3 (pool 0) and 4 (pool 1) meet at 16 MiB
    let (lo, hi) = ((16 << 20) - 3000, (16 << 20) + 5000);
    for (r, want) in [
        (None, &body[..]),
        (
            Some(ByteRange::new(lo as u64, hi as u64).unwrap()),
            &body[lo..hi],
        ),
    ] {
        let scopes = read_scopes(&pools, &ctx, CAP).unwrap();
        let mut g = engine
            .get(Arc::clone(&ctx), &get(r), scopes, exec)
            .await
            .unwrap();
        let mut got = Vec::with_capacity(want.len());
        while let Some(item) = g.next().await {
            got.extend_from_slice(item.unwrap().view());
        }
        assert!(got == want, "{r:?}: {} bytes back", got.len());
    }
    // control: pool 0's scope alone, both pools local: pool 1's records are refused before any read
    let one = store_scope_only(&pools[0], &ctx);
    let e = engine
        .get(
            Arc::clone(&ctx),
            &get(None),
            ReadScopes::new(vec![one], vec![p0, p1]).unwrap(),
            exec,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&e, GetError::Scope(e) if e.code() == err::ERR_NOT_AVAILABLE),
        "{e:?}"
    );
}

/// The published rows of a [`Mem`] as a read-snapshot source (the sealer's double opens no snapshot): each snapshot
/// copies the committed rows at open and reads them through the SEAM-03 §3.7b key builder, which refuses a key outside
/// the snapshot's scope, as CP-019's `read_snapshot` does.
struct Snaps(Mem);

struct Snap {
    scope: MetadataScope,
    rows: std::collections::BTreeMap<Vec<u8>, (u64, Vec<u8>)>,
}

impl ReadSnapshot for Snap {
    fn scope(&self) -> &MetadataScope {
        &self.scope
    }
    fn snapshot_version(&self) -> core::num::NonZeroU64 {
        core::num::NonZeroU64::MIN
    }
    fn get<R: SnapshotRecord>(
        &mut self,
        k: &R::Key,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        let out = snapshot_key::<R>(&self.scope, k, std::time::Instant::now()).and_then(|key| {
            self.rows
                .get(&key)
                .map(|(revision, body)| {
                    R::decode_body(body, R::SCHEMA_VERSION).map(|record| Versioned {
                        record,
                        revision: *revision,
                    })
                })
                .transpose()
        });
        std::future::ready(out)
    }
}

impl SnapshotSource for Snaps {
    type Snap<'a> = Snap;
    fn open_snapshot<'a>(
        &'a self,
        scope: &'a MetadataScope,
    ) -> impl Future<Output = Result<Snap, NvStxError>> + Send + 'a {
        let snap = snapshot_scope(scope, None, std::time::Instant::now()).map(|scope| Snap {
            scope,
            rows: self.0.rows.lock().unwrap().clone(),
        });
        std::future::ready(snap)
    }
}

/// The READ scope of `p` alone (serve.rs `store_scope` over that one pool's table).
fn store_scope_only(p: &PoolData, ctx: &nv_stx_types::context::RequestContext) -> StoreScope {
    super::store_scope(&p.allocations, ctx, CAP, StoreOps::READ).unwrap()
}

/// The bytes of every file under `dir`.
fn walk(dir: &std::path::Path) -> u64 {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| {
            let m = e.metadata().unwrap();
            if m.is_dir() { walk(&e.path()) } else { m.len() }
        })
        .sum()
}

/// q79 slice 3 (operator ruling q117: the acceptance bar is recovery from the data blocks alone). A one-sync PutObject
/// of six records striped over two real CP-014 pools (batches of four: records 1-4 on one pool, 5 on the other) holds
/// its last record until the five earlier ones are durable,
/// then writes it with the OBJECT_META v5 that lists them (ID, locator, SHA-256). The process then "crashes": every
/// store is dropped and nothing is published, so no metadata row exists. Reopened from disk, the scan of the pools finds
/// the one carrier; each earlier record, read back by the locator its entry names on whichever pool holds it, hashes to
/// its entry's digest, and the records joined in order are the body, whose digest is the one the carrier recorded. The
/// oracles are the body itself and Python `hashlib` digests of it, never a value the product computed.
#[cfg(feature = "data-path")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q79_a_multi_record_one_sync_body_is_rebuilt_from_its_blocks_alone() {
    use nv_stx_format::object_meta::{MetaAudit, MetaEarlierRecord, ObjectMetaV1, TLV_OBJECT_META};
    /// `hashlib.sha256(b[k*4096:(k+1)*4096])` for the body below, k = 0..5, and of the whole body.
    const SHA: [&str; 5] = [
        "d67c656e01756650d77717b0839985a056ec28ffe174601d690fc407a2ceffca",
        "2e13fb740c07993dfd4f3d696f66b037abfa0b5a3dec47da8bd6ea84201b9013",
        "9f54e7ab01fe50508a6abf926e74a3a062417a3240bcca406cf7e9ac7e123d31",
        "bd0d6f36f0ca99d07eb313dacbda6b598a3e8ff33565bcb878b86b2d0232619c",
        "ebac248ce23a2c9c796860cd8b16293a2d3fa1f84597f94b7f40605f7c95a9d8",
    ];
    const SHA_ALL: &str = "c1eb350d1f38825ae32fa469da2d85ed7a4ab60a3aa8435b503acc65b2b5585d";
    const RS: usize = 4096;
    const LEN: usize = 5 * RS + 100;
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let (p0, a0) = ([0x92; 16], [0xA2; 16]);
    let (p1, a1) = ([0x93; 16], [0xA3; 16]);
    let (root0, s0) = real_pool("q79-p0", p0, a0, &ids);
    let (root1, s1) = real_pool("q79-p1", p1, a1, &ids);
    let set = Arc::new(DriveSet::new(vec![s0, s1], DriveConfig::GENERIC).unwrap());
    let pools = vec![
        PoolData {
            id: p0,
            allocations: vec![allocation(a0)],
            placement: None,
        },
        PoolData {
            id: p1,
            allocations: vec![allocation(a1)],
            placement: None,
        },
    ];
    for p in &pools {
        for a in &p.allocations {
            set.bind_allocation(a.id, p.id).unwrap();
        }
    }
    let ctx = ctx();
    let scopes = write_scopes(&pools, &ctx, CAP).unwrap();
    let home = scopes[0].1.clone();
    // python: bytes((i % 251) ^ ((i >> 12) & 0xff) for i in range(LEN))
    let body: Vec<u8> = (0..LEN)
        .map(|i| (i % 251) as u8 ^ ((i >> 12) & 0xff) as u8)
        .collect();
    let req = put_req(LEN as u64, b"q79-six-records");
    let limits = EngineLimits {
        record_size: RS as u64,
        ..EngineLimits::DEFAULT
    };
    let mut s = PutSession::begin(
        &ctx,
        &*set,
        home,
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
    )
    .unwrap();
    assert!(
        s.set_stripe(&ctx, drive_plan(&*set, scopes, 0, DEFAULT_STRIPE))
            .unwrap()
    );
    assert!(
        s.defer_last_record(),
        "a six-record body holds its last record"
    );
    let mut rids = Ids(0xD0, 0);
    for w in body.chunks(5000) {
        s.write(w, &mut rids).await.unwrap();
    }
    let (mut ready, held) = s.finish_deferred().unwrap();
    let held = held.expect("the last record is held");
    assert_eq!(
        ready.receipts().len(),
        5,
        "every earlier record is durable first"
    );
    let earlier: Vec<MetaEarlierRecord> = ready
        .receipts()
        .iter()
        .zip(held.earlier_sha256())
        .map(|(r, sha256)| MetaEarlierRecord {
            record_id: *r.record_id.as_bytes(),
            locator: r.locator,
            sha256: *sha256,
        })
        .collect();
    let meta = ObjectMetaV1 {
        bucket: *req.bucket.as_bytes(),
        generation: *req.generation.as_bytes(),
        commit_id: [0x61; 16],
        manifest_id: [0x71; 16],
        policy_generation: 1,
        placement_generation: 1,
        committed_at_ns: 1,
        logical_length: ready.logical_length(),
        sha256: *ready.sha256(),
        etag: b"\"e\"".to_vec(),
        key: req.key.as_bytes().to_vec(),
        content_type: Vec::new(),
        principal: vec![0x16; 59],
        user_metadata: Vec::new(),
        tags: Vec::new(),
        records: Vec::new(),
        carrier_is_object: false,
        audit: Some(MetaAudit {
            request_id: [0x23; 16],
            audit_event_id: [0x24; 16],
        }),
        part: None,
        complete: None,
        earlier,
        chain: None,
    };
    let carrier_id = RecordId::from_bytes([0xD9; 16]).unwrap();
    let r = held
        .write(carrier_id, Some(meta.encode().unwrap()))
        .await
        .unwrap();
    ready.push_deferred_receipt(r).unwrap();
    assert_eq!(ready.receipts().len(), 6);
    // the crash: every store is closed and nothing was published
    drop(held);
    drop(set);
    let stores = [
        (
            p0,
            open_store(&root0.0, p0, &ids, 1 << 26),
            store_scope_only(&pools[0], &ctx),
        ),
        (
            p1,
            open_store(&root1.0, p1, &ids, 1 << 26),
            store_scope_only(&pools[1], &ctx),
        ),
    ];
    let mut found = Vec::new();
    for (_, st, read) in &stores {
        found.extend(st.scan_object_meta_blocking(read).unwrap());
    }
    assert_eq!(found.len(), 1, "one carrier on the pools: {found:?}");
    let (m, carrier) = found.pop().unwrap();
    assert_eq!(carrier.record_id, carrier_id);
    assert!(!m.carrier_is_object && m.records.is_empty());
    assert_eq!(m.earlier.len(), 5);
    assert_eq!(
        (m.logical_length, hex(&m.sha256)),
        (LEN as u64, SHA_ALL.to_owned())
    );
    let domain = ctx.bucket().unwrap().encryption.security_domain;
    let read_at = |id: [u8; 16], locator: RecordLocatorV1| {
        let (_, st, read) = stores
            .iter()
            .find(|(p, _, _)| *p == locator.pool_id)
            .expect("the entry names one of the node's pools");
        let mut buf = vec![0u8; 2 * RS];
        let req = ReadRequest {
            record_id: RecordId::from_bytes(id).unwrap(),
            security_domain: domain,
            locator,
            range: None,
        };
        async move {
            let rec: EncodedRecord<&mut [u8]> = st.read_record(read, req, &mut buf).await.unwrap();
            assert!(
                rec.header.tlvs.iter().all(|t| t.typ != TLV_OBJECT_META),
                "an earlier record carries no mark"
            );
            rec.payload.to_vec()
        }
    };
    let mut rebuilt = Vec::new();
    let mut on = std::collections::BTreeSet::new();
    for (k, e) in m.earlier.iter().enumerate() {
        on.insert(e.locator.pool_id);
        assert_eq!(hex(&e.sha256), SHA[k], "entry {k}'s digest");
        let bytes = read_at(e.record_id, e.locator).await;
        assert_eq!(
            bytes,
            body[k * RS..(k + 1) * RS],
            "record {k} read back by its entry"
        );
        rebuilt.extend_from_slice(&bytes);
    }
    assert_eq!(on.len(), 2, "the earlier records sit on both pools");
    let mut buf = vec![0u8; 2 * RS];
    let last = stores
        .iter()
        .find(|(p, _, _)| *p == carrier.locator.pool_id)
        .map(|(_, st, read)| (st, read))
        .unwrap();
    let tail = last
        .0
        .read_record(
            last.1,
            ReadRequest {
                record_id: carrier.record_id,
                security_domain: domain,
                locator: carrier.locator,
                range: None,
            },
            &mut buf,
        )
        .await
        .unwrap()
        .payload
        .to_vec();
    rebuilt.extend_from_slice(&tail);
    assert_eq!(rebuilt, body, "the body rebuilt from its blocks alone");
}

/// C0b (XO ruling, 13 November 2026; the rollback MED of q79 C0 #2204). A carrier the start's scan quarantines (one
/// this build cannot read: a newer build's OBJECT_META v5 after a rollback is `PF_FORMAT_UNSUPPORTED`) may list
/// earlier records on other segments that no scanned meta names and that have no metadata row. Here three records
/// written and never published stand for them (their segment holds nothing else), on a real CP-014 pool, swept by the product
/// reclaimer with a zero delay over several passes. DENY: with the namespace's orphans held (`hold_orphans`, which the
/// scan's quarantine sets) every record survives and nothing is unlinked. ALLOW: the same namespace with no hold
/// reclaims them.
#[cfg(feature = "data-path")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c0b_a_namespace_whose_scan_quarantined_a_region_keeps_its_row_less_records() {
    use crate::exec::reclaim::Reclaimer;
    for held in [true, false] {
        let ids = Arc::new(SegIds(AtomicU64::new(0)));
        let tag = if held { "c0b-held" } else { "c0b-free" };
        let (p0, a0) = ([0xB4; 16], [0xC4; 16]);
        let (_root, s0) = real_pool(tag, p0, a0, &ids);
        let pools = vec![PoolData {
            id: p0,
            allocations: vec![allocation(a0)],
            placement: None,
        }];
        let set = Arc::new(DriveSet::new(vec![s0], DriveConfig::GENERIC).unwrap());
        set.bind_allocation(a0, p0).unwrap();
        let ctx = ctx();
        let scopes = write_scopes(&pools, &ctx, CAP).unwrap();
        let home = scopes[0].1.clone();
        let body = vec![0x5Au8; 3 << 20];
        let req = put_req(body.len() as u64, b"c0b");
        let limits = EngineLimits {
            record_size: 1 << 20,
            ..EngineLimits::DEFAULT
        };
        let mut s = PutSession::begin(
            &ctx,
            &*set,
            home,
            &req,
            &limits,
            StagingLeaseId::from_bytes([0x43; 16]).unwrap(),
        )
        .unwrap();
        let mut rids = Ids(0xB0, 0);
        s.write(&body, &mut rids).await.unwrap();
        let ready = s.finish().unwrap();
        let records: Vec<RecordId> = ready.receipts().iter().map(|r| r.record_id).collect();
        assert_eq!(records.len(), 3, "harness: three records");
        let md = Mem::default();
        let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
        reclaim.note(&ctx, CAP);
        if held {
            let sc = ctx.scope();
            reclaim.hold_orphans(*sc.tenant.as_bytes(), *sc.namespace.as_bytes());
        }
        // several passes: the first sights each orphan (its clock starts), later ones may take it
        let mut unlinked = 0;
        for _ in 0..4 {
            let run = reclaim
                .run_once(&md, &*set, |ctx, cap| {
                    pools
                        .iter()
                        .filter_map(|p| {
                            Some((
                                super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                                super::store_scope(&p.allocations, ctx, cap, StoreOps::RECLAIM)?,
                            ))
                        })
                        .collect()
                })
                .await;
            unlinked += run.unlinked_segments;
        }
        let on: Vec<RecordId> = set
            .scan_segments(&store_scope_only(&pools[0], &ctx))
            .await
            .unwrap()
            .iter()
            .flat_map(|g| g.records.iter().map(|r| r.record_id))
            .collect();
        if held {
            assert_eq!(unlinked, 0, "held: nothing unlinked");
            assert!(
                records.iter().all(|r| on.contains(r)),
                "held: every row-less record survives the delay"
            );
        } else {
            assert!(unlinked > 0, "not held: the orphans are reclaimed");
            assert!(
                records.iter().any(|r| !on.contains(r)),
                "not held: row-less records are unlinked"
            );
        }
    }
}
