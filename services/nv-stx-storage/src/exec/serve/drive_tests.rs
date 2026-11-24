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
pub(in crate::exec) mod cp011_e2e;

// S4.32 slice S2: the C4 PEER target over a real CP-014 pool
#[cfg(test)]
pub(crate) mod peer_stage_tests;

// S4.32 slice S4: the C4 coordinator against real S2 targets, two or three storages in process
#[cfg(test)]
mod peer_client_tests;

// S4.8 task 3: CP-010 compressed PUT and GET over a real pool (no KMS)
#[cfg(feature = "provider-cp-010")]
#[cfg(test)]
pub(in crate::exec) mod cp010_e2e;
// S4.9 slice 1: CP-009 dedup on PUT end to end (default and generic builds)
#[cfg(feature = "provider-cp-009")]
#[cfg(test)]
pub(in crate::exec) mod cp009_e2e;

/// The one full literal of a [`PublishRequest`] in this crate's tests (the same values as object-io's own
/// `PublishRequest::test_default`, which another crate cannot see): fixed non-zero test IDs, no records, `None` and
/// `false` for every optional input. A test overrides only what it is about with `..publish_request_default(..)`.
pub(in crate::exec) fn publish_request_default<'a>(
    ctx: &'a nv_stx_types::context::RequestContext,
    put: &'a PutRequest,
    verdict: &'a nv_stx_object_io::pipeline::put::PermitVerdict,
) -> PublishRequest<'a> {
    PublishRequest {
        ctx,
        put,
        verdict,
        commit_id: CommitId::from_bytes([0x61; 16]).unwrap(),
        manifest_id: ManifestId::from_bytes([0x71; 16]).unwrap(),
        receipts: &[],
        key_refs: &[],
        inline: None,
        etag: Vec::new(),
        committed_at_ns: 0,
        lease_guard: None,
        tso_ordered: false,
        answered: false,
        placement_generation: 1,
        quota: None,
        chunks: &[],
        audit_event_id: AuditEventId::from_bytes([0xA3; 16]).unwrap(),
        outbox_event_id: OutboxEventId::from_bytes([0x22; 16]).unwrap(),
        handoff_event_id: OutboxEventId::from_bytes([0x23; 16]).unwrap(),
        staged_event_id: Some(OutboxEventId::from_bytes([0x24; 16]).unwrap()),
        committed_event_id: None,
        metering_event_id: None,
        gate: None,
        job: None,
        backup: None,
        versioning: None,
        retention: Default::default(),
        writer: None,
        ec: None,
        copies: None,
        release: None,
        held_marker: false,
        dedup: None,
    }
}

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
        expected_head: None,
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
    direct_min_object_bytes: 0,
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

/// A process-wide draw number in every [`SegIds`] ID: beds count from the same start, and CP-014's failpoints are
/// process-global keyed by segment ID, so without it a test arming one bed's segment shared its hits with any other
/// test reading the same-numbered segment of its own bed (the fd-limit scrub test's two-hit case flaked 1 in 6).
static SEG_DRAW: AtomicU64 = AtomicU64::new(0);

impl SegmentIdSource for SegIds {
    fn segment_id(&self) -> Result<[u8; 16], PfError> {
        let n = self.0.fetch_add(1, Ordering::Relaxed) + 1;
        let draw = SEG_DRAW.fetch_add(1, Ordering::Relaxed) + 1;
        let mut id = [0x5E; 16];
        id[..8].copy_from_slice(&draw.to_le_bytes());
        id[8..].copy_from_slice(&n.to_le_bytes());
        Ok(id)
    }
}

impl PoolIdOf for XfsStore {
    fn pool_id(&self) -> DriveId {
        self.config().pool_id
    }
}

/// (arm-main-red dc432c77336e) Raises this test process's soft `RLIMIT_NOFILE` to its hard limit, once. Every real
/// pool a test bed opens holds its directory, lane and segment files, and libtest runs up to `RUST_TEST_THREADS` beds at
/// once: the aarch64 runner's session, scope and `unshare` all inherit a soft limit of 1024 (hard 1048576, read on the
/// builder 19 November 2026), where the x86 builders give 65536, so concurrent EC beds ran out of descriptors there
/// (`EMFILE` in a plain `read_dir`). A harness setting for the test process only: no product code reads it.
pub(in crate::exec) fn raise_nofile() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
        let Rlimit { current, maximum } = getrlimit(Resource::Nofile);
        if current < maximum {
            // the soft limit may always be raised up to the hard one, unprivileged
            setrlimit(
                Resource::Nofile,
                Rlimit {
                    current: maximum,
                    maximum,
                },
            )
            .unwrap();
        }
    });
}

/// The descriptor ceiling a test bed opens its pools under: the hard limit, once any real pool was opened.
#[test]
fn a_real_pool_raises_the_test_process_soft_nofile_to_its_hard_limit() {
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let _pool = real_pool("nofile", [0x9E; 16], [0xAE; 16], &ids);
    let rustix::process::Rlimit { current, maximum } =
        rustix::process::getrlimit(rustix::process::Resource::Nofile);
    assert_eq!(
        current, maximum,
        "soft {current:?} is the hard limit {maximum:?}"
    );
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
    real_pool_on(tag, pool_id, alloc, ids, target, [8; 16])
}

/// [`real_pool_sized`] of the storage node `node` (S4.32 S4: several storages in one test, each its own node).
fn real_pool_on(
    tag: &str,
    pool_id: DriveId,
    alloc: [u8; 16],
    ids: &Arc<SegIds>,
    target: u64,
    node: [u8; 16],
) -> (Root, XfsStore) {
    real_pool_ids(
        tag,
        pool_id,
        alloc,
        Arc::clone(ids) as Arc<dyn SegmentIdSource>,
        target,
        node,
    )
}

/// [`real_pool_on`] drawing its segment IDs from `ids` (S4.32 S4e: a golden test's own deterministic source, so its
/// stored bytes do not depend on the other tests' draws of [`SEG_DRAW`]).
fn real_pool_ids(
    tag: &str,
    pool_id: DriveId,
    alloc: [u8; 16],
    ids: Arc<dyn SegmentIdSource>,
    target: u64,
    node: [u8; 16],
) -> (Root, XfsStore) {
    use nv_stx_cp_014_xfs_store::lane::allocation_dir;
    use nv_stx_format::desc::{
        AllocationDescriptorV1, AllocationState, encode_allocation_descriptor,
    };
    raise_nofile();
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
    let store = open_store_ids(&path, pool_id, ids, target, node);
    (Root(path), store)
}

/// A real CP-014 store over the pool root `path` as it is on disk (q79 slice 3: reopened after a crash).
fn open_store(
    path: &std::path::Path,
    pool_id: DriveId,
    ids: &Arc<SegIds>,
    target: u64,
) -> XfsStore {
    open_store_on(path, pool_id, ids, target, [8; 16])
}

/// [`open_store`] whose receipts name the storage node `node`.
fn open_store_on(
    path: &std::path::Path,
    pool_id: DriveId,
    ids: &Arc<SegIds>,
    target: u64,
    node: [u8; 16],
) -> XfsStore {
    open_store_ids(
        path,
        pool_id,
        Arc::clone(ids) as Arc<dyn SegmentIdSource>,
        target,
        node,
    )
}

/// [`open_store_on`] drawing its segment IDs from `ids`.
fn open_store_ids(
    path: &std::path::Path,
    pool_id: DriveId,
    ids: Arc<dyn SegmentIdSource>,
    target: u64,
    node: [u8; 16],
) -> XfsStore {
    let root = std::os::fd::OwnedFd::from(std::fs::File::open(path).unwrap());
    XfsStore::new(
        root,
        XfsStoreConfig {
            node: NodeId::from_bytes(node).unwrap(),
            pool_id,
            flush_profile: FlushProfile::XfsBufferedFdatasync,
            qualification: Qualification::DevelopmentOnly,
            provider_digest: ArtifactDigest::from_cbe([0x42; 32]),
            record_alignment: 4096,
            check_block_size: 4096,
            target_size_bytes: target,
            first_segment_generation: 1,
        },
        ids,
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
    let sha = *ready.sha256().expect("whole digest");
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
            lease_guard: None,
            retention: nv_stx_object_io::pipeline::publication::RetentionJudgement::InTransaction(
                None,
            ),
            receipts: ready.receipts(),
            key_refs: &[],
            inline: ready.inline(),
            etag: b"\"e\"".to_vec(),
            committed_at_ns: 1,
            ..publish_request_default(&ctx, &req, &verdict)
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
        Snaps(md, None),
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
/// S4.12b C3: called on every snapshot read (a test watches what the GET engine holds while it plans).
type SnapProbe = Arc<dyn Fn() + Send + Sync>;

struct Snaps(Mem, Option<SnapProbe>);

struct Snap {
    scope: MetadataScope,
    rows: std::collections::BTreeMap<Vec<u8>, (u64, Vec<u8>)>,
    probe: Option<SnapProbe>,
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
        if let Some(probe) = &self.probe {
            probe();
        }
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
    /// (S4.3 PR-B) The §3.7b range read over the copied rows: the range builder's bounds, then each row's decode and
    /// R9 check, as CP-019's `ScopedSnapshot::scan`.
    fn scan<R: SnapshotRecord>(
        &mut self,
        r: &nv_stx_metadata::authority::ScopedRange<R>,
        limit: u32,
    ) -> impl Future<Output = Result<nv_stx_metadata::authority::ScanRows<R>, MdError>> + Send
    where
        R::Key: nv_stx_metadata::authority::ScanKey,
    {
        use nv_stx_metadata::authority::ScanKey as _;
        let out = nv_stx_metadata::authority::snapshot_range::<R>(
            &self.scope,
            r,
            limit,
            std::time::Instant::now(),
        )
        .and_then(|range| {
            self.rows
                .range(range.start..range.end)
                .take(limit as usize)
                .map(|(k, (revision, body))| {
                    let record = R::decode_body(body, R::SCHEMA_VERSION)?;
                    assert!(
                        record.owns_key(k).unwrap(),
                        "harness: R9 holds for a stored row"
                    );
                    Ok((
                        R::Key::decode_under(&self.scope, k)?,
                        Versioned {
                            record,
                            revision: *revision,
                        },
                    ))
                })
                .collect()
        });
        std::future::ready(out)
    }
    /// (S4.3 slices (a)+(b)) The census page read over the copied rows: the range builder's bounds, then the page
    /// builder's checks and decode, as CP-019's.
    fn scan_directory_census(
        &mut self,
        part: nv_stx_metadata::authority::CensusPart,
        after: Option<nv_stx_metadata::authority::CensusCursor>,
        limit: u32,
    ) -> impl Future<Output = Result<nv_stx_metadata::authority::CensusPage, MdError>> + Send {
        use nv_stx_metadata::authority::Record as _;
        use nv_stx_metadata::records::record_directory::RecordDirectoryEntry;
        let out = nv_stx_metadata::authority::directory_census_range(
            &self.scope,
            part,
            after.as_ref(),
            limit,
            std::time::Instant::now(),
        )
        .and_then(|range| {
            let pairs = self
                .rows
                .range(range.start..range.end)
                .take(limit as usize)
                .map(|(k, (_, body))| (k.clone(), body.clone()))
                .collect();
            nv_stx_metadata::authority::directory_census_page(
                &self.scope,
                part,
                pairs,
                limit,
                |_, body| {
                    RecordDirectoryEntry::decode_body(body, RecordDirectoryEntry::SCHEMA_VERSION)
                        .map(|record| Versioned {
                            record,
                            revision: 1,
                        })
                },
            )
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
            probe: self.1.clone(),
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
/// then writes it with the OBJECT_META that lists them (ID, locator, and since q79 slice 3 option (a) each record's
/// logical length and whole-payload CRC-32C: v7). The process then "crashes": every store is dropped and nothing is
/// published, so no metadata row exists. Reopened from disk, the scan of the pools finds the one carrier; each earlier
/// record, read back by the locator its entry names on whichever pool holds it, has its entry's length and CRC-32C, and
/// the records joined in order are the body, whose digest is the one the carrier recorded. The oracles are the body
/// itself, CRC-32C/ISCSI literals of its records from a Python bit-loop and a Python `hashlib` digest of it, never a
/// value the product computed.
#[cfg(feature = "data-path")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q79_a_multi_record_one_sync_body_is_rebuilt_from_its_blocks_alone() {
    use nv_stx_format::object_meta::{EntryCheck, MetaAudit, ObjectMetaV1, TLV_OBJECT_META};
    /// Python: the reflected CRC-32C (poly 0x82F63B78, init and xorout 0xFFFFFFFF, bit loop) of `b[k*4096:(k+1)*4096]`
    /// for the body below, k = 0..5 (the same script reproduces the pre-slice-3 `hashlib` literals of these records).
    const CRC: [u32; 5] = [
        0x7190_77FC,
        0x157A_98F2,
        0x18D4_0C5C,
        0xAD7C_933E,
        0x0E95_70EF,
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
    // the entries `put`'s `object_meta_value` writes: the held ones, each from its receipt
    let earlier = held.earlier().to_vec();
    assert_eq!(earlier.len(), ready.receipts().len());
    let meta = ObjectMetaV1 {
        bucket: *req.bucket.as_bytes(),
        generation: *req.generation.as_bytes(),
        commit_id: [0x61; 16],
        manifest_id: [0x71; 16],
        policy_generation: 1,
        placement_generation: 1,
        committed_at_ns: 1,
        logical_length: ready.logical_length(),
        sha256: ready.sha256().copied(),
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
        (m.logical_length, hex(&m.sha256.expect("whole digest"))),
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
        assert_eq!(
            e.check,
            EntryCheck::Crc {
                logical_length: RS as u64,
                payload_crc32c: CRC[k]
            },
            "entry {k}'s length and CRC-32C"
        );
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

/// q79 slice 3 option (a), ruling condition 2 on a real pool. A one-sync PutObject of three records on one real CP-014
/// pool holds its last record and writes it with the v7 carrier listing the two earlier ones (length and whole-payload
/// CRC-32C from their receipts). After the "crash" (every store dropped, nothing published) the pool is reopened.
/// ALLOW: the scan finds the carrier and the replay's own reader (`serve::read_earlier`) checks both earlier records.
/// DENY: one payload byte of the second record is flipped in its segment file on disk (found by its bytes, so no
/// offset is assumed); after another reopen the scan still lists the carrier (the record's prefix is intact, so the
/// later carrier is still replayed), and the same reader refuses the body `IO_INTEGRITY_FAILURE`, the code the replay
/// turns into loss with the carrier held (`bench_replay_tests`'
/// `q79_a_corrupted_earlier_record_holds_the_carrier_and_never_publishes_a_short_object`). On disk the flip fails the
/// record's block CRCs, which its locator's prefix CRC pins, before the entry is compared; a flip that passes the
/// store's frame checks cannot be made here without rewriting the prefix and so the locator, and is the unit case
/// "frame-valid" there, which only the entry's CRC refuses.
#[cfg(feature = "data-path")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q79_s3_a_flipped_earlier_record_byte_on_disk_is_loss() {
    use nv_stx_format::object_meta::{EntryCheck, MetaAudit, ObjectMetaV1};
    const RS: usize = 4096;
    const LEN: usize = 2 * RS + 100;
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let (p0, a0) = ([0x96; 16], [0xA6; 16]);
    let (root0, s0) = real_pool("q79s3-flip", p0, a0, &ids);
    let set = Arc::new(DriveSet::new(vec![s0], DriveConfig::GENERIC).unwrap());
    let pools = vec![PoolData {
        id: p0,
        allocations: vec![allocation(a0)],
        placement: None,
    }];
    set.bind_allocation(a0, p0).unwrap();
    let ctx = ctx();
    let scopes = write_scopes(&pools, &ctx, CAP).unwrap();
    let home = scopes[0].1.clone();
    // python: bytes((i % 251) ^ ((i >> 12) & 0xff) for i in range(LEN)): each 4 KiB record's bytes differ
    let body: Vec<u8> = (0..LEN)
        .map(|i| (i % 251) as u8 ^ ((i >> 12) & 0xff) as u8)
        .collect();
    let req = put_req(LEN as u64, b"q79-s3-flip");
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
        StagingLeaseId::from_bytes([0x44; 16]).unwrap(),
    )
    .unwrap();
    assert!(
        s.defer_last_record(),
        "a three-record body holds its last record"
    );
    let mut rids = Ids(0xF0, 0);
    for w in body.chunks(5000) {
        s.write(w, &mut rids).await.unwrap();
    }
    let (mut ready, held) = s.finish_deferred().unwrap();
    let held = held.expect("the last record is held");
    let earlier = held.earlier().to_vec();
    assert_eq!(earlier.len(), 2, "two earlier records");
    assert!(
        earlier
            .iter()
            .all(|e| matches!(e.check, EntryCheck::Crc { logical_length, .. } if logical_length == RS as u64)),
        "CRC entries of the records' lengths: {earlier:?}"
    );
    let meta = ObjectMetaV1 {
        bucket: *req.bucket.as_bytes(),
        generation: *req.generation.as_bytes(),
        commit_id: [0x63; 16],
        manifest_id: [0x73; 16],
        policy_generation: 1,
        placement_generation: 1,
        committed_at_ns: 1,
        logical_length: ready.logical_length(),
        sha256: ready.sha256().copied(),
        etag: b"\"e\"".to_vec(),
        key: req.key.as_bytes().to_vec(),
        content_type: Vec::new(),
        principal: vec![0x16; 59],
        user_metadata: Vec::new(),
        tags: Vec::new(),
        records: Vec::new(),
        carrier_is_object: false,
        audit: Some(MetaAudit {
            request_id: [0x27; 16],
            audit_event_id: [0x28; 16],
        }),
        part: None,
        complete: None,
        earlier,
        chain: None,
    };
    let value = meta.encode().unwrap();
    // q143 = B: the writer's v9 (v7's carrier-2 shape, whole SHA flag set)
    assert_eq!(value.get(8..10), Some(&[9u8, 0][..]), "the writer's v9");
    let carrier_id = RecordId::from_bytes([0xF9; 16]).unwrap();
    let r = held.write(carrier_id, Some(value)).await.unwrap();
    ready.push_deferred_receipt(r).unwrap();
    // the crash: every store is closed and nothing was published
    drop(held);
    drop(set);
    // the restart: the carrier's earlier records through the replay's own reader
    let replay = || {
        let st = open_store(&root0.0, p0, &ids, 1 << 26);
        let read = store_scope_only(&pools[0], &ctx);
        let mut found = st.scan_object_meta_blocking(&read).unwrap();
        assert_eq!(found.len(), 1, "one carrier on the pool: {found:?}");
        let (m, carrier) = found.pop().unwrap();
        assert_eq!(carrier.record_id, carrier_id);
        let node: Vec<(&XfsStore, &[Allocation])> = vec![(&st, pools[0].allocations.as_slice())];
        super::read_earlier(&node, CAP, &m.earlier, &carrier)
    };
    let checked = replay().expect("ALLOW: the intact records check");
    assert_eq!(checked.len(), 2);
    // one payload byte of the second record, flipped where its bytes sit in its segment file
    let rec = &body[RS..2 * RS];
    let mut flipped = 0;
    let mut stack = vec![root0.0.clone()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let mut bytes = std::fs::read(&p).unwrap();
            if let Some(at) = bytes.windows(RS).position(|w| w == rec) {
                bytes[at + 1000] ^= 0x01;
                std::fs::write(&p, &bytes).unwrap();
                flipped += 1;
            }
        }
    }
    assert_eq!(
        flipped, 1,
        "harness: the record's bytes sit once on the pool"
    );
    let e = replay().expect_err("DENY: a flipped earlier record is never checked whole");
    assert_eq!(e.code(), nv_stx_errors::io::IO_INTEGRITY_FAILURE);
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
            let run = Box::pin(reclaim.run_once(&md, &*set, |ctx, cap| {
                pools
                    .iter()
                    .filter_map(|p| {
                        Some((
                            super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                            super::store_scope(&p.allocations, ctx, cap, StoreOps::RECLAIM)?,
                        ))
                    })
                    .collect()
            }))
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

/// S1.19 B5-11 (SEAM-04 §3.19 step 3, XO ruling option (a) of 16 November 2026), on a real CP-014 pool through the
/// product's start hand-off (`note_torn_tails`) and the reclaimer's pass (`Reclaimer::seal_torn`). A 3 MiB PUT (three
/// 1 MiB records on one segment) is written, the "crash" drops the store, and the segment is cut 128 bytes into its last
/// record (past its record ID); the pool is reopened and scanned as the start scans it. Either way the tail waits until a
/// request notes its namespace, and the first two records read back after the pass. ALLOW: never published (no row
/// names the torn record): one pass truncates and seals the segment at the cut. DENY: published (its RecordDirectory
/// entry names the torn offset): corruption, nothing cut (the file is byte-identical), the segment held (never
/// reclaimed).
#[cfg(feature = "data-path")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b5_11_a_torn_tail_no_row_names_is_sealed_at_the_cut_and_a_named_one_is_kept_and_held() {
    use crate::exec::reclaim::{Reclaimer, TornRun};
    for referenced in [false, true] {
        let ids = Arc::new(SegIds(AtomicU64::new(0)));
        let tag = if referenced { "b511-ref" } else { "b511-free" };
        let (p0, a0) = ([0xB5; 16], [0xC5; 16]);
        let (root, s0) = real_pool(tag, p0, a0, &ids);
        let pools = vec![PoolData {
            id: p0,
            allocations: vec![allocation(a0)],
            placement: None,
        }];
        let ctx = ctx();
        let body = vec![0x5Bu8; 3 << 20];
        let req = put_req(body.len() as u64, b"b511");
        let md = Mem::default();
        // the GET engine's own snapshot source holds the same published rows (the double is not shared)
        let md_get = Mem::default();
        let receipts: Vec<DurabilityReceipt> = {
            let set = Arc::new(DriveSet::new(vec![s0], DriveConfig::GENERIC).unwrap());
            set.bind_allocation(a0, p0).unwrap();
            let scopes = write_scopes(&pools, &ctx, CAP).unwrap();
            let home = scopes[0].1.clone();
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
                StagingLeaseId::from_bytes([0x45; 16]).unwrap(),
            )
            .unwrap();
            let mut rids = Ids(0xB5, 0);
            s.write(&body, &mut rids).await.unwrap();
            let ready = s.finish().unwrap();
            if referenced {
                let sha = *ready.sha256().expect("whole digest");
                let verdict = ready
                    .verdict(
                        CommitId::from_bytes([0x61; 16]).unwrap(),
                        [0x5A; 16],
                        body.len() as u64,
                        &sha,
                    )
                    .unwrap();
                for m in [&md, &md_get] {
                    publish(
                        m,
                        &PublishRequest {
                            retention:
                                nv_stx_object_io::pipeline::publication::RetentionJudgement::InTransaction(
                                    None,
                                ),
                            receipts: ready.receipts(),
                            inline: ready.inline(),
                            etag: b"\"e\"".to_vec(),
                            committed_at_ns: 1,
                            ..publish_request_default(&ctx, &req, &verdict)
                        },
                    )
                    .await
                    .unwrap();
                }
            }
            ready.receipts().to_vec()
        };
        assert_eq!(receipts.len(), 3, "harness: three records");
        let last = receipts[2].locator;
        assert!(
            receipts
                .iter()
                .all(|r| r.locator.segment_id == last.segment_id),
            "harness: one segment"
        );
        let path = root.0.join(nv_stx_cp_014_xfs_store::lane::segment_path(
            &a0,
            &last.segment_id,
        ));
        // the crash: the last record's bytes past its first 128 were never synced
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_len(last.offset + 128).unwrap();
        drop(f);
        // the restart: the pool reopened from disk and scanned as the start scans it
        let s1 = open_store(&root.0, p0, &ids, 1 << 26);
        let read = store_scope_only(&pools[0], &ctx);
        let scan = s1.scan_object_meta_bounded(&read).unwrap();
        assert!(
            scan.torn
                .iter()
                .any(|t| t.segment_id == last.segment_id && t.offset == last.offset),
            "harness: the start scan reports the tear at the last record: {:?}",
            scan.torn
        );
        let set = Arc::new(DriveSet::new(vec![s1], DriveConfig::GENERIC).unwrap());
        set.bind_allocation(a0, p0).unwrap();
        // the window before the first pass seals (XO, 17 November 2026): a GET of the key never returns the torn
        // bytes as an object. Unpublished, the key has no row (absent); published, the GET reads the cut record and
        // fails before the whole body is delivered (fail closed)
        {
            let slots = nv_stx_kernel::resources::buffers::HostPool::new(
                nv_stx_kernel::resources::buffers::PoolConfig {
                    slots: 8,
                    slot_bytes: crate::pools::GET_SLOT_BYTES,
                    align: 64,
                },
            )
            .unwrap();
            let engine = GetEngine::start(
                Snaps(md_get, None),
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
            let got = engine
                .get(
                    Arc::clone(&ctx),
                    &GetRequest {
                        bucket: req.bucket,
                        key: req.key.clone(),
                        version: VersionSelector::Current,
                        range: Option::<ByteRange>::None.into(),
                    },
                    read_scopes(&pools, &ctx, CAP).unwrap(),
                    ExecutionGeneration::new(1).unwrap(),
                )
                .await;
            let (mut bytes, mut failed) = (0usize, false);
            match got {
                // refused at open (absent, or the cut record found first): fail closed
                Err(_) => failed = true,
                Ok(mut g) => {
                    while let Some(item) = g.next().await {
                        match item {
                            Ok(v) => bytes += v.view().len(),
                            Err(_) => {
                                failed = true;
                                break;
                            }
                        }
                    }
                }
            }
            assert!(
                failed && bytes < body.len(),
                "the window: a GET never returns the torn object ({bytes} bytes, failed {failed})"
            );
        }
        let reclaim = Reclaimer::new(Duration::ZERO, crate::stamp::tests::ANY);
        super::note_torn_tails(&reclaim, ctx.scope(), a0, &scan);
        let before = std::fs::read(&path).unwrap();
        let scopes_of = |ctx: &nv_stx_types::context::RequestContext, cap: [u8; 16]| {
            pools
                .iter()
                .filter_map(|p| {
                    Some((
                        super::store_scope(&p.allocations, ctx, cap, StoreOps::READ)?,
                        super::store_scope(&p.allocations, ctx, cap, StoreOps::RECLAIM)?,
                    ))
                })
                .collect::<Vec<_>>()
        };
        // no request has noted the namespace: no RECLAIM scope yet, so the tail waits and nothing is cut
        assert_eq!(
            reclaim.seal_torn(&md, &*set, &scopes_of).await,
            TornRun {
                waiting: 1,
                ..TornRun::default()
            }
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "nothing cut while it waits"
        );
        reclaim.note(&ctx, CAP);
        let run = reclaim.seal_torn(&md, &*set, &scopes_of).await;
        if referenced {
            assert_eq!(
                run,
                TornRun {
                    referenced: 1,
                    ..TornRun::default()
                },
                "DENY: a torn offset a RecordDirectory entry names is corruption"
            );
            assert_eq!(
                std::fs::read(&path).unwrap(),
                before,
                "DENY: the bytes are kept"
            );
            assert!(
                reclaim.is_held(&last.segment_id),
                "DENY: the segment is never reclaimed"
            );
        } else {
            assert_eq!(
                run,
                TornRun {
                    sealed: 1,
                    ..TornRun::default()
                },
                "ALLOW: a torn tail no row names is sealed"
            );
            assert!(!reclaim.is_held(&last.segment_id));
            let bytes = std::fs::read(&path).unwrap();
            let block = nv_stx_format::segment::decode_seal_block(&bytes[bytes.len() - 4096..])
                .unwrap_or_else(|e| {
                    panic!("ALLOW: the segment does not end with a seal block: {e:?}")
                });
            assert_eq!(
                block.seal_index_offset, last.offset,
                "ALLOW: truncated at the torn record's start and sealed there"
            );
        }
        // each tail is handled once
        assert_eq!(
            reclaim.seal_torn(&md, &*set, &scopes_of).await,
            TornRun::default()
        );
        // the whole records read back either way
        for r in &receipts[..2] {
            let mut buf = vec![0u8; 1 << 20];
            let back = set
                .read_record(
                    &read,
                    ReadRequest {
                        record_id: r.record_id,
                        security_domain: r.security_domain,
                        locator: r.locator,
                        range: None,
                    },
                    &mut buf,
                )
                .await
                .unwrap();
            assert!(
                back.payload.iter().all(|b| *b == 0x5B),
                "a whole record reads back"
            );
        }
    }
}

/// q79 slice 5 (design note 1 step 5, E2): the fault injected into one crash case of
/// [`q79_e2_every_record_and_fdatasync_boundary_of_an_8_mib_put_leaves_it_whole_or_absent`].
#[cfg(all(feature = "data-path", feature = "failpoints-pf"))]
#[derive(Clone, Copy, Debug)]
enum E2Fault {
    /// `pf.lane.fdatasync` armed on pool `.0` (0 or 1) for its next shared fdatasync.
    Sync(usize),
    /// `pf.lane.torn_tail` armed on pool `.0`: its next batch's last record is written half, with no trailer.
    Torn(usize),
    /// The process stops before the step: nothing fails, nothing more is written.
    Crash,
}

/// What one E2 crash case left on its pools, read back after the "restart".
#[cfg(all(feature = "data-path", feature = "failpoints-pf"))]
#[derive(Debug, PartialEq, Eq)]
enum E2Left {
    /// No OBJECT_META carrier on either pool: the object is absent.
    Absent,
    /// One carrier, whose earlier records all check (`serve::read_earlier`) and whose body, joined in object order,
    /// is the body that was PUT.
    Whole,
}

/// One E2 crash case: an 8 MiB one-sync PutObject (records of `rs` bytes, the last one held) striped over two fresh
/// real CP-014 pools, with `fault` injected before step `step` (0..8: the eight 1 MiB writes; 8: the deferred finish;
/// 9: the carrier write; 10: none). Every store is then dropped (the crash: nothing was published), both pools are
/// reopened from disk and scanned for carriers, and a carrier found is read back with the replay's own reader
/// (`serve::read_earlier`: every earlier record whole, its length and CRC-32C equal to its v7/v8 entry) and joined to the
/// body. Returns
/// whether the PUT was answered (its carrier write returned a receipt), whether it failed before writing its carrier,
/// whether the armed point fired, and what the pools hold.
#[cfg(all(feature = "data-path", feature = "failpoints-pf"))]
async fn e2_case(
    case: u16,
    rs: usize,
    step: usize,
    fault: E2Fault,
    body: &[u8],
) -> (bool, bool, bool, E2Left) {
    e2_case_with(case, rs, step, fault, body, None, false).await
}

/// [`e2_case`], with the body held as a chain under `chunks` (q79 C6: OBJECT_META v6, every chunk's link record written
/// before the next chunk's records) when `Some`; read back after the restart with the replay's own chain walk.
#[cfg(all(feature = "data-path", feature = "failpoints-pf"))]
async fn e2_case_with(
    case: u16,
    rs: usize,
    step: usize,
    fault: E2Fault,
    body: &[u8],
    chunks: Option<Vec<nv_stx_object_io::pipeline::publication::ChunkIds>>,
    part: bool,
) -> (bool, bool, bool, E2Left) {
    use nv_stx_cp_014_xfs_store::failpoints::{self, Failpoint};
    use nv_stx_format::object_meta::{MetaAudit, MetaChain, MetaPart, ObjectMetaV1};
    let chained = chunks.is_some();
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let [hi, lo] = case.to_be_bytes();
    let pool = |k: u8| {
        let mut id = [0xE2; 16];
        id[0] = 0x90 + k;
        id[1] = hi;
        id[2] = lo;
        id
    };
    let (p0, a0, p1, a1) = (pool(0), pool(2), pool(1), pool(3));
    let (root0, s0) = real_pool(&format!("q79e2-{case}-0"), p0, a0, &ids);
    let (root1, s1) = real_pool(&format!("q79e2-{case}-1"), p1, a1, &ids);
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
    let armed = match fault {
        E2Fault::Sync(k) => Some(([p0, p1][k], Failpoint::Fdatasync)),
        E2Fault::Torn(k) => Some(([p0, p1][k], Failpoint::TornTail)),
        E2Fault::Crash => None,
    };
    let ctx = ctx();
    let carrier_id = RecordId::from_bytes([0xE9; 16]).unwrap();
    // the PUT, owning every store it writes through: the crash drops them all at its end
    let (answered, failed_early) = {
        let set = Arc::new(DriveSet::new(vec![s0, s1], DriveConfig::GENERIC).unwrap());
        for p in &pools {
            for a in &p.allocations {
                set.bind_allocation(a.id, p.id).unwrap();
            }
        }
        let scopes = write_scopes(&pools, &ctx, CAP).unwrap();
        let home = scopes[0].1.clone();
        let req = put_req(body.len() as u64, b"q79-e2");
        let limits = EngineLimits {
            record_size: rs as u64,
            ..EngineLimits::DEFAULT
        };
        let mut s = PutSession::begin(
            &ctx,
            &*set,
            home,
            &req,
            &limits,
            StagingLeaseId::from_bytes([0x42; 16]).unwrap(),
        )
        .unwrap();
        assert!(
            s.set_stripe(&ctx, drive_plan(&*set, scopes, 0, DEFAULT_STRIPE))
                .unwrap()
        );
        match chunks {
            Some(c) => assert!(s.defer_chained(c), "a chained body holds its tail"),
            None => assert!(s.defer_last_record(), "an 8 MiB body holds its last record"),
        }
        // arms the fault before `at`; `false`: the process stops there instead
        let inject = |at: usize| {
            if at != step {
                return true;
            }
            match armed {
                Some((p, f)) => {
                    failpoints::arm(p, f, 1);
                    true
                }
                None => false,
            }
        };
        let mut rids = Ids(0xE0, 0);
        let mut out = (false, true);
        'put: {
            for (k, w) in body.chunks(1 << 20).enumerate() {
                if !inject(k) || s.write(w, &mut rids).await.is_err() {
                    break 'put;
                }
            }
            if !inject(8) {
                break 'put;
            }
            let Ok((mut ready, Some(held))) = s.finish_deferred() else {
                break 'put;
            };
            // a chained body's v6 lists only its final chunk's earlier records (as `put`'s `object_meta_value`)
            let chain = held.chain().cloned();
            let start = chain.as_ref().map_or(0, |c| (c.chunks as usize - 1) * 16);
            // q79 slice 3 option (a): the held v7/v8 entries, each from its receipt
            let earlier = held.earlier().to_vec();
            assert_eq!(earlier.len(), ready.receipts().len() - start);
            let meta = ObjectMetaV1 {
                bucket: *req.bucket.as_bytes(),
                generation: *req.generation.as_bytes(),
                commit_id: [0x62; 16],
                manifest_id: [0x72; 16],
                policy_generation: 1,
                placement_generation: 1,
                committed_at_ns: 1,
                logical_length: ready.logical_length(),
                sha256: ready.sha256().copied(),
                etag: b"\"e\"".to_vec(),
                key: req.key.as_bytes().to_vec(),
                content_type: Vec::new(),
                principal: vec![0x16; 59],
                user_metadata: Vec::new(),
                tags: Vec::new(),
                records: Vec::new(),
                carrier_is_object: false,
                audit: Some(MetaAudit {
                    request_id: [0x25; 16],
                    audit_event_id: [0x26; 16],
                }),
                // q79 C8b: an UploadPart's v6 carrier (the chain writer is the same)
                part: part.then(|| MetaPart {
                    upload_id: [0x55; 16],
                    part_number: 3,
                    checksum_alg: 0,
                    checksum: Vec::new(),
                }),
                complete: None,
                earlier,
                chain: chain.map(|c| MetaChain {
                    chunks: c.chunks,
                    final_commit_id: *c.final_ids.commit_id.as_bytes(),
                    final_manifest_id: *c.final_ids.manifest_id.as_bytes(),
                    prev: c.prev,
                }),
            };
            if !inject(9) {
                break 'put;
            }
            // from here the carrier may be on disk: the PUT no longer failed "before its carrier"
            out.1 = false;
            if let Ok(r) = held.write(carrier_id, Some(meta.encode().unwrap())).await {
                ready.push_deferred_receipt(r).unwrap();
                out.0 = true;
            }
        }
        out
    };
    let fired = armed.is_some_and(|(p, f)| failpoints::remaining(p, f) == 0);
    if let Some((p, _)) = armed {
        failpoints::disarm(p);
    }
    // the restart: both pools reopened from disk
    let stores = [
        (
            open_store(&root0.0, p0, &ids, 1 << 26),
            store_scope_only(&pools[0], &ctx),
        ),
        (
            open_store(&root1.0, p1, &ids, 1 << 26),
            store_scope_only(&pools[1], &ctx),
        ),
    ];
    let mut found = Vec::new();
    for (st, read) in &stores {
        found.extend(st.scan_object_meta_blocking(read).unwrap());
    }
    assert!(found.len() <= 1, "case {case}: {found:?}");
    let Some((m, carrier)) = found.pop() else {
        return (answered, failed_early, fired, E2Left::Absent);
    };
    assert_eq!(carrier.record_id, carrier_id, "case {case}");
    // the replay's own reader: every earlier record on whichever pool its locator names, whole, with its entry's length
    // and CRC-32C
    let node: Vec<(&XfsStore, &[Allocation])> = stores
        .iter()
        .zip(&pools)
        .map(|((st, _), p)| (st, p.allocations.as_slice()))
        .collect();
    assert_eq!(m.chain.is_some(), chained, "case {case}");
    assert_eq!(m.part.is_some(), part, "case {case}: the part section");
    let earlier = match &m.chain {
        // the replay's own chain walk: every link record and every chunk's earlier records, each checked
        Some(chain) => {
            crate::exec::bench_replay::walk_chain(
                chain,
                &m.earlier,
                |e| super::read_link(&node, CAP, e, &carrier),
                |es| super::read_earlier(&node, CAP, es, &carrier),
            )
            .unwrap_or_else(|e| panic!("case {case}: a v6 carrier whose chain fails: {e:?}"))
            .0
        }
        None => super::read_earlier(&node, CAP, &m.earlier, &carrier)
            .unwrap_or_else(|e| panic!("case {case}: a carrier whose earlier records fail: {e:?}")),
    };
    let domain = ctx.bucket().unwrap().encryption.security_domain;
    let mut rebuilt = Vec::new();
    for r in earlier.iter().chain(std::iter::once(&carrier)) {
        let (st, read) = stores
            .iter()
            .find(|(st, _)| st.config().pool_id == r.locator.pool_id)
            .unwrap();
        let mut buf = vec![0u8; 2 * rs];
        let rec = st
            .read_record(
                read,
                ReadRequest {
                    record_id: r.record_id,
                    security_domain: domain,
                    locator: r.locator,
                    range: None,
                },
                &mut buf,
            )
            .await
            .unwrap();
        rebuilt.extend_from_slice(rec.payload);
    }
    assert!(
        rebuilt == body,
        "case {case}: a carrier over a short or wrong body ({} of {} bytes)",
        rebuilt.len(),
        body.len()
    );
    (answered, failed_early, fired, E2Left::Whole)
}

/// q79 slice 5 (design note 1 step 5, E2; operator ruling q117: recovery from the data blocks alone). An 8 MiB one-sync
/// PutObject is crashed at every record and fdatasync boundary, at the product's record size (4 MiB: one earlier record
/// and the carrier) and at 1 MiB (seven earlier records in several batches on each of two pools). Before each of its
/// ten steps, CP-014's `pf.lane.fdatasync` or `pf.lane.torn_tail` is armed on one of the two real pools, or the process
/// just stops. After every case the pools, reopened from disk, hold the object either whole (the replay's own reader
/// checks every earlier record, and the records joined are the body) or not at all, never a short body. A PUT that was
/// answered is always whole; one that failed before writing its carrier is always absent. The oracle is the body
/// itself and a Python `hashlib` digest of it.
#[cfg(all(feature = "data-path", feature = "failpoints-pf"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q79_e2_every_record_and_fdatasync_boundary_of_an_8_mib_put_leaves_it_whole_or_absent() {
    /// `hashlib.sha256(bytes(((i % 251) ^ (i >> 20)) & 0xff for i in range(8 << 20)))`
    const SHA_ALL: &str = "b4099d13545ce6a46251ef46fb9a206b67734f89bd9ef224cc373315a2314e08";
    let body: Vec<u8> = (0..8usize << 20)
        .map(|i| ((i % 251) ^ (i >> 20)) as u8)
        .collect();
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body);
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(hex(digest.as_ref()), SHA_ALL, "harness: the body");
    let faults = [
        E2Fault::Sync(0),
        E2Fault::Sync(1),
        E2Fault::Torn(0),
        E2Fault::Torn(1),
        E2Fault::Crash,
    ];
    let mut case = 0u16;
    for rs in [4usize << 20, 1 << 20] {
        // the clean run: answered and whole
        case += 1;
        let (answered, _, _, left) = e2_case(case, rs, 10, E2Fault::Crash, &body).await;
        assert!(answered && left == E2Left::Whole, "rs {rs}: the clean PUT");
        let (mut synced, mut torn, mut absent, mut whole, mut unknown) = (0, 0, 0, 0, 0);
        for step in 0..10 {
            for fault in faults {
                case += 1;
                let (answered, failed_early, fired, left) =
                    e2_case(case, rs, step, fault, &body).await;
                let at = format!("case {case}: rs {rs}, {fault:?} before step {step}");
                if answered {
                    assert_eq!(left, E2Left::Whole, "{at}: an answered PUT is whole");
                }
                if failed_early {
                    assert_eq!(left, E2Left::Absent, "{at}: no carrier was written");
                }
                if !answered && !failed_early {
                    // the carrier write failed: an outcome-unknown answer, either state but never short
                    unknown += 1;
                }
                match (fault, fired) {
                    (E2Fault::Sync(_), true) => synced += 1,
                    (E2Fault::Torn(_), true) => torn += 1,
                    _ => {}
                }
                match left {
                    E2Left::Absent => absent += 1,
                    E2Left::Whole => whole += 1,
                }
            }
        }
        assert!(
            synced > 0 && torn > 0,
            "rs {rs}: both points fired ({synced} fdatasync, {torn} torn)"
        );
        assert!(
            absent > 0 && whole > 0 && unknown > 0,
            "rs {rs}: absent {absent}, whole {whole}, carrier write failed {unknown}"
        );
    }
}

/// q79 C6 (design note 2, E2 for chained bodies; operator ruling q117: recovery from the data blocks alone). The same
/// 8 MiB body as [`q79_e2_every_record_and_fdatasync_boundary_of_an_8_mib_put_leaves_it_whole_or_absent`] in 64 KiB
/// records is a chained one-sync PutObject: 128 records in eight chunks of 16, each chunk closed by its link record
/// (CHUNK_LINK) before the next chunk's records, the final record carrying OBJECT_META v6. Each 1 MiB step is exactly
/// one chunk, so a fault armed before step k strikes chunk k's first data batch (its fdatasync or a torn write), then
/// the deferred finish and the carrier write. A chained body rides the stream lane, so every record lands on the home
/// pool (pool 0): the pool-1 faults never fire and run as clean PUTs, and no fault strikes a link record's own write or
/// fdatasync (C6 review MED-1/MED-2; the multi-pool chained run is C9's bed E4/E5). After every case the pools,
/// reopened from disk, hold the object whole (the replay's own chain walk checks every link and record, and the
/// records joined are the body) or not at all, never a short body; an answered PUT is always whole, one that failed
/// before its carrier always absent. The oracle is the body and a Python `hashlib` digest of it.
#[cfg(all(feature = "data-path", feature = "failpoints-pf"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q79_c6_every_chunk_boundary_of_a_chained_8_mib_put_leaves_it_whole_or_absent() {
    e2_chained_sweep(1000, false).await;
}

/// q79 C8b (design note 2, C8's E2): the same chained 8 MiB body as
/// [`q79_c6_every_chunk_boundary_of_a_chained_8_mib_put_leaves_it_whole_or_absent`] held as a chained one-sync
/// UploadPart (its v6 carrier carries the part section): a fault at every chunk boundary leaves it whole or absent, never
/// short, an answered part always whole, one that failed before its carrier always absent.
#[cfg(all(feature = "data-path", feature = "failpoints-pf"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c8b_every_chunk_boundary_of_a_chained_8_mib_part_leaves_it_whole_or_absent() {
    // case numbers past the chained PUT's, so no two cases share a pool directory
    e2_chained_sweep(2000, true).await;
}

/// S6.21 gap 3d' (SEAM-05 owner condition 2 and 6): the 8 MiB body of
/// [`q79_e2_every_record_and_fdatasync_boundary_of_an_8_mib_put_leaves_it_whole_or_absent`] held as a multi-record
/// one-sync UploadPart (its last record's v5-shaped value carries the part section; no chain), at 4 MiB records (one
/// earlier record) and 1 MiB (seven), over two real CP-014 pools. Every fault before every record, fdatasync and
/// carrier step leaves the part's records, reopened from disk and read back with the replay's own reader, whole or
/// absent, never short: an answered part is always whole, one that failed before its carrier always absent, so its
/// carrier is never written before every earlier record is durable.
#[cfg(all(feature = "data-path", feature = "failpoints-pf"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s621_3d_every_record_boundary_of_an_8_mib_multi_record_part_leaves_it_whole_or_absent() {
    /// `hashlib.sha256(bytes(((i % 251) ^ (i >> 20)) & 0xff for i in range(8 << 20)))`
    const SHA_ALL: &str = "b4099d13545ce6a46251ef46fb9a206b67734f89bd9ef224cc373315a2314e08";
    let body: Vec<u8> = (0..8usize << 20)
        .map(|i| ((i % 251) ^ (i >> 20)) as u8)
        .collect();
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body);
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(hex(digest.as_ref()), SHA_ALL, "harness: the body");
    let faults = [
        E2Fault::Sync(0),
        E2Fault::Sync(1),
        E2Fault::Torn(0),
        E2Fault::Torn(1),
        E2Fault::Crash,
    ];
    // case numbers past the chained part's, so no two cases share a pool directory
    let mut case = 3000u16;
    for rs in [4usize << 20, 1 << 20] {
        case += 1;
        let (answered, _, _, left) =
            e2_case_with(case, rs, 10, E2Fault::Crash, &body, None, true).await;
        assert!(answered && left == E2Left::Whole, "rs {rs}: the clean part");
        let (mut absent, mut whole) = (0, 0);
        for step in 0..10 {
            for fault in faults {
                case += 1;
                let (answered, failed_early, _, left) =
                    e2_case_with(case, rs, step, fault, &body, None, true).await;
                let at = format!("case {case}: part, rs {rs}, {fault:?} before step {step}");
                if answered {
                    assert_eq!(left, E2Left::Whole, "{at}: an answered part is whole");
                }
                if failed_early {
                    assert_eq!(left, E2Left::Absent, "{at}: no carrier was written");
                }
                match left {
                    E2Left::Absent => absent += 1,
                    E2Left::Whole => whole += 1,
                }
            }
        }
        assert!(
            absent > 0 && whole > 0,
            "rs {rs}: absent {absent}, whole {whole}"
        );
    }
}

/// The chained E2 sweep (q79 C6, and C8b's part with `part`): the clean case, then every fault before every step.
#[cfg(all(feature = "data-path", feature = "failpoints-pf"))]
async fn e2_chained_sweep(first_case: u16, part: bool) {
    use nv_stx_object_io::pipeline::publication::ChunkIds;
    /// `hashlib.sha256(bytes(((i % 251) ^ (i >> 20)) & 0xff for i in range(8 << 20)))`
    const SHA_ALL: &str = "b4099d13545ce6a46251ef46fb9a206b67734f89bd9ef224cc373315a2314e08";
    let body: Vec<u8> = (0..8usize << 20)
        .map(|i| ((i % 251) ^ (i >> 20)) as u8)
        .collect();
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body);
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(hex(digest.as_ref()), SHA_ALL, "harness: the body");
    let ids = || -> Vec<ChunkIds> {
        (0..8u8)
            .map(|k| ChunkIds {
                commit_id: nv_stx_types::id::CommitId::from_bytes([0xC0 + k; 16]).unwrap(),
                manifest_id: nv_stx_types::id::ManifestId::from_bytes([0xD0 + k; 16]).unwrap(),
            })
            .collect()
    };
    let rs = 64usize << 10;
    let faults = [
        E2Fault::Sync(0),
        E2Fault::Sync(1),
        E2Fault::Torn(0),
        E2Fault::Torn(1),
        E2Fault::Crash,
    ];
    // case numbers past the 8 MiB test's, so no two cases share a pool directory
    let mut case = first_case;
    let (answered, _, _, left) =
        e2_case_with(case, rs, 10, E2Fault::Crash, &body, Some(ids()), part).await;
    assert!(answered && left == E2Left::Whole, "the clean chained PUT");
    let (mut synced, mut torn, mut absent, mut whole, mut unknown) = (0, 0, 0, 0, 0);
    for step in 0..10 {
        for fault in faults {
            case += 1;
            let (answered, failed_early, fired, left) =
                e2_case_with(case, rs, step, fault, &body, Some(ids()), part).await;
            let at = format!("case {case}: chained, {fault:?} before step {step}");
            if answered {
                assert_eq!(left, E2Left::Whole, "{at}: an answered PUT is whole");
            }
            if failed_early {
                assert_eq!(left, E2Left::Absent, "{at}: no carrier was written");
            }
            if !answered && !failed_early {
                unknown += 1;
            }
            match (fault, fired) {
                (E2Fault::Sync(_), true) => synced += 1,
                (E2Fault::Torn(_), true) => torn += 1,
                _ => {}
            }
            match left {
                E2Left::Absent => absent += 1,
                E2Left::Whole => whole += 1,
            }
        }
    }
    assert!(
        synced > 0 && torn > 0,
        "both points fired ({synced} fdatasync, {torn} torn)"
    );
    assert!(
        absent > 0 && whole > 0,
        "absent {absent}, whole {whole}, carrier write failed {unknown}"
    );
}

// S4.18 T4-3f-2a item 6: the reclaimer holds an open restore's record lease (CT-BAK-21), on this module's real pools
#[cfg(feature = "data-path")]
#[cfg(test)]
mod restore_guard_tests;

// S4.18 T4-3f-2a item 4: a restore's record write and read-back on this module's real pools
#[cfg(feature = "data-path")]
#[cfg(test)]
mod restore_write_tests;
