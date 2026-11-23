//! X5-c3 GET path tests (plan §3, with the /check-your-plan blocking items and nv-stx8's c1 conditions). Each DENY is
//! paired with a PRESERVE. The doubles are fed only through public trait APIs: the metadata double implements
//! SEAM-03's `ReadSnapshot` and stores bodies through `Record::encode_body` under `snapshot_key` (so a body a reader
//! refuses cannot be stored); the store double implements SEAM-04's `EncodedStore` and checks the scope's owner and
//! allocation like CP-014 (INV-PF-09). Manifest pages and locators are written with nv-stx-format's encoders, so the
//! GET path decodes real SEAM-04 bytes; record headers are built as CP-014 returns them.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{
    EncodedRecord, MAX_READ_WINDOW, PfError, StoredRange, VerifiedBlocks, WriteBatch,
};
use nv_stx_errors::Deadline;
use nv_stx_format::crc32c::crc32c;
use nv_stx_format::locator::{RecordLocatorV1, encode_locator};
use nv_stx_format::manifest::{
    InteriorEntry, LEAF_RECORD_KIND_DATA, ManifestPageV1, PartEntry, decode_manifest_page,
    encode_manifest_page,
};
use nv_stx_format::record::RecordKind;
use nv_stx_format::segment::FIRST_RECORD_OFFSET;
use nv_stx_kernel::authority::{
    AuthenticatedNamespaceAuthority, LocalService, OwnedBucket, RequestParts, mint_request_context,
};
use nv_stx_kernel::resources::buffers::PoolConfig;
use nv_stx_metadata::authority::{
    MdError, ObjectHeadKey, ObjectVersionKey, SnapshotRecord, Versioned, snapshot_key,
    snapshot_scope,
};
use nv_stx_metadata::records::publication::{
    DIGEST_ALG_SHA256, EntryKind, HeadSummary, ManifestRootRef, ObjectHead, ObjectVersion,
    PublicVersionKind, ReleaseStateCode, Representation,
};
use nv_stx_metadata::records::record_directory::{
    Placement, ProtectionState, RecordRepresentation, ReprTag,
};
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BucketContext, BucketEncryptionSummary, EncryptionSummary,
    EndpointBinding, OperationCode, StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, BucketGeneration, CredentialGeneration, EndpointGeneration,
    NamespaceEpoch, PipelineGeneration, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::id::{
    AdmissionId, AllocationId, BucketEncryptionProfileId, BucketId, ClusterId, CredentialId,
    EndpointId, NamespaceId, NamespaceProfileId, NodeId, PrincipalId, RequestId,
    ScopedCapabilityId, TenantId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
use nv_stx_types::repr::{
    CHUNKING_RAW_FRAMING, COMPRESSION_LZ4, COMPRESSION_NONE, ENCRYPTION_NONE,
};
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

// ---- kernel-minted contexts (the sealed nv-stx-kernel/test-doubles authority, SEAM-01 [mint.dev-only])

const TENANT: u8 = 1;
const NS_A: u8 = 2;
const NS_B: u8 = 3;
const BUCKET: u8 = 3;
const OTHER_BUCKET: u8 = 4;
const SECURITY_DOMAIN: [u8; 16] = [15; 16];

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([TENANT; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn bucket_id(b: u8) -> BucketId {
    BucketId::from_bytes([b; 16]).unwrap()
}

fn authority(n: u8) -> AuthenticatedNamespaceAuthority {
    AuthenticatedNamespaceAuthority::for_test(
        ns(n),
        Some(EndpointBinding {
            endpoint: EndpointId::from_bytes([5; 16]).unwrap(),
            generation: EndpointGeneration::new(1).unwrap(),
        }),
        PrincipalContext {
            principal: PrincipalId::from_bytes([6; 16]).unwrap(),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(TenantId::from_bytes([TENANT; 16]).unwrap()),
            credential: CredentialRef {
                id: CredentialId::from_bytes([7; 16]).unwrap(),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
        },
        NamespaceProfileRef {
            profile_id: NamespaceProfileId::from_bytes([9; 16]).unwrap(),
            profile_version: ProfileVersion::new(3).unwrap(),
            trust_class: TrustClass::TrustedInfrastructure,
        },
        PolicyGeneration::new(4).unwrap(),
        StorageFormatVersion(1),
        NamespaceEpoch::new(1).unwrap(),
    )
}

fn local() -> LocalService {
    let issuer = ServiceInstanceRef {
        node: NodeId::from_bytes([8; 16]).unwrap(),
        role: ServiceRole::Storage,
    };
    LocalService {
        issuer,
        admission: AdmissionRef {
            admission: AdmissionId::from_bytes([10; 16]).unwrap(),
            generation: AdmissionGeneration::new(1).unwrap(),
            service: issuer,
        },
    }
}

fn owned(n: u8, b: u8) -> OwnedBucket {
    OwnedBucket {
        scope: BucketScope {
            ns: ns(n),
            bucket: bucket_id(b),
        },
        context: BucketContext {
            bucket: bucket_id(b),
            bucket_generation: BucketGeneration::new(1).unwrap(),
            pipeline_generation: PipelineGeneration::new(1).unwrap(),
            deduplication: Selection::None,
            compression: Selection::None,
            encryption: BucketEncryptionSummary {
                id: BucketEncryptionProfileId::from_bytes([14; 16]).unwrap(),
                mode: EncryptionSummary::None,
                security_domain: SecurityDomainId::from_bytes(SECURITY_DOMAIN).unwrap(),
            },
        },
    }
}

fn context_req(n: u8, bucket: Option<u8>, request: u8) -> Arc<RequestContext> {
    context_within(n, bucket, request, Duration::from_secs(30))
}

/// A context whose deadline is `within` from now.
fn context_within(n: u8, bucket: Option<u8>, request: u8, within: Duration) -> Arc<RequestContext> {
    mint_request_context(
        &authority(n),
        &local(),
        RequestParts {
            request_id: RequestId::from_bytes([request; 16]).unwrap(),
            target_scope: ns(n),
            operation: OperationCode(1),
            access: AccessClass::Read,
            bucket: bucket.map(|b| owned(n, b)),
            object: None,
            authorized_range: None,
            writer: None,
            placement: None,
            deadline: Deadline::after(Instant::now(), within),
        },
    )
    .unwrap()
}

fn context(n: u8, bucket: u8) -> Arc<RequestContext> {
    context_req(n, Some(bucket), 11)
}

fn md_scope(ctx: &RequestContext) -> MetadataScope {
    MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap()
}

fn allocation(n: u8) -> [u8; 16] {
    [0x50 ^ n; 16]
}

fn store_scope(ctx: &RequestContext) -> StoreScope {
    let s = ctx.scope();
    StoreScope {
        capability: ScopedCapabilityId::from_bytes([20; 16]).unwrap(),
        tenant: s.tenant,
        namespace: s.namespace,
        allocation: AllocationId::from_bytes(allocation(s.namespace.as_bytes()[0])).unwrap(),
        allocation_generation: 1,
        ops: StoreOps::READ,
        writer_epoch: None,
    }
}

fn exec() -> ExecutionGeneration {
    ExecutionGeneration::new(1).unwrap()
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// A fresh non-zero 16-byte ID.
fn fresh() -> [u8; 16] {
    let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mut id = [0xA5; 16];
    id[..8].copy_from_slice(&n.to_be_bytes());
    id
}

// ---- the metadata double: SEAM-03 ReadSnapshot over a copy of the cells taken at open

/// Encoded key → (`schema_version`, body bytes).
type Cells = BTreeMap<Vec<u8>, (u16, Vec<u8>)>;

#[derive(Default)]
struct MetaInner {
    cells: Mutex<Cells>,
    opens: AtomicUsize,
    /// `(after, pause)`: a snapshot stalls for `pause` after its `after`-th read.
    stall: Mutex<Option<(usize, Duration)>>,
    /// Metadata round trips over every snapshot opened: one per `get`, one per `get_many` batch, one per `scan` (S4.3
    /// max-object GET: the plan's round trips before the first byte).
    trips: Arc<AtomicUsize>,
}

#[derive(Clone, Default)]
struct MemMeta(Arc<MetaInner>);

impl MemMeta {
    fn put<R: SnapshotRecord>(&self, scope: &MetadataScope, k: &R::Key, v: &R) {
        let key = snapshot_key::<R>(scope, k, Instant::now()).unwrap();
        let mut body = Vec::new();
        v.encode_body(&mut body).unwrap();
        self.0
            .cells
            .lock()
            .unwrap()
            .insert(key, (R::SCHEMA_VERSION, body));
    }
    fn remove<R: SnapshotRecord>(&self, scope: &MetadataScope, k: &R::Key) {
        let key = snapshot_key::<R>(scope, k, Instant::now()).unwrap();
        self.0.cells.lock().unwrap().remove(&key);
    }
    fn opens(&self) -> usize {
        self.0.opens.load(Ordering::Relaxed)
    }
    fn trips(&self) -> usize {
        self.0.trips.load(Ordering::Relaxed)
    }
    /// Every snapshot opened from now on stalls for `pause` after its `after`-th read (a slow store), so a later read
    /// can find the snapshot past its deadline.
    fn stall_after(&self, after: usize, pause: Duration) {
        *self.0.stall.lock().unwrap() = Some((after, pause));
    }
}

struct MemSnap {
    scope: MetadataScope,
    cells: Cells,
    reads: usize,
    stall: Option<(usize, Duration)>,
    trips: Arc<AtomicUsize>,
}

impl MemSnap {
    /// One key's read, as `get` answers it (the stall, the read count and the §3.7b key builder), without counting a
    /// round trip: `get` counts one per key, `get_many` one per batch.
    fn read_one<R: SnapshotRecord>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        if let Some((after, pause)) = self.stall
            && self.reads == after
        {
            std::thread::sleep(pause);
        }
        self.reads += 1;
        // the SEAM-03 §3.7b key builder, which also rechecks the snapshot's deadline on every read
        snapshot_key::<R>(&self.scope, k, Instant::now()).and_then(|key| {
            match self.cells.get(&key) {
                None => Ok(None),
                Some((v, body)) => R::decode_body(body, *v).map(|record| {
                    Some(Versioned {
                        record,
                        revision: 1,
                    })
                }),
            }
        })
    }
}

impl ReadSnapshot for MemSnap {
    fn scope(&self) -> &MetadataScope {
        &self.scope
    }
    fn snapshot_version(&self) -> core::num::NonZeroU64 {
        core::num::NonZeroU64::MIN.saturating_add(6)
    }
    fn get<R: SnapshotRecord>(
        &mut self,
        k: &R::Key,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        self.trips.fetch_add(1, Ordering::Relaxed);
        let out = self.read_one::<R>(k);
        async move { out }
    }
    fn get_many<R: SnapshotRecord>(
        &mut self,
        ks: &[R::Key],
    ) -> impl Future<Output = Result<Vec<Option<Versioned<R>>>, MdError>> + Send {
        // one round trip for the batch, as CP-019's batch get; each answer is the per-key read's
        self.trips.fetch_add(1, Ordering::Relaxed);
        let out = ks.iter().map(|k| self.read_one::<R>(k)).collect();
        async move { out }
    }
    fn scan<R: SnapshotRecord>(
        &mut self,
        r: &nv_stx_metadata::authority::ScopedRange<R>,
        limit: u32,
    ) -> impl Future<Output = Result<nv_stx_metadata::authority::ScanRows<R>, MdError>> + Send
    where
        R::Key: nv_stx_metadata::authority::ScanKey,
    {
        use nv_stx_metadata::authority::ScanKey as _;
        self.trips.fetch_add(1, Ordering::Relaxed);
        // the §3.7b range builder: deadline, limit and both bounds under the snapshot's scope
        let out =
            nv_stx_metadata::authority::snapshot_range::<R>(&self.scope, r, limit, Instant::now())
                .and_then(|range| {
                    self.cells
                        .range(range.start..range.end)
                        .take(limit as usize)
                        .map(|(k, (v, body))| {
                            let record = R::decode_body(body, *v)?;
                            assert!(
                                record.owns_key(k).unwrap(),
                                "harness: R9 holds for a stored row"
                            );
                            Ok((
                                R::Key::decode_under(&self.scope, k)?,
                                Versioned {
                                    record,
                                    revision: 1,
                                },
                            ))
                        })
                        .collect()
                });
        async move { out }
    }
}

impl SnapshotSource for MemMeta {
    type Snap<'a> = MemSnap;
    fn open_snapshot<'a>(
        &'a self,
        scope: &'a MetadataScope,
    ) -> impl Future<Output = Result<MemSnap, NvStxError>> + Send + 'a {
        self.0.opens.fetch_add(1, Ordering::Relaxed);
        // the SEAM-03 §3.7b open checks and the hold bound, as CP-019's read_snapshot applies them
        let snap = snapshot_scope(scope, None, Instant::now()).map(|scope| MemSnap {
            scope,
            cells: self.0.cells.lock().unwrap().clone(),
            reads: 0,
            stall: *self.0.stall.lock().unwrap(),
            trips: Arc::clone(&self.0.trips),
        });
        async move { snap }
    }
}

// ---- the store double: SEAM-04 EncodedStore over in-memory records

struct StoredRec {
    tenant: [u8; 16],
    namespace: [u8; 16],
    allocation: [u8; 16],
    header: RecordHeaderV1,
    payload: Vec<u8>,
    /// The record's block table: CRC-32C of each `check_block_size` block, computed ONCE at put time from the written
    /// bytes and stored beside them, as CP-014's prefix does (SEAM-04 INV-PF-50). `flip` changes payload bytes only,
    /// never this table; a table recomputed from the current bytes would make every flipped-byte test pass vacuously.
    table: Vec<u32>,
}

impl StoredRec {
    fn new(
        tenant: [u8; 16],
        namespace: [u8; 16],
        allocation: [u8; 16],
        header: RecordHeaderV1,
        payload: Vec<u8>,
    ) -> Self {
        let table = payload
            .chunks(header.check_block_size as usize)
            .map(crc32c)
            .collect();
        Self {
            tenant,
            namespace,
            allocation,
            header,
            payload,
            table,
        }
    }
}

#[derive(Default)]
struct MemStore {
    recs: Mutex<HashMap<[u8; 16], StoredRec>>,
    /// Every record ID `read_record` was asked for, in order.
    reads: Mutex<Vec<[u8; 16]>>,
    /// The thread each read ran on, in the order of `reads` (a read that panicked first is not counted): a one-window
    /// GET's read runs on the GET's own thread, any other on a read-path worker.
    read_threads: Mutex<Vec<std::thread::ThreadId>>,
    /// Every payload byte copied out of the store, over all reads.
    copied: AtomicU64,
    /// A broken store: a range read's window moves by this many whole blocks, with that window's own correct table
    /// CRCs, so the record verifier alone would accept it (`deny_a_shifted_window_that_verifies_is_refused`).
    shift_blocks: Mutex<i64>,
    /// A store that lies about its window: it reports the correct covering window as `verified`, but returns the bytes,
    /// `first_block` and table CRCs of the window this many whole blocks away. That passes the record verifier (CRCs
    /// match bytes, length matches `first_block`) and the narrow (which uses `verified`), so only the GET's
    /// covering-window check stops it (`deny_a_window_whose_blocks_disagree_with_its_verified_extent_is_refused`).
    lie_blocks: Mutex<i64>,
    /// A record whose read panics (a bug in the store): `deny_a_store_read_that_panics_ends_its_get_and_spares_the_other`.
    panic_on: Mutex<Option<[u8; 16]>>,
    /// A synchronous pause at the start of every read, as CP-014's blocking file I/O
    /// (`preserve_the_read_workers_read_side_by_side`), with the reads in that pause and the most seen at once.
    read_pause: Mutex<Option<Duration>>,
    reading: AtomicUsize,
    most_reading: AtomicUsize,
    /// The sealed whole read (SEAM-04 §3.17): when set, `read_record_for_seal` of a whole record returns every block's
    /// put-time table CRC from block 0, as CP-014 does; unset, it is the trait's default, `read_record`.
    sealed: std::sync::atomic::AtomicBool,
}

fn owner_mismatch() -> PfError {
    NvStxError::builder(pf::PF_OWNERSHIP_MISMATCH).build()
}

impl MemStore {
    fn reads(&self) -> Vec<[u8; 16]> {
        self.reads.lock().unwrap().clone()
    }
    fn read_threads(&self) -> Vec<std::thread::ThreadId> {
        self.read_threads.lock().unwrap().clone()
    }
    fn flip(&self, record: &[u8; 16], at: usize) {
        self.recs.lock().unwrap().get_mut(record).unwrap().payload[at] ^= 0x01;
    }
    fn copied(&self) -> u64 {
        self.copied.load(Ordering::Relaxed)
    }
    fn shift(&self, blocks: i64) {
        *self.shift_blocks.lock().unwrap() = blocks;
    }
    fn lie(&self, blocks: i64) {
        *self.lie_blocks.lock().unwrap() = blocks;
    }
    fn panic_on(&self, record: &[u8; 16]) {
        *self.panic_on.lock().unwrap() = Some(*record);
    }
    fn read_into<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
        for_seal: bool,
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        // the lock is released before the panic, so no other read is poisoned
        let boom = *self.panic_on.lock().unwrap() == Some(*req.record_id.as_bytes());
        if boom {
            panic!("the store's read panicked (test)");
        }
        let pause = *self.read_pause.lock().unwrap();
        if let Some(pause) = pause {
            let now = self.reading.fetch_add(1, Ordering::SeqCst) + 1;
            self.most_reading.fetch_max(now, Ordering::SeqCst);
            // blocks the calling thread, never yields: the shape of CP-014's read
            std::thread::sleep(pause);
            self.reading.fetch_sub(1, Ordering::SeqCst);
        }
        scope.ops.check(StoreOps::READ)?;
        self.reads.lock().unwrap().push(*req.record_id.as_bytes());
        self.read_threads
            .lock()
            .unwrap()
            .push(std::thread::current().id());
        let recs = self.recs.lock().unwrap();
        let rec = recs
            .get(req.record_id.as_bytes())
            .ok_or_else(owner_mismatch)?;
        // SEAM-04 INV-PF-09: as CP-014, the record is the scope's tenant, namespace and allocation, and the locator's
        if rec.tenant != *scope.tenant.as_bytes()
            || rec.namespace != *scope.namespace.as_bytes()
            || rec.allocation != *scope.allocation.as_bytes()
            || req.locator.allocation_id != *scope.allocation.as_bytes()
            || rec.header.security_domain != *req.security_domain.as_bytes()
        {
            return Err(owner_mismatch());
        }
        let stored = rec.payload.len() as u64;
        let overflow = || NvStxError::builder(pf::PF_LENGTH_OVERFLOW).build();
        // Rule (SEAM-04 §3.17 step 4, 0.12), as CP-014 does: a whole read is the payload with no blocks; a range
        // read is its covering block window, bounded by MAX_READ_WINDOW and the buffer, with the window's table CRCs
        // `source` is where the returned bytes and blocks come from; it differs from `window` only for `lie_blocks`
        let (window, source, blocks) = match req.range {
            None => {
                let whole = StoredRange {
                    start: 0,
                    len: stored,
                };
                let blocks = if for_seal && self.sealed.load(Ordering::Relaxed) {
                    Some(VerifiedBlocks::from_table(
                        rec.header.check_block_size,
                        0,
                        &rec.table,
                    )?)
                } else {
                    None
                };
                (whole, whole, blocks)
            }
            Some(r) => {
                let cbs = rec.header.check_block_size;
                let mut w = r.covering_window(cbs, stored)?;
                if w.len > MAX_READ_WINDOW {
                    return Err(overflow());
                }
                let shift = *self.shift_blocks.lock().unwrap();
                if shift != 0 {
                    let start = w.start as i64 + shift * i64::from(cbs);
                    let start = u64::try_from(start).map_err(|_| overflow())?;
                    let end = (start + w.len).min(stored);
                    w = StoredRange {
                        start,
                        len: end.checked_sub(start).ok_or_else(overflow)?,
                    };
                }
                let lie = *self.lie_blocks.lock().unwrap();
                let src = if lie != 0 {
                    let start = w.start as i64 + lie * i64::from(cbs);
                    let start = u64::try_from(start).map_err(|_| overflow())?;
                    // the same length, so the lie is invisible to every length check
                    let src = StoredRange { start, len: w.len };
                    src.end_within(stored)?;
                    src
                } else {
                    w
                };
                let first = src.start / u64::from(cbs);
                let count = src.len.div_ceil(u64::from(cbs)) as usize;
                let crcs = rec
                    .table
                    .get(first as usize..first as usize + count)
                    .ok_or_else(overflow)?;
                (w, src, Some(VerifiedBlocks::from_table(cbs, first, crcs)?))
            }
        };
        window.end_within(stored)?;
        let end = source.end_within(stored)?;
        let n = source.len as usize;
        if buf.len() < n {
            return Err(overflow());
        }
        let (out, _) = buf.split_at_mut(n);
        out.copy_from_slice(&rec.payload[source.start as usize..end as usize]);
        self.copied.fetch_add(source.len, Ordering::Relaxed);
        Ok(EncodedRecord {
            header: rec.header.clone(),
            payload: out,
            verified: window,
            blocks,
        })
    }
}

impl EncodedStore for MemStore {
    async fn write_records(
        &self,
        _scope: &StoreScope,
        _batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        Err(NvStxError::builder(err::ERR_UNSUPPORTED).build())
    }
    fn read_record<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> impl Future<Output = Result<EncodedRecord<&'b mut [u8]>, PfError>> + Send {
        let out = self.read_into(scope, req, buf, false);
        async move { out }
    }
    fn read_record_for_seal<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> impl Future<Output = Result<EncodedRecord<&'b mut [u8]>, PfError>> + Send {
        let out = self.read_into(scope, req, buf, true);
        async move { out }
    }
}

// ---- writing an object the way X5-b2 publishes one

const RECORD: usize = 10_000;
const SLOT: u64 = 16 * 1024;

struct World {
    meta: MemMeta,
    store: Arc<MemStore>,
    pool: HostPool,
    engine: GetEngine<MemMeta>,
}

fn world() -> World {
    world_with(8, 4)
}

/// A world whose GET pool has `slots` slots and whose read path serves `max_streams` streams.
fn world_with(slots: u32, max_streams: usize) -> World {
    world_sized(slots, SLOT, max_streams)
}

/// A world whose GET pool slots are `slot_bytes` long.
fn world_sized(slots: u32, slot_bytes: u64, max_streams: usize) -> World {
    let meta = MemMeta::default();
    let store = Arc::new(MemStore::default());
    let pool = HostPool::new(PoolConfig {
        slots,
        slot_bytes,
        align: 64,
    })
    .unwrap();
    let engine = GetEngine::start(
        meta.clone(),
        Arc::clone(&store),
        pool.clone(),
        ReadConfig {
            read_workers: 2,
            verify_workers: 2,
            decode_workers: 1,
            depth: 4,
            max_streams,
            readahead: 2,
            respawn: crate::pipeline::stage::DEFAULT_RESPAWN,
        },
    );
    World {
        meta,
        store,
        pool,
        engine,
    }
}

fn data(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// The tests' SHA-256: aws-lc-rs called directly, never the product's `sha256` wrapper, so a broken wrapper cannot
/// agree with the digests the tests record. Checked against FIPS 180-2 known answers in
/// `the_sha256_oracles_match_known_answers`.
fn sha(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    <[u8; 32]>::try_from(d.as_ref()).unwrap()
}

/// SHA-256("") and SHA-256("abc") (FIPS 180-2, appendix B.1), parsed from hex here.
const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// How an object is published.
#[derive(Clone)]
struct Opts {
    /// `payload_sha256`: `Some(None)` = absent, `None` = the true digest.
    digest: Option<Option<[u8; 32]>>,
    release: Option<ReleaseStateCode>,
    page_count: u32,
    compression: u16,
    /// The logical length of every record but the last.
    record: usize,
    /// Every record header's `check_block_size`.
    block: u32,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            digest: None,
            release: Some(ReleaseStateCode::Released),
            page_count: 1,
            compression: COMPRESSION_NONE,
            record: RECORD,
            block: 4096,
        }
    }
}

struct Written {
    generation: InternalGenerationId,
    records: Vec<[u8; 16]>,
    scope: MetadataScope,
    root: ManifestRootRef,
    key: Vec<u8>,
    bucket: u8,
}

/// D37 K2: page `page` of `manifest` in the group of object `(bucket, key)`, where the GET reads a version's pages
/// (and, for an assembly, its parts' pages: a part sits in its upload's object, the one Complete published).
fn page_key(bucket: u8, key: &[u8], manifest: [u8; 16], page: u32) -> ManifestPageKey {
    ManifestPageKey {
        bucket: bucket_id(bucket),
        key: ObjectKey::from_wire_bytes(key).unwrap(),
        manifest: ManifestId::from_bytes(manifest).unwrap(),
        page,
    }
}

/// D37 K2: `record`'s directory entry in the group of object `(bucket, key)`, where the GET reads it.
fn dir_key(bucket: u8, key: &[u8], record: [u8; 16]) -> RecordDirectoryKey {
    RecordDirectoryKey {
        bucket: bucket_id(bucket),
        key: ObjectKey::from_wire_bytes(key).unwrap(),
        record: RecordId::from_bytes(record).unwrap(),
    }
}

impl Written {
    /// [`dir_key`] of this version's object.
    fn dir(&self, record: [u8; 16]) -> RecordDirectoryKey {
        dir_key(self.bucket, &self.key, record)
    }
    /// [`page_key`] of this version's object.
    fn page(&self, manifest: [u8; 16], page: u32) -> ManifestPageKey {
        page_key(self.bucket, &self.key, manifest, page)
    }
}

fn directory_entry(
    record: [u8; 16],
    bytes: &[u8],
    n: u8,
    compression: u16,
) -> RecordDirectoryEntry {
    directory_entry_on(record, bytes, allocation(n), POOL, compression)
}

/// The pool every record of [`put`] lies on.
const POOL: [u8; 16] = [30; 16];

/// [`directory_entry`] of a record in `allocation` on `pool` (S6.27: a striped object's records lie on several).
fn directory_entry_on(
    record: [u8; 16],
    bytes: &[u8],
    allocation: [u8; 16],
    pool: [u8; 16],
    compression: u16,
) -> RecordDirectoryEntry {
    let locator = encode_locator(&RecordLocatorV1 {
        span_len: 65_536,
        offset: FIRST_RECORD_OFFSET,
        segment_generation: 1,
        pool_id: pool,
        allocation_id: allocation,
        segment_id: [31; 16],
        prefix_crc: 0,
    })
    .unwrap();
    RecordDirectoryEntry {
        record_id: record.to_vec(),
        security_domain: SECURITY_DOMAIN.to_vec(),
        representation: Some(RecordRepresentation {
            compression: Some(ReprTag {
                code: u32::from(compression),
                version: 0,
            }),
            encryption: Some(ReprTag {
                code: u32::from(ENCRYPTION_NONE),
                version: 0,
            }),
            chunking: Some(ReprTag {
                code: u32::from(CHUNKING_RAW_FRAMING),
                version: 0,
            }),
            representation_version: 1,
            checksum_code: 1,
        }),
        logical_length: bytes.len() as u64,
        stored_length: bytes.len() as u64,
        placements: vec![Placement {
            node_id: [8; 16].to_vec(),
            pool_id: pool.to_vec(),
            locator: locator.to_vec(),
            placement_generation: 1,
            allocation_generation: 1,
            flush_profile: 1,
            qualification: 1,
            writer_epoch: 1,
        }],
        protection_state: ProtectionState::Protected as i32,
        live_generation: 1,
        payload_crc32c: crc32c(bytes),
        ..Default::default()
    }
}

fn header(ctx: &RequestContext, record: [u8; 16], len: u64, seq: u64) -> RecordHeaderV1 {
    let s = ctx.scope();
    RecordHeaderV1 {
        required_features: 0,
        optional_features: 0,
        kind: RecordKind::DataChunk,
        representation_version: 1,
        chunking_code: CHUNKING_RAW_FRAMING,
        chunking_version: 0,
        checksum_code: 1,
        compression_code: COMPRESSION_NONE,
        compression_version: 0,
        encryption_code: ENCRYPTION_NONE,
        encryption_version: 0,
        tenant: *s.tenant.as_bytes(),
        namespace: *s.namespace.as_bytes(),
        security_domain: SECURITY_DOMAIN,
        record_id: record,
        allocation_id: allocation(s.namespace.as_bytes()[0]),
        allocation_generation: 1,
        segment_generation: 1,
        logical_length: len,
        stored_length: len,
        check_block_size: 4096,
        record_sequence: seq,
        staging_lease_id: [40; 16],
        tlvs: Vec::new(),
    }
}

fn version_body(
    generation: InternalGenerationId,
    kind: EntryKind,
    root: Option<ManifestRootRef>,
    len: u64,
    digest: Option<[u8; 32]>,
) -> ObjectVersion {
    ObjectVersion {
        generation: generation.as_bytes().to_vec(),
        version_seq: 1,
        public_version: PublicVersionKind::Versioned as i32,
        kind: kind as i32,
        commit_id: fresh().to_vec(),
        committed_at_ns: 1,
        logical_length: if kind == EntryKind::Object { len } else { 0 },
        manifest_root: root,
        representation: Some(Representation {
            encryption_profile: [14; 16].to_vec(),
            pipeline_digest_alg: DIGEST_ALG_SHA256,
            pipeline_digest: vec![7; 32],
            record_format_version: 1,
        }),
        policy_generation: 4,
        pipeline_generation: 1,
        placement_generation: 1,
        owner_principal: [6; 16].to_vec(),
        payload_sha256: digest.map(|d| d.to_vec()).unwrap_or_default(),
        ..Default::default()
    }
}

fn head_body(
    generation: InternalGenerationId,
    kind: EntryKind,
    root: Option<ManifestRootRef>,
    len: u64,
) -> ObjectHead {
    ObjectHead {
        current: generation.as_bytes().to_vec(),
        current_kind: kind as i32,
        last_version_seq: 1,
        null_version: Vec::new(),
        manifest_root: root,
        summary: Some(HeadSummary {
            logical_length: len,
            etag: Vec::new(),
            last_modified_ns: 1,
            storage_class: 0,
            tso_ordered: false,
        }),
        head_revision: 1,
        last_commit_id: fresh().to_vec(),
        payload_inline: false,
        cleared_at_tso: 0,
    }
}

fn release(w: &World, wr: &Written, code: ReleaseStateCode) {
    w.meta.put(
        &wr.scope,
        &VersionReleaseRowKey {
            bucket: bucket_id(wr.bucket),
            key: ObjectKey::from_wire_bytes(&wr.key).unwrap(),
            generation: wr.generation,
        },
        &VersionReleaseRow {
            release_state: code as i32,
            required_receipts: Vec::new(),
            binding_set_generation: 0,
            changed_at_ns: 1,
        },
    );
}

/// Publishes `bytes` at `(bucket, key)` under `ctx`'s namespace in records of `RECORD` bytes, as the current version.
fn put(w: &World, ctx: &RequestContext, bucket: u8, key: &[u8], bytes: &[u8], o: &Opts) -> Written {
    let (manifest, page, records) = leaf_manifest(w, ctx, (bucket, key), bytes, o);
    let digest = o.digest.unwrap_or(Some(sha(bytes)));
    publish_root(
        w,
        ctx,
        (bucket, key),
        (manifest, page),
        (bytes.len() as u64, digest),
        records,
        o,
    )
}

/// Writes `bytes` as records of `o.record` bytes, their directory entries and one root leaf page of a fresh manifest
/// (as a PUT's or one part's manifest is written) in the group of object `obj` (D37 K2: a part's in its upload's
/// object); returns the manifest, its page bytes and its records.
fn leaf_manifest(
    w: &World,
    ctx: &RequestContext,
    (bucket, key): (u8, &[u8]),
    bytes: &[u8],
    o: &Opts,
) -> ([u8; 16], Vec<u8>, Vec<[u8; 16]>) {
    let scope = md_scope(ctx);
    let s = ctx.scope();
    let n = s.namespace.as_bytes()[0];
    let mut records = Vec::new();
    let mut leaves = Vec::new();
    for (i, chunk) in bytes.chunks(o.record).enumerate() {
        let record = fresh();
        records.push(record);
        let mut h = header(ctx, record, chunk.len() as u64, i as u64);
        h.check_block_size = o.block;
        w.store.recs.lock().unwrap().insert(
            record,
            StoredRec::new(
                *s.tenant.as_bytes(),
                *s.namespace.as_bytes(),
                allocation(n),
                h,
                chunk.to_vec(),
            ),
        );
        w.meta.put(
            &scope,
            &dir_key(bucket, key, record),
            &directory_entry(record, chunk, n, o.compression),
        );
        leaves.push(LeafEntry {
            logical_offset: (i * o.record) as u64,
            logical_length: chunk.len() as u64,
            record_id: record,
            record_logical_offset: 0,
            record_logical_length: chunk.len() as u64,
            record_kind: LEAF_RECORD_KIND_DATA,
        });
    }
    let manifest = fresh();
    let len = bytes.len() as u64;
    let page = encode_manifest_page(
        &ManifestPageV1 {
            page_level: 0,
            root: true,
            assembly: false,
            manifest_id: manifest,
            page_number: 0,
            logical_start: 0,
            logical_end: len,
            object_logical_length: len,
            tenant_id: *s.tenant.as_bytes(),
            namespace_id: *s.namespace.as_bytes(),
            entries: Entries::Leaf(leaves),
            auth_tag: None,
        },
        AuthTagPolicy::Absent,
    )
    .unwrap();
    w.meta.put(
        &scope,
        &page_key(bucket, key, manifest, 0),
        &ManifestPageBody::new(page.clone()).unwrap(),
    );
    (manifest, page, records)
}

/// Publishes the root page `page` of `manifest` (already written) as the current version of `(bucket, key)`, of
/// length `len` and `payload_sha256` `digest`, with its release row per `o`.
fn publish_root(
    w: &World,
    ctx: &RequestContext,
    (bucket, key): (u8, &[u8]),
    (manifest, page): ([u8; 16], Vec<u8>),
    (len, digest): (u64, Option<[u8; 32]>),
    records: Vec<[u8; 16]>,
    o: &Opts,
) -> Written {
    let scope = md_scope(ctx);
    let generation = InternalGenerationId::from_bytes(fresh()).unwrap();
    let root = ManifestRootRef {
        manifest_id: manifest.to_vec(),
        page_count: o.page_count,
        root_digest: sha(&page).to_vec(),
        page_format_version: 1,
    };
    let okey = ObjectKey::from_wire_bytes(key).unwrap();
    w.meta.put(
        &scope,
        &ObjectVersionKey {
            bucket: bucket_id(bucket),
            key: okey.clone(),
            generation,
        },
        &version_body(
            generation,
            EntryKind::Object,
            Some(root.clone()),
            len,
            digest,
        ),
    );
    w.meta.put(
        &scope,
        &ObjectHeadKey {
            bucket: bucket_id(bucket),
            key: okey,
        },
        &head_body(generation, EntryKind::Object, Some(root.clone()), len),
    );
    let wr = Written {
        generation,
        records,
        scope,
        root,
        key: key.to_vec(),
        bucket,
    };
    if let Some(code) = o.release {
        release(w, &wr, code);
    }
    wr
}

/// Publishes `parts` at `(BUCKET, key)` as complete_upload does: each part its own leaf manifest (part-relative
/// offsets), and a one-page ASSEMBLY root naming each part's manifest and the SHA-256 of its page, with no
/// `payload_sha256`. Returns the version and each part's manifest.
fn put_assembly(
    w: &World,
    ctx: &RequestContext,
    key: &[u8],
    parts: &[Vec<u8>],
) -> (Written, Vec<[u8; 16]>) {
    let s = ctx.scope();
    let o = Opts::default();
    let mut entries = Vec::new();
    let mut records = Vec::new();
    let mut manifests = Vec::new();
    let mut at = 0u64;
    for p in parts {
        let (m, page, recs) = leaf_manifest(w, ctx, (BUCKET, key), p, &o);
        records.extend(recs);
        manifests.push(m);
        let end = at + p.len() as u64;
        entries.push(PartEntry {
            part_manifest_id: m,
            logical_start: at,
            logical_end: end,
            part_root_sha256: sha(&page),
        });
        at = end;
    }
    let manifest = fresh();
    let page = encode_manifest_page(
        &ManifestPageV1 {
            page_level: 0,
            root: true,
            assembly: true,
            manifest_id: manifest,
            page_number: 0,
            logical_start: 0,
            logical_end: at,
            object_logical_length: at,
            tenant_id: *s.tenant.as_bytes(),
            namespace_id: *s.namespace.as_bytes(),
            entries: Entries::Part(entries),
            auth_tag: None,
        },
        AuthTagPolicy::Absent,
    )
    .unwrap();
    w.meta.put(
        &md_scope(ctx),
        &page_key(BUCKET, key, manifest, 0),
        &ManifestPageBody::new(page.clone()).unwrap(),
    );
    let wr = publish_root(
        w,
        ctx,
        (BUCKET, key),
        (manifest, page),
        (at, None),
        records,
        &o,
    );
    (wr, manifests)
}

/// Publishes `parts` at `(BUCKET, key)` as a multi-page ASSEMBLY manifest (SEAM-04 §3.13): level-0 ASSEMBLY pages
/// 1..=k of at most `per_page` part entries each, under a level-1 root (page 0) of interior entries naming each page's
/// number, range and SHA-256, with `page_count` k + 1. Returns the version, the manifest ID and each level-0 page's
/// bytes.
fn put_paged_assembly(
    w: &World,
    ctx: &RequestContext,
    key: &[u8],
    parts: &[Vec<u8>],
    per_page: usize,
) -> (Written, [u8; 16], Vec<Vec<u8>>) {
    let s = ctx.scope();
    let o = Opts::default();
    let manifest = fresh();
    let mut part_entries = Vec::new();
    let mut records = Vec::new();
    let mut at = 0u64;
    for p in parts {
        let (m, page, recs) = leaf_manifest(w, ctx, (BUCKET, key), p, &o);
        records.extend(recs);
        let end = at + p.len() as u64;
        part_entries.push(PartEntry {
            part_manifest_id: m,
            logical_start: at,
            logical_end: end,
            part_root_sha256: sha(&page),
        });
        at = end;
    }
    let len = at;
    let built = crate::pipeline::paged_manifest_fixture::paged_assembly(
        manifest,
        *s.tenant.as_bytes(),
        *s.namespace.as_bytes(),
        &part_entries,
        per_page,
    );
    for (number, bytes) in &built.pages {
        w.meta.put(
            &md_scope(ctx),
            &page_key(BUCKET, key, manifest, *number),
            &ManifestPageBody::new(bytes.clone()).unwrap(),
        );
    }
    let (root, pages, page_count) = (built.root, built.level0, built.page_count);
    let wr = publish_root(
        w,
        ctx,
        (BUCKET, key),
        (manifest, root),
        (len, None),
        records,
        &Opts {
            page_count,
            ..Opts::default()
        },
    );
    (wr, manifest, pages)
}

fn get_req(
    bucket: u8,
    key: &[u8],
    version: VersionSelector,
    range: Option<ByteRange>,
) -> GetRequest {
    GetRequest {
        bucket: bucket_id(bucket),
        key: ObjectKey::from_wire_bytes(key).unwrap(),
        version,
        range: range.into(),
    }
}

fn whole(key: &[u8]) -> GetRequest {
    get_req(BUCKET, key, VersionSelector::Current, None)
}

fn range(a: u64, b: u64) -> Option<ByteRange> {
    Some(ByteRange::new(a, b).unwrap())
}

async fn open(
    w: &World,
    ctx: &Arc<RequestContext>,
    req: &GetRequest,
) -> Result<GetSession, GetError> {
    w.engine
        .get(Arc::clone(ctx), req, store_scope(ctx), exec())
        .await
}

/// What a session delivered: the bytes, the namespace of every lease, and the failure that ended it.
struct Drained {
    bytes: Vec<u8>,
    chunks: usize,
    namespaces: Vec<NamespaceId>,
    failure: Option<GetError>,
}

async fn drain(s: &mut GetSession) -> Drained {
    let mut d = Drained {
        bytes: Vec::new(),
        chunks: 0,
        namespaces: Vec::new(),
        failure: None,
    };
    while let Some(item) = s.next().await {
        match item {
            Ok(v) => {
                d.bytes.extend_from_slice(v.view());
                d.chunks += 1;
                d.namespaces.push(v.buf().scope().namespace);
            }
            Err(e) => {
                assert!(d.failure.is_none(), "nothing follows a failure");
                d.failure = Some(e);
            }
        }
    }
    d
}

/// The integrity failure that ended a stream, before or after its first byte.
fn integrity(e: &Option<GetError>) -> Option<Integrity> {
    match e.as_ref().map(GetError::cause) {
        Some(GetError::Integrity(i)) => Some(*i),
        _ => None,
    }
}

fn terminated(e: &Option<GetError>) -> bool {
    matches!(e, Some(GetError::Terminated { .. }))
}

// ---- PRESERVE: whole objects and record-aligned ranges

/// PRESERVE: a 3-record object reads back whole and in order, from one snapshot; every lease is the request's own
/// namespace, and the recorded digest is verified only once the last chunk was checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_a_whole_object_reads_back_in_order_from_one_snapshot() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 1);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let before = w.meta.opens();
    let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    assert_eq!(w.meta.opens(), before + 1, "one snapshot per GET");
    assert_eq!(s.payload_check(), PayloadCheck::DigestPending);
    assert_eq!(s.meta().range, ByteRange::new(0, 25_000).unwrap());
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
    assert_eq!(d.chunks, 3);
    assert!(d.namespaces.iter().all(|n| *n == ctx.scope().namespace));
    assert_eq!(s.payload_check(), PayloadCheck::DigestVerified);
    assert_eq!(s.emitted(), 25_000);
    assert_eq!(
        w.meta.opens(),
        before + 1,
        "no metadata read after the plan"
    );
    assert_eq!(
        w.pool.stats().in_use,
        0,
        "every slot released after the consumer dropped it"
    );
}

/// R-E read-into-slot (K2; SEAM-09 INV-TR-05, the :345 ownership handoff, XO ruling 8 Nov). PRESERVE: a whole-object
/// GET bound to a slot pool submits a window only with a slot the lb granted, reads each record into exactly that slot,
/// in window order, and each verified slot is handed off; with nothing granted it is starved, and the read path's own
/// pool lends nothing. DENY: a GET that already submitted a window, or whose record does not fit one slot, is not bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_a_bound_get_reads_each_window_into_its_granted_slot() {
    use nv_stx_kernel::resources::buffers::Reuse;
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 1);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let pool = |slot_bytes| {
        HostPool::with_reuse(
            PoolConfig {
                slots: 2,
                slot_bytes,
                align: 64,
            },
            Reuse::SameNamespace,
        )
        .unwrap()
    };
    let slots = pool(SLOT);
    let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    assert!(s.bind_slots(slots.clone()));
    assert!(s.starved(), "nothing granted: nothing can be read");
    s.grant_slot(1);
    s.grant_slot(0);
    assert!(!s.starved());
    let (mut got, mut order) = (Vec::new(), Vec::new());
    while let Some(item) = s.next().await {
        let v = item.unwrap();
        assert_eq!(v.buf().offset(), 0, "a whole-object window starts its slot");
        got.extend_from_slice(v.view());
        let i = v.hand_off();
        order.push(i);
        // the lb's regrant of the slot it has written to its client
        s.grant_slot(i);
    }
    assert_eq!(got, bytes);
    assert_eq!(
        order,
        vec![1, 0, 1],
        "each window in the slot granted for it, in order"
    );
    assert_eq!(s.payload_check(), PayloadCheck::DigestVerified);
    assert_eq!(
        w.pool.stats().in_use,
        0,
        "the read path's own pool lent nothing"
    );
    // DENY: bound only before the first window is submitted
    let mut late = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    assert!(late.next().await.is_some());
    assert!(!late.bind_slots(slots.clone()));
    // DENY: a record larger than one slot keeps the read path's own leases
    let mut big = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    assert!(!big.bind_slots(pool(4096)));
    assert!(!big.starved());
}

/// S6.29 B1: a whole-object GET larger than the old 64 MiB band top, and one the size of a unet3d sample (~146 MB),
/// streams through a session's four 1 MiB slots window by window: each handed-off slot is granted again (the lb's
/// regrant), every byte arrives in order, and the digest is verified. No window needs more than its one slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_a_get_past_64_mib_streams_through_four_slots_byte_exact() {
    use nv_stx_kernel::resources::buffers::Reuse;
    const MIB: usize = 1024 * 1024;
    // the read path's own pool admits 1 MiB records, as storage's 1 MiB slot sessions do
    let w = world_sized(8, MIB as u64, 4);
    let ctx = context(NS_A, BUCKET);
    let opts = Opts {
        record: MIB,
        block: 65_536,
        ..Opts::default()
    };
    for (key, len) in [
        (&b"past-64"[..], 64 * MIB + 1),
        (&b"unet3d"[..], 146_600_628),
    ] {
        let bytes = data(len, 9);
        put(&w, &ctx, BUCKET, key, &bytes, &opts);
        let slots = HostPool::with_reuse(
            PoolConfig {
                slots: 4,
                slot_bytes: MIB as u64,
                align: 64,
            },
            Reuse::SameNamespace,
        )
        .unwrap();
        let mut s = open(&w, &ctx, &whole(key)).await.unwrap();
        assert!(
            s.bind_slots(slots.clone()),
            "{len}: every record fits one slot"
        );
        for i in 0..4 {
            s.grant_slot(i);
        }
        let (mut got, mut windows) = (Vec::with_capacity(len), 0usize);
        while let Some(item) = s.next().await {
            let v = item.unwrap();
            assert!(v.view().len() <= MIB, "{len}: one slot per window");
            got.extend_from_slice(v.view());
            windows += 1;
            let i = v.hand_off();
            s.grant_slot(i);
        }
        assert_eq!(windows, len.div_ceil(MIB), "{len}");
        assert!(got == bytes, "{len}: byte-exact");
        assert_eq!(s.payload_check(), PayloadCheck::DigestVerified, "{len}");
        drop(s);
        assert_eq!(slots.stats().in_use, 0, "{len}: every slot released");
    }
}

/// #1393 review M1 (S6.29 B1): a GET that ended early can leave a lease on one of the session's slots after the lb
/// got the slots back, and the lb's grant for the next GET can name that slot. PRESERVE: the next GET's window waits
/// for the old lease to drop and then reads byte-exact into the slot, instead of failing with a 500. DENY: a slot
/// whose old lease never drops fails the GET after the bounded wait; the old owner keeps its slot throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_a_grant_of_a_slot_an_ended_get_still_holds_waits_for_its_release() {
    use nv_stx_kernel::resources::buffers::Reuse;
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 3);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let slots = HostPool::with_reuse(
        PoolConfig {
            slots: 2,
            slot_bytes: SLOT,
            align: 64,
        },
        Reuse::SameNamespace,
    )
    .unwrap();
    // the ended GET: its first window still holds slot 0 when the GET is gone
    let mut ended = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    assert!(ended.bind_slots(slots.clone()));
    ended.grant_slot(0);
    let held = ended.next().await.unwrap().unwrap();
    drop(ended);
    assert_eq!(slots.stats().in_use, 1);
    // PRESERVE: the next GET is granted slot 0 first; the old lease drops 100 ms later
    let mut next = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    assert!(next.bind_slots(slots.clone()));
    next.grant_slot(0);
    next.grant_slot(1);
    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        drop(held);
    });
    let mut got = Vec::new();
    while let Some(item) = next.next().await {
        let v = item.expect("the window waits for the old lease, never a 500");
        got.extend_from_slice(v.view());
        let i = v.hand_off();
        next.grant_slot(i);
    }
    release.join().unwrap();
    assert_eq!(got, bytes);
    drop(next);
    assert_eq!(slots.stats().in_use, 0);
    // DENY: an old lease that is never dropped fails the GET once the wait is spent, and keeps its slot
    let mut ended = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    assert!(ended.bind_slots(slots.clone()));
    ended.grant_slot(0);
    let stuck = ended.next().await.unwrap().unwrap();
    drop(ended);
    let mut late = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    assert!(late.bind_slots(slots.clone()));
    late.grant_slot(0);
    let started = std::time::Instant::now();
    assert!(matches!(late.next().await, Some(Err(_))));
    assert!(
        started.elapsed() >= std::time::Duration::from_secs(2),
        "the wait is bounded, not skipped"
    );
    assert_eq!(
        &stuck.view()[..100],
        &bytes[..100],
        "the old owner's slot is untouched"
    );
}

/// #1393 review M1, the cancel case (S6.29 B1 review): a GET dropped with read-ahead windows already queued for it
/// (each holding its relay slot) releases those slots at once, rather than parking them in the read path's channel
/// until that read-path slot is reused, so the lb's next grant of them never waits on a lease nobody will drop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_a_dropped_get_releases_the_slots_of_its_queued_windows() {
    use nv_stx_kernel::resources::buffers::Reuse;
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 4);
    // no recorded digest: the plain path, so no hasher takes the next window out of the channel
    put(&w, &ctx, BUCKET, b"obj", &bytes, &no_digest());
    let slots = HostPool::with_reuse(
        PoolConfig {
            slots: 3,
            slot_bytes: SLOT,
            align: 64,
        },
        Reuse::SameNamespace,
    )
    .unwrap();
    let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    assert!(s.bind_slots(slots.clone()));
    for i in 0..3 {
        s.grant_slot(i);
    }
    // the first window is taken and handed off; the next is read ahead into its slot and queued
    let first = s.next().await.unwrap().unwrap();
    assert_eq!(first.hand_off(), 0);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while slots.stats().in_use < 1 && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(
        slots.stats().in_use >= 1,
        "a read-ahead window holds its slot"
    );
    // a 10 KB read finishes in microseconds: by now the window is queued for the stream, not in flight
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    drop(s);
    // nothing else opens a stream on this read path, so a parked window would hold its slot for good
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    while slots.stats().in_use > 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(
        slots.stats().in_use,
        0,
        "the dropped GET's queued windows released their slots"
    );
}

// ---- a one-window GET reads in place (x86 64 KiB GET c1 attribution, 8 November 2026)

/// An object with no recorded digest, so its whole GET takes the plain path (no digest thread).
fn no_digest() -> Opts {
    Opts {
        digest: Some(None),
        ..Opts::default()
    }
}

/// PRESERVE: a one-window whole GET reads its record on the GET's own thread, not on a read-path worker, and
/// returns the object with every slot released. DENY: a GET of three windows, and a one-window GET bound to the lb's
/// slots (R-E slot mode, whose windows wait for the lb's grants), still read on the read path's workers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_a_one_window_get_reads_in_place_and_deny_the_others_leave_the_read_path() {
    use nv_stx_kernel::resources::buffers::Reuse;
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let small = data(6_000, 7);
    let long = data(25_000, 8);
    put(&w, &ctx, BUCKET, b"small", &small, &no_digest());
    put(&w, &ctx, BUCKET, b"long", &long, &no_digest());
    let me = std::thread::current().id();
    let mut s = open(&w, &ctx, &whole(b"small")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, small);
    assert_eq!(d.chunks, 1);
    assert_eq!(s.payload_check(), PayloadCheck::RecordCrcs);
    assert_eq!(
        w.store.read_threads(),
        vec![me],
        "the one record was read on the GET's own thread"
    );
    drop(s);
    assert_eq!(w.pool.stats().in_use, 0, "the in-place lease was released");
    // DENY: three windows stay on the read path
    let mut s = open(&w, &ctx, &whole(b"long")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, long);
    assert_eq!(d.chunks, 3);
    let threads = w.store.read_threads();
    assert_eq!(threads.len(), 4);
    assert!(
        threads[1..].iter().all(|t| *t != me),
        "a GET of more than one window reads on the read path's workers: {threads:?}"
    );
    // DENY: slot mode keeps its one window on the read path, in the slot the lb granted
    let slots = HostPool::with_reuse(
        PoolConfig {
            slots: 2,
            slot_bytes: SLOT,
            align: 64,
        },
        Reuse::SameNamespace,
    )
    .unwrap();
    let mut s = open(&w, &ctx, &whole(b"small")).await.unwrap();
    assert!(s.bind_slots(slots.clone()));
    s.grant_slot(1);
    let v = s.next().await.unwrap().unwrap();
    assert_eq!(v.view(), &small[..]);
    assert_eq!(v.hand_off(), 1, "read into the slot the lb granted");
    assert!(s.next().await.is_none());
    let threads = w.store.read_threads();
    assert_eq!(threads.len(), 5);
    assert_ne!(threads[4], me, "slot mode is never read in place");
}

/// PRESERVE (SEAM-18 §3.12.1; SEAM-18 owner's ruling, 8 November 2026): a one-window-only GET workload, read in
/// place, is counted in the read path's own stage meters: read, verify, decode and emit each count one op per GET and
/// the bytes served. Each stage's declared concurrency is its workers plus `max_streams`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_in_place_reads_are_counted_in_the_read_stage_meters() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let objects = [data(6_000, 13), data(9_000, 14), data(1_000, 15)];
    for (i, o) in objects.iter().enumerate() {
        put(
            &w,
            &ctx,
            BUCKET,
            format!("o{i}").as_bytes(),
            o,
            &no_digest(),
        );
    }
    let m = w.engine.meters();
    let before = [&m.read, &m.verify, &m.decode, &m.emit].map(|s| s.snapshot());
    for (i, o) in objects.iter().enumerate() {
        let mut s = open(&w, &ctx, &whole(format!("o{i}").as_bytes()))
            .await
            .unwrap();
        let d = drain(&mut s).await;
        assert!(d.failure.is_none(), "{:?}", d.failure);
        assert_eq!(&d.bytes, o);
    }
    let me = std::thread::current().id();
    assert_eq!(
        w.store.read_threads(),
        vec![me; 3],
        "all three read in place"
    );
    let served: u64 = objects.iter().map(|o| o.len() as u64).sum();
    let after = [&m.read, &m.verify, &m.decode, &m.emit].map(|s| s.snapshot());
    for (stage, (a, b)) in ["read", "verify", "decode", "emit"]
        .iter()
        .zip(after.iter().zip(before.iter()))
    {
        assert_eq!(a.ops - b.ops, 3, "{stage}: one op per GET");
        assert_eq!(a.bytes - b.bytes, served, "{stage}: the bytes served");
    }
    assert!(
        after[0].busy_ns > before[0].busy_ns,
        "the read's busy time is counted"
    );
    // the world's read path: 2 read, 2 verify and 1 decode worker, one emitter, 4 streams
    let cfg = ReadConfig {
        read_workers: 2,
        verify_workers: 2,
        decode_workers: 1,
        depth: 4,
        max_streams: 4,
        readahead: 2,
        respawn: crate::pipeline::stage::DEFAULT_RESPAWN,
    };
    let declared: Vec<u32> = m
        .sources(&cfg)
        .iter()
        .map(|s| s.concurrency.get())
        .collect();
    assert_eq!(declared, vec![2 + 4, 2 + 4, 1 + 4, 1 + 4]);
}

/// DENY (SEAM-05 INV-IO-28): a one-window GET read in place keeps its read stream, which pins the resolved generation,
/// for as long as the session lives, also after its one record was handed out: with one stream on the read path, a
/// second GET is refused `Backpressure` until then. PRESERVE: once the first session is dropped the next GET reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_get_read_in_place_holds_its_stream_until_the_session_ends() {
    let w = world_with(8, 1);
    let ctx = context(NS_A, BUCKET);
    let bytes = data(6_000, 9);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &no_digest());
    let mut a = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let first = a.next().await.unwrap().unwrap();
    assert_eq!(first.view(), &bytes[..]);
    assert!(a.next().await.is_none(), "one window, then the end");
    assert_eq!(
        w.store.read_threads(),
        vec![std::thread::current().id()],
        "read in place"
    );
    drop(first);
    assert!(
        matches!(
            open(&w, &ctx, &whole(b"obj")).await,
            Err(GetError::Backpressure)
        ),
        "the read stream is still held"
    );
    drop(a);
    let mut b = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let d = drain(&mut b).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
}

/// DENY (SEAM-05 INV-IO-12): a flipped byte in a one-window object read in place is refused with the record's
/// integrity error, and no byte is released. PRESERVE: with the byte restored the same in-place read returns the
/// object.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_flipped_byte_read_in_place_releases_nothing() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(6_000, 10);
    let wr = put(&w, &ctx, BUCKET, b"obj", &bytes, &no_digest());
    let me = std::thread::current().id();
    w.store.flip(&wr.records[0], 100);
    let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(
        matches!(integrity(&d.failure), Some(Integrity::Record(_))),
        "{:?}",
        d.failure
    );
    assert!(
        d.bytes.is_empty(),
        "no byte of a record that failed its check"
    );
    assert_eq!(w.store.read_threads(), vec![me], "read in place");
    drop(s);
    assert_eq!(w.pool.stats().in_use, 0, "the refused lease was released");
    w.store.flip(&wr.records[0], 100);
    let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
    assert_eq!(w.store.read_threads(), vec![me, me]);
}

/// DENY (SEAM-01 §3.12 `Policy::Service`): a one-window GET whose in-place store read panics ends with
/// `ERR_PANIC_CONTAINED` and no byte; the GET's own thread does not unwind. PRESERVE: the next GET on that thread reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_an_in_place_read_that_panics_ends_only_its_get() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let hit = data(6_000, 11);
    let other = data(5_000, 12);
    let wr = put(&w, &ctx, BUCKET, b"hit", &hit, &no_digest());
    put(&w, &ctx, BUCKET, b"other", &other, &no_digest());
    w.store.panic_on(&wr.records[0]);
    let mut s = open(&w, &ctx, &whole(b"hit")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(
        matches!(
            d.failure.as_ref().map(GetError::cause),
            Some(GetError::PanicContained)
        ),
        "{:?}",
        d.failure
    );
    assert!(d.bytes.is_empty());
    assert_eq!(
        d.failure.unwrap().into_error().code(),
        err::ERR_PANIC_CONTAINED
    );
    drop(s);
    assert_eq!(
        w.pool.stats().in_use,
        0,
        "the unwound read's lease was released"
    );
    let mut s = open(&w, &ctx, &whole(b"other")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, other);
    assert_eq!(
        w.store.read_threads(),
        vec![std::thread::current().id()],
        "the second GET read in place on the same thread"
    );
}

/// PRESERVE: the digest thread hashes record k+1 while the consumer still holds record k (XO option (c)): when record 2
/// has landed by the time record 1 is returned, the first `next` hands record 2 to the thread before it returns, and
/// record 2 comes back hashed while record 1 is still held. Reads are asynchronous, so fresh GETs are opened until
/// one finds record 2 landed (the reads are in memory: it happens within a few). The digest is still verified at the
/// end, on the last chunk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_the_digest_thread_hashes_the_next_record_while_the_consumer_holds_this_one() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 4);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let mut found = None;
    for _ in 0..200 {
        let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
        assert!(
            s.hasher.is_some(),
            "a whole GET with a digest hashes on its thread"
        );
        let first = s.next().await.unwrap().unwrap();
        if s.hashing.is_some() {
            found = Some((s, first));
            break;
        }
        drop(first);
        drain(&mut s).await;
    }
    let (mut s, first) =
        found.expect("record 2 was at the thread before record 1 was returned, in some GET");
    assert_eq!(s.hashing, Some(false), "record 2 of 3 is not the last");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let hashed = s
            .hasher
            .as_ref()
            .map(|h| h.slot.lock().outbox.is_some())
            .unwrap_or(false);
        if hashed {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "record 2 is hashed while record 1 is held"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(first.view(), &bytes[..first.view().len()]);
    let mut got = first.view().to_vec();
    drop(first);
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    got.extend_from_slice(&d.bytes);
    assert_eq!(got, bytes);
    assert_eq!(s.payload_check(), PayloadCheck::DigestVerified);
}

/// The threads of this process whose name starts with `prefix` (Linux `/proc/self/task/*/comm`).
fn threads_named(prefix: &str) -> usize {
    std::fs::read_dir("/proc/self/task")
        .map(|d| {
            d.filter_map(Result::ok)
                .filter(|t| {
                    std::fs::read_to_string(t.path().join("comm"))
                        .is_ok_and(|c| c.trim_end().starts_with(prefix))
                })
                .count()
        })
        .unwrap_or(0)
}

/// PRESERVE + S6.10: whole GETs with a digest hash on the process's fixed pool, so GETs start no thread. After the first
/// GET has started the pool, 20 more GETs (verified, whole and in order) leave the count of `get-sha256` threads
/// unchanged and within the pool's bound; before S6.10 each GET spawned its own (b1: 7,606 `clone3` over 7,102 GETs).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_digest_gets_hash_on_a_fixed_pool_and_start_no_thread() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 6);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    assert!(
        s.hasher.is_some(),
        "a whole GET with a digest uses the pool"
    );
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    // The pool's size, computed independently of `HashPool::start`. A thread names itself after `spawn` returns, so
    // wait (bounded) for every pool thread to show its name before counting.
    let cpus = std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
    let pool = (cpus / 2).clamp(2, 32);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while threads_named("get-sha256") < pool && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(threads_named("get-sha256"), pool, "the pool's threads");
    for _ in 0..20 {
        let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
        let d = drain(&mut s).await;
        assert!(d.failure.is_none(), "{:?}", d.failure);
        assert_eq!(d.bytes, bytes);
        assert_eq!(s.payload_check(), PayloadCheck::DigestVerified);
    }
    assert_eq!(threads_named("get-sha256"), pool, "no GET started a thread");
}

/// PRESERVE: `next` is cancel-safe with the digest thread. Every call is polled once and dropped if not ready (a zero
/// timeout), so calls are dropped while they wait for the thread to hand a record back; the next call takes that record
/// back. Each GET still reads back whole, in order and with its digest verified, never short and never with a record
/// skipped (review HIGH on #853: a dropped wait used to lose the record at the thread). Whether a call is still waiting
/// when polled is up to the scheduler, so the test runs at least 50 GETs and keeps going (bounded) until a call has
/// been dropped: a fixed count can see none (train-20261107T090731Z; a 5-GET count saw none in 149 of 300 runs).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_a_next_dropped_while_it_waits_for_the_digest_thread_loses_no_record() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 5);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let mut dropped = 0usize;
    let mut gets = 0usize;
    let until = std::time::Instant::now() + Duration::from_secs(30);
    while gets < 50 || dropped == 0 {
        // the bound applies only to the extra GETs: the first 50 run unbounded, as before
        assert!(
            gets < 50 || std::time::Instant::now() < until,
            "no call was dropped part-way in {gets} GETs"
        );
        gets += 1;
        let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
        let mut got = Vec::new();
        let mut chunks = 0;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            assert!(std::time::Instant::now() < deadline, "the GET never ended");
            match tokio::time::timeout(Duration::ZERO, s.next()).await {
                Ok(Some(Ok(v))) => {
                    got.extend_from_slice(v.view());
                    chunks += 1;
                }
                Ok(Some(Err(e))) => panic!("{e:?}"),
                Ok(None) => break,
                Err(_) => {
                    dropped += 1;
                    tokio::task::yield_now().await;
                }
            }
        }
        assert_eq!(chunks, 3);
        assert_eq!(got, bytes, "whole and in order, nothing skipped");
        assert_eq!(s.payload_check(), PayloadCheck::DigestVerified);
    }
    assert!(dropped > 0, "some calls were dropped part-way");
}

/// PRESERVE: a whole GET dropped part-way, with a record at its digest thread, returns that record's lease to the
/// pool: the thread ends with the session and drops what it holds (SEAM-05 INV-IO-39). The read path itself may keep
/// one window it already emitted, held in the dropped stream's slot until the slot is reused (measured before the
/// digest thread existed: 1 after each such drop, never more), so the bound is 1; a leaking thread would hold one more
/// lease per GET. The next GET then reads in full.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_a_get_dropped_mid_stream_returns_the_digest_threads_lease() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 3);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    for _ in 0..8 {
        let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
        let first = s.next().await.unwrap().unwrap();
        assert_eq!(first.view(), &bytes[..first.view().len()]);
        drop(first);
        drop(s);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while w.pool.stats().in_use > 1 {
            assert!(
                std::time::Instant::now() < deadline,
                "leases still held after the GET was dropped: {}",
                w.pool.stats().in_use
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
    assert_eq!(s.payload_check(), PayloadCheck::DigestVerified);
}

/// PRESERVE: the read stage's workers read side by side. Every store read blocks its thread for 50 ms without
/// yielding (CP-014's shape); four whole GETs of three records each run at once, and the two read workers have two
/// reads in flight together while every GET still reads back exactly its own bytes. Before the read moved off the
/// worker (`read_off_the_worker`), a blocking read held the next read worker behind it (b1: one read in flight at 32
/// streams).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_the_read_workers_read_side_by_side() {
    let w = world_with(16, 4);
    let ctx = context(NS_A, BUCKET);
    let keys: [&[u8]; 4] = [b"rd0", b"rd1", b"rd2", b"rd3"];
    let mut bodies = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        let b = data(25_000, 40 + i as u8);
        put(&w, &ctx, BUCKET, k, &b, &Opts::default());
        bodies.push(b);
    }
    *w.store.read_pause.lock().unwrap() = Some(Duration::from_millis(50));
    let mut s0 = open(&w, &ctx, &whole(keys[0])).await.unwrap();
    let mut s1 = open(&w, &ctx, &whole(keys[1])).await.unwrap();
    let mut s2 = open(&w, &ctx, &whole(keys[2])).await.unwrap();
    let mut s3 = open(&w, &ctx, &whole(keys[3])).await.unwrap();
    let (d0, d1, d2, d3) = tokio::join!(
        drain(&mut s0),
        drain(&mut s1),
        drain(&mut s2),
        drain(&mut s3)
    );
    for (d, b) in [d0, d1, d2, d3].iter().zip(&bodies) {
        assert!(d.failure.is_none(), "{:?}", d.failure);
        assert_eq!(&d.bytes, b);
        assert_eq!(d.chunks, 3);
    }
    assert_eq!(
        w.store.most_reading.load(Ordering::SeqCst),
        2,
        "both read workers read at once, and never more than the two configured"
    );
    assert_eq!(w.pool.stats().in_use, 0);
}

/// PRESERVE: ranges that cover whole records read exactly those records, by `Current` and by `Generation(g)`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_record_aligned_ranges_read_exactly_their_records() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 2);
    let wr = put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    for (a, b, chunks) in [(0, 10_000, 1), (10_000, 25_000, 2), (20_000, 25_000, 1)] {
        let reads = w.store.reads().len();
        for version in [
            VersionSelector::Current,
            VersionSelector::Generation(wr.generation),
        ] {
            let mut s = open(&w, &ctx, &get_req(BUCKET, b"obj", version, range(a, b)))
                .await
                .unwrap();
            let d = drain(&mut s).await;
            assert!(d.failure.is_none(), "{:?}", d.failure);
            assert_eq!(d.bytes, bytes[a as usize..b as usize]);
            assert_eq!(d.chunks, chunks);
        }
        assert_eq!(
            w.store.reads().len(),
            reads + 2 * chunks,
            "only the covered records"
        );
    }
}

// ---- DENY: ranges

/// PRESERVE (X5-c4, SEAM-04 0.12): a range covering part of a record, which X5-c3 refused (`SubRecordRange`), now reads
/// exactly its bytes from the record's covering block windows, checked against the record's block table (SEAM-05
/// OD-IO-21 (b)): aligned, unaligned, one byte, the short last block, and spanning a record boundary. DENY (unchanged):
/// a range past the end or empty is refused before any read or lease, never truncated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_partial_record_ranges_and_deny_invalid_ranges_before_any_read() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 3);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    // records [0, 10000), [10000, 20000), [20000, 25000); 4 KiB blocks, so record 0's last block is 1,808 bytes
    for (a, b, chunks) in [
        (0u64, 1u64, 1usize),
        (24_999, 25_000, 1),
        (4_096, 8_192, 1),
        (9_000, 10_000, 1),
        (5_000, 15_000, 2),
        (9_999, 10_001, 2),
        (0, 24_999, 3),
    ] {
        let mut s = open(
            &w,
            &ctx,
            &get_req(BUCKET, b"obj", VersionSelector::Current, range(a, b)),
        )
        .await
        .unwrap();
        assert_eq!(s.payload_check(), PayloadCheck::RecordCrcs);
        let d = drain(&mut s).await;
        assert!(d.failure.is_none(), "[{a}, {b}): {:?}", d.failure);
        assert_eq!(d.bytes, bytes[a as usize..b as usize], "[{a}, {b})");
        assert_eq!(d.chunks, chunks, "[{a}, {b})");
    }
    assert_eq!(w.pool.stats().in_use, 0);
    let w = world();
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let grants = w.pool.stats().grants;
    for (a, b) in [
        (0, 25_001),
        (25_000, 25_000),
        (0, 0),
        (u64::MAX - 1, u64::MAX),
    ] {
        let e = open(
            &w,
            &ctx,
            &get_req(BUCKET, b"obj", VersionSelector::Current, range(a, b)),
        )
        .await
        .unwrap_err();
        assert!(matches!(e, GetError::InvalidRange), "[{a}, {b}): {e:?}");
        assert_eq!(e.into_error().code(), dm::DM_RANGE_INVALID);
    }
    assert!(w.store.reads().is_empty(), "no record was read");
    assert_eq!(w.pool.stats().grants, grants, "no lease was granted");
}

// ---- DENY: release state (INV-IO-29, INV-IO-49)

/// DENY: every release state other than Released, and a missing release row, release nothing: no read, no lease, no
/// byte. PRESERVE: the same object, once Released, reads back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_version_that_is_not_released_releases_nothing() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 4);
    let wr = put(
        &w,
        &ctx,
        BUCKET,
        b"obj",
        &bytes,
        &Opts {
            release: None,
            ..Opts::default()
        },
    );
    let e = open(&w, &ctx, &whole(b"obj")).await.unwrap_err();
    assert!(matches!(e, GetError::NotReleased(None)), "{e:?}");
    assert_eq!(e.into_error().code(), io::IO_NOT_RELEASED);
    for code in [
        ReleaseStateCode::Pending,
        ReleaseStateCode::Denied,
        ReleaseStateCode::Indeterminate,
        ReleaseStateCode::Error,
        ReleaseStateCode::Expired,
    ] {
        release(&w, &wr, code);
        let e = open(&w, &ctx, &whole(b"obj")).await.unwrap_err();
        assert!(
            matches!(e, GetError::NotReleased(Some(s)) if s != ReleaseState::Released),
            "{code:?}: {e:?}"
        );
        assert_eq!(e.into_error().code(), io::IO_NOT_RELEASED);
    }
    assert!(
        w.store.reads().is_empty(),
        "no record read for an unreleased version"
    );
    assert_eq!(
        w.pool.stats().grants,
        0,
        "no lease for an unreleased version"
    );
    release(&w, &wr, ReleaseStateCode::Released);
    let d = drain(&mut open(&w, &ctx, &whole(b"obj")).await.unwrap()).await;
    assert!(d.failure.is_none());
    assert_eq!(d.bytes, bytes);
}

// ---- S3.5 slice 2: a derived version is read only through its lineage (SEAM-16 INV-EXT-27)

/// A well-formed DerivedArtifact `0x17` body naming `artifact`.
fn lineage_body(artifact: [u8; 16]) -> nv_stx_metadata::records::derived_artifact::DerivedArtifact {
    use nv_stx_metadata::records::derived_artifact::{
        DependencyPolicy, DerivedArtifact, SourceDependency,
    };
    DerivedArtifact {
        artifact_id: artifact.to_vec(),
        sources: vec![SourceDependency {
            bucket_id: vec![BUCKET; 16],
            key: b"src".to_vec(),
            generation: vec![0x52; 16],
        }],
        binding_id: vec![0x43; 16],
        binding_generation: 1,
        release_digest: vec![0x5E; 32],
        config_digest: vec![0; 32],
        hop_count: 1,
        policy: DependencyPolicy::Dependent.code(),
    }
}

/// DENY (condition 3): a version whose field 24 names a lineage is refused `EXT_LINEAGE_DENIED` (403) on GET, current
/// and by generation, when its DerivedArtifact 0x17 row does not clear it: no row, a row naming another artifact, and
/// (slice 3b-i) a well-formed row naming a source that does not exist; read unpinned (current), it is refused whatever
/// the row holds. Nothing is read, leased or released.
/// PRESERVE: the same bytes as an ordinary version (no field 24) read back, before and after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s35_deny_a_derived_version_is_refused_by_its_lineage_and_releases_nothing() {
    const ARTIFACT: [u8; 16] = [0x47; 16];
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 9);
    let wr = put(&w, &ctx, BUCKET, b"derived", &bytes, &Opts::default());
    let ordinary = |wr: &Written| {
        version_body(
            wr.generation,
            EntryKind::Object,
            Some(wr.root.clone()),
            bytes.len() as u64,
            Some(sha(&bytes)),
        )
    };
    let vk = ObjectVersionKey {
        bucket: bucket_id(BUCKET),
        key: ObjectKey::from_wire_bytes(b"derived").unwrap(),
        generation: wr.generation,
    };
    // PRESERVE: as an ordinary version it reads back
    let d = drain(&mut open(&w, &ctx, &whole(b"derived")).await.unwrap()).await;
    assert!(d.failure.is_none());
    assert_eq!(d.bytes, bytes);
    let (reads, grants) = (w.store.reads().len(), w.pool.stats().grants);
    // field 24 names the artifact
    let mut derived = ordinary(&wr);
    derived.lineage_ref = ARTIFACT.to_vec();
    w.meta.put(&wr.scope, &vk, &derived);
    let dak = nv_stx_metadata::authority::DerivedArtifactKey {
        bucket: bucket_id(BUCKET),
        key: ObjectKey::from_wire_bytes(b"derived").unwrap(),
        generation: wr.generation,
        artifact: nv_stx_types::id::DerivedArtifactId::from_bytes(ARTIFACT).unwrap(),
    };
    let by_generation = get_req(
        BUCKET,
        b"derived",
        VersionSelector::Generation(wr.generation),
        None,
    );
    let refused = |e: GetError, case: &str| {
        assert!(matches!(e, GetError::LineageDenied), "{case}: {e:?}");
        let e = e.into_error();
        assert_eq!(e.code(), ext::EXT_LINEAGE_DENIED, "{case}");
        // rendered 403: S3 AccessDenied (SEAM-20's one S3 renderer)
        let s3 = nv_stx_errors::map::s3::to_s3(&e, nv_stx_errors::map::s3::S3Resource::Object);
        assert_eq!((s3.code, s3.http), ("AccessDenied", 403), "{case}");
    };
    // DENY: no 0x17 row
    refused(
        open(&w, &ctx, &whole(b"derived")).await.unwrap_err(),
        "missing",
    );
    refused(
        open(&w, &ctx, &by_generation).await.unwrap_err(),
        "missing, by generation",
    );
    // DENY: a row under this artifact's key that names another artifact
    w.meta.put(&wr.scope, &dak, &lineage_body([0x48; 16]));
    refused(
        open(&w, &ctx, &whole(b"derived")).await.unwrap_err(),
        "mismatched",
    );
    refused(
        open(&w, &ctx, &by_generation).await.unwrap_err(),
        "mismatched, by generation",
    );
    // DENY: a well-formed row whose one source (BUCKET "src" at 0x52..) does not exist
    w.meta.put(&wr.scope, &dak, &lineage_body(ARTIFACT));
    refused(
        open(&w, &ctx, &whole(b"derived")).await.unwrap_err(),
        "well-formed",
    );
    refused(
        open(&w, &ctx, &by_generation).await.unwrap_err(),
        "well-formed, by generation",
    );
    assert_eq!(
        w.store.reads().len(),
        reads,
        "no record read for a derived version"
    );
    assert_eq!(
        w.pool.stats().grants,
        grants,
        "no lease for a derived version"
    );
    // PRESERVE: back to an ordinary version (field 24 absent), the same bytes read back
    w.meta.put(&wr.scope, &vk, &ordinary(&wr));
    let d = drain(&mut open(&w, &ctx, &whole(b"derived")).await.unwrap()).await;
    assert!(d.failure.is_none());
    assert_eq!(d.bytes, bytes);
}

/// S3.5 slice 3b-i: a derived version at `wr` (field 24 = `artifact`) whose 0x17 row names `sources` (exact versions).
fn derive(w: &World, wr: &Written, bytes: &[u8], artifact: [u8; 16], sources: &[&Written]) {
    use nv_stx_metadata::records::derived_artifact::SourceDependency;
    let mut v = version_body(
        wr.generation,
        EntryKind::Object,
        Some(wr.root.clone()),
        bytes.len() as u64,
        Some(sha(bytes)),
    );
    v.lineage_ref = artifact.to_vec();
    let key = ObjectKey::from_wire_bytes(&wr.key).unwrap();
    w.meta.put(
        &wr.scope,
        &ObjectVersionKey {
            bucket: bucket_id(wr.bucket),
            key: key.clone(),
            generation: wr.generation,
        },
        &v,
    );
    let mut row = lineage_body(artifact);
    row.sources = sources
        .iter()
        .map(|s| SourceDependency {
            bucket_id: bucket_id(s.bucket).as_bytes().to_vec(),
            key: s.key.clone(),
            generation: s.generation.as_bytes().to_vec(),
        })
        .collect();
    row.sources.sort_by(|a, b| {
        (&a.bucket_id, &a.key, &a.generation).cmp(&(&b.bucket_id, &b.key, &b.generation))
    });
    w.meta.put(
        &wr.scope,
        &nv_stx_metadata::authority::DerivedArtifactKey {
            bucket: bucket_id(wr.bucket),
            key,
            generation: wr.generation,
            artifact: nv_stx_types::id::DerivedArtifactId::from_bytes(artifact).unwrap(),
        },
        &row,
    );
}

/// ALLOW (slice 3b-i, SEAM-16 INV-EXT-27): a derived version read pinned to its generation, whose 0x17 row names its
/// own artifact and two sources that exist and are Released, reads back whole and by range.
/// DENY beside it: the same version read unpinned (as the key's current version) is refused, nothing read or leased.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s35_allow_a_derived_version_with_released_sources_reads_pinned() {
    const ARTIFACT: [u8; 16] = [0x49; 16];
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 11);
    let src_a = put(
        &w,
        &ctx,
        BUCKET,
        b"src/a",
        &data(3_000, 12),
        &Opts::default(),
    );
    let src_b = put(
        &w,
        &ctx,
        BUCKET,
        b"src/b",
        &data(4_000, 13),
        &Opts::default(),
    );
    let wr = put(&w, &ctx, BUCKET, b"derived", &bytes, &Opts::default());
    derive(&w, &wr, &bytes, ARTIFACT, &[&src_a, &src_b]);
    let pinned = |range| {
        get_req(
            BUCKET,
            b"derived",
            VersionSelector::Generation(wr.generation),
            range,
        )
    };
    // ALLOW: whole, by generation
    let d = drain(&mut open(&w, &ctx, &pinned(None)).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
    // ALLOW: a range, by generation
    let r = pinned(range(100, 5_100));
    let d = drain(&mut open(&w, &ctx, &r).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes[100..5_100]);
    // DENY: unpinned, the lb never reads a derived version this way
    let (reads, grants) = (w.store.reads().len(), w.pool.stats().grants);
    let e = open(&w, &ctx, &whole(b"derived")).await.unwrap_err();
    assert!(matches!(e, GetError::LineageDenied), "unpinned: {e:?}");
    assert_eq!(w.store.reads().len(), reads, "no record read when unpinned");
    assert_eq!(w.pool.stats().grants, grants, "no lease when unpinned");
}

/// DENY (slice 3b-i, SEAM-16 INV-EXT-28; SEAM-03 owner's condition 2(ii)): a derived version of namespace A whose row
/// names a source that exists, Released, only in namespace B (the same bucket id, key and generation bytes) is refused
/// `EXT_LINEAGE_DENIED`: the GET's snapshot is A's, so B's source is the missing source it reads as; nothing is read or
/// leased. PRESERVE: the same source written in A, the derived version reads back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s35_deny_a_derived_version_whose_source_is_in_another_namespace() {
    const ARTIFACT: [u8; 16] = [0x4C; 16];
    let w = world();
    let a = context(NS_A, BUCKET);
    let b = context(NS_B, BUCKET);
    let bytes = data(25_000, 16);
    let src_bytes = data(3_000, 17);
    let foreign = put(&w, &b, BUCKET, b"src/x", &src_bytes, &Opts::default());
    let wr = put(&w, &a, BUCKET, b"derived", &bytes, &Opts::default());
    derive(&w, &wr, &bytes, ARTIFACT, &[&foreign]);
    let pinned = get_req(
        BUCKET,
        b"derived",
        VersionSelector::Generation(wr.generation),
        None,
    );
    let (reads, grants) = (w.store.reads().len(), w.pool.stats().grants);
    let e = open(&w, &a, &pinned).await.unwrap_err();
    assert!(
        matches!(e, GetError::LineageDenied),
        "foreign source: {e:?}"
    );
    assert_eq!(e.into_error().code(), ext::EXT_LINEAGE_DENIED);
    assert_eq!(w.store.reads().len(), reads, "no record read when refused");
    assert_eq!(w.pool.stats().grants, grants, "no lease when refused");
    // PRESERVE: a source of A's own
    let own = put(&w, &a, BUCKET, b"src/x", &src_bytes, &Opts::default());
    derive(&w, &wr, &bytes, ARTIFACT, &[&own]);
    let d = drain(&mut open(&w, &a, &pinned).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
}

/// DENY (slice 3b-i, SEAM-05 INV-IO-49 through SEAM-16 INV-EXT-27): a derived version whose source is not Released
/// (each non-Released state, and no release row), or whose source is itself derived, is refused `EXT_LINEAGE_DENIED`
/// by generation; nothing is read or leased.
/// PRESERVE: the source Released again, the derived version reads back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s35_deny_a_derived_version_whose_source_is_not_released() {
    const ARTIFACT: [u8; 16] = [0x4A; 16];
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 14);
    let src_bytes = data(3_000, 15);
    let src = put(&w, &ctx, BUCKET, b"src/a", &src_bytes, &Opts::default());
    let wr = put(&w, &ctx, BUCKET, b"derived", &bytes, &Opts::default());
    derive(&w, &wr, &bytes, ARTIFACT, &[&src]);
    let pinned = get_req(
        BUCKET,
        b"derived",
        VersionSelector::Generation(wr.generation),
        None,
    );
    let (reads, grants) = (w.store.reads().len(), w.pool.stats().grants);
    let refused = |e: GetError, case: &str| {
        assert!(matches!(e, GetError::LineageDenied), "{case}: {e:?}");
        assert_eq!(e.into_error().code(), ext::EXT_LINEAGE_DENIED, "{case}");
    };
    for code in [
        ReleaseStateCode::Pending,
        ReleaseStateCode::Denied,
        ReleaseStateCode::Indeterminate,
        ReleaseStateCode::Error,
        ReleaseStateCode::Expired,
    ] {
        release(&w, &src, code);
        refused(
            open(&w, &ctx, &pinned).await.unwrap_err(),
            &format!("source {code:?}"),
        );
    }
    // DENY: the source has no release row at all
    w.meta.remove::<VersionReleaseRow>(
        &src.scope,
        &VersionReleaseRowKey {
            bucket: bucket_id(src.bucket),
            key: ObjectKey::from_wire_bytes(&src.key).unwrap(),
            generation: src.generation,
        },
    );
    refused(
        open(&w, &ctx, &pinned).await.unwrap_err(),
        "source with no release row",
    );
    // DENY: the source Released but itself derived (no transitive guard: fail closed)
    release(&w, &src, ReleaseStateCode::Released);
    derive(&w, &src, &src_bytes, [0x4B; 16], &[&wr]);
    refused(
        open(&w, &ctx, &pinned).await.unwrap_err(),
        "source itself derived",
    );
    assert_eq!(w.store.reads().len(), reads, "no record read when refused");
    assert_eq!(w.pool.stats().grants, grants, "no lease when refused");
    // PRESERVE: an ordinary, Released source again, the derived version reads back
    w.meta.put(
        &src.scope,
        &ObjectVersionKey {
            bucket: bucket_id(src.bucket),
            key: ObjectKey::from_wire_bytes(&src.key).unwrap(),
            generation: src.generation,
        },
        &version_body(
            src.generation,
            EntryKind::Object,
            Some(src.root.clone()),
            src_bytes.len() as u64,
            Some(sha(&src_bytes)),
        ),
    );
    let d = drain(&mut open(&w, &ctx, &pinned).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
}

// ---- DENY: concealment (INV-ERR-06)

/// DENY: an absent key, a current delete marker and a delete marker by generation are one concealed not-found.
/// PRESERVE: an object beside them reads back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_absent_and_delete_marker_are_one_concealed_answer() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(10, 5);
    put(&w, &ctx, BUCKET, b"live", &bytes, &Opts::default());
    let scope = md_scope(&ctx);
    let dm_gen = InternalGenerationId::from_bytes(fresh()).unwrap();
    let key = ObjectKey::from_wire_bytes(b"gone").unwrap();
    w.meta.put(
        &scope,
        &ObjectVersionKey {
            bucket: bucket_id(BUCKET),
            key: key.clone(),
            generation: dm_gen,
        },
        &version_body(dm_gen, EntryKind::DeleteMarker, None, 0, None),
    );
    w.meta.put(
        &scope,
        &ObjectHeadKey {
            bucket: bucket_id(BUCKET),
            key,
        },
        &head_body(dm_gen, EntryKind::DeleteMarker, None, 0),
    );
    for req in [
        whole(b"absent"),
        whole(b"gone"),
        get_req(BUCKET, b"gone", VersionSelector::Generation(dm_gen), None),
    ] {
        let e = open(&w, &ctx, &req).await.unwrap_err();
        assert!(matches!(e, GetError::NotFound), "{e:?}");
        assert_eq!(e.into_error().code(), io::IO_NOT_FOUND);
    }
    let d = drain(&mut open(&w, &ctx, &whole(b"live")).await.unwrap()).await;
    assert_eq!(d.bytes, bytes);
}

/// DENY: a request naming another bucket of the same namespace (which holds an object at the key) is the concealed
/// not-found, below the precondition's `debug_assert!`, with nothing read. PRESERVE: the context's own bucket reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_foreign_bucket_even_when_it_holds_the_key() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let other = context(NS_A, OTHER_BUCKET);
    put(
        &w,
        &other,
        OTHER_BUCKET,
        b"k",
        &data(100, 6),
        &Opts::default(),
    );
    let own = data(100, 7);
    put(&w, &ctx, BUCKET, b"k", &own, &Opts::default());
    // the whole object and a sub-record range (X5-c4's block-window path) are refused alike (security L1 on #620)
    for r in [None, range(10, 20)] {
        let e = w
            .engine
            .get_admitted(
                Arc::clone(&ctx),
                &get_req(OTHER_BUCKET, b"k", VersionSelector::Current, r),
                store_scope(&ctx),
                exec(),
                WholeDigest::Verify,
            )
            .await
            .unwrap_err();
        assert!(matches!(e, GetError::NotFound), "{r:?}: {e:?}");
    }
    assert!(w.store.reads().is_empty());
    let d = drain(&mut open(&w, &ctx, &whole(b"k")).await.unwrap()).await;
    assert_eq!(d.bytes, own);
    let d = get_range(&w, &ctx, b"k", 10, 20).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, own[10..20]);
}

/// The precondition: in a debug build, `get` asserts the caller admitted the context for the request's bucket.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "GetEngine::get precondition")]
fn the_get_precondition_is_debug_asserted() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let w = world();
        let ctx = context(NS_A, BUCKET);
        let _ = open(
            &w,
            &ctx,
            &get_req(OTHER_BUCKET, b"k", VersionSelector::Current, None),
        )
        .await;
    });
}

// ---- DENY: integrity; the expected values come only from the directory (SEAM-09 rule (b), nv-stx8's c1 conditions)

/// PRESERVE half of nv-stx8 condition (i): the expected facts and CRC of a record are the directory entry's, whatever
/// the request says: the same for a whole GET, a ranged GET by generation, and another request ID.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_the_expected_check_is_the_directory_entrys_whatever_the_request() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 8);
    let wr = put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let other_request = context_req(NS_A, Some(BUCKET), 99);
    let s1 = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let s2 = open(
        &w,
        &ctx,
        &get_req(
            BUCKET,
            b"obj",
            VersionSelector::Generation(wr.generation),
            range(10_000, 20_000),
        ),
    )
    .await
    .unwrap();
    let s3 = open(&w, &other_request, &whole(b"obj")).await.unwrap();
    let want_crc = crc32c(&bytes[10_000..20_000]);
    for e in [
        &s1.windows[1].expected,
        &s2.windows[0].expected,
        &s3.windows[1].expected,
    ] {
        assert_eq!(e.facts().record_id, wr.records[1]);
        assert_eq!(e.facts().security_domain, SECURITY_DOMAIN);
        assert_eq!(e.facts().stored_length, 10_000);
        assert_eq!(e.facts().repr, RecordRepr::NONE);
        assert_eq!(e.payload_crc32c(), want_crc);
    }
    assert_eq!(s1.windows[1].expected, s2.windows[0].expected);
    assert_eq!(s1.windows[1].expected, s3.windows[1].expected);
}

/// DENY half of nv-stx8 condition (i): a flipped stored byte (whose own CRC a bytes-derived check would match) is
/// refused with the integrity error; the records before it arrive, nothing of it or after it does. Found after the
/// first byte, it ends the stream as `Terminated` with the integrity failure as its cause (the IO-REG rule). PRESERVE:
/// the unflipped object reads back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_flipped_stored_byte_refuses_with_the_integrity_error() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 9);
    let wr = put(
        &w,
        &ctx,
        BUCKET,
        b"obj",
        &bytes,
        &Opts {
            digest: Some(None),
            ..Opts::default()
        },
    );
    let d = drain(&mut open(&w, &ctx, &whole(b"obj")).await.unwrap()).await;
    assert!(d.failure.is_none());
    assert_eq!(d.bytes, bytes);
    w.store.flip(&wr.records[1], 4_321);
    let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(
        matches!(
            integrity(&d.failure),
            Some(Integrity::Record(VerifyError::Crc { block: None, .. }))
        ),
        "{:?}",
        d.failure
    );
    assert_eq!(
        d.bytes,
        bytes[..10_000],
        "only the record before the bad one"
    );
    assert_eq!(d.chunks, 1);
    assert!(terminated(&d.failure), "{:?}", d.failure);
    assert_eq!(s.emitted(), 10_000);
    assert_eq!(
        d.failure.unwrap().into_error().code(),
        io::IO_STREAM_TERMINATED
    );
    // the same flip in the first record is found before any byte: the integrity error itself
    w.store.flip(&wr.records[1], 4_321);
    w.store.flip(&wr.records[0], 7);
    let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(
        matches!(
            d.failure,
            Some(GetError::Integrity(Integrity::Record(
                VerifyError::Crc { .. }
            )))
        ),
        "{:?}",
        d.failure
    );
    assert_eq!(s.emitted(), 0);
    assert_eq!(
        d.failure.unwrap().into_error().code(),
        io::IO_INTEGRITY_FAILURE
    );
}

/// DENY (the X5-c read-stage panic hang, end to end; SEAM-05 INV-IO-39, SEAM-20 INV-ERR-15): a store read that panics
/// kills a read-stage worker. The GET whose record it was ends with the contained-panic error, `ERR_PANIC_CONTAINED`
/// (SEAM-20 INV-ERR-32; `Terminated` with that cause once its first byte left), with a strict prefix of its bytes,
/// never complete and never a hang. PRESERVE: a
/// concurrent GET of another object on the same engine reads back byte-exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_store_read_that_panics_ends_its_get_and_spares_the_other() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let hit = data(30_000, 3);
    let other = data(20_000, 4);
    let wr = put(&w, &ctx, BUCKET, b"hit", &hit, &Opts::default());
    put(&w, &ctx, BUCKET, b"other", &other, &Opts::default());
    w.store.panic_on(&wr.records[1]);
    let mut sa = open(&w, &ctx, &whole(b"hit")).await.unwrap();
    let mut sb = open(&w, &ctx, &whole(b"other")).await.unwrap();
    let (da, db) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(drain(&mut sa), drain(&mut sb))
    })
    .await
    .expect("a GET waited for a record whose read panicked (the hang)");
    assert!(
        matches!(
            da.failure.as_ref().map(GetError::cause),
            Some(GetError::PanicContained)
        ),
        "{:?}",
        da.failure
    );
    assert!(
        da.bytes.len() < hit.len() && hit.starts_with(&da.bytes),
        "a strict prefix, never the complete object"
    );
    let code = da.failure.unwrap().into_error().code();
    if da.bytes.is_empty() {
        assert_eq!(code, err::ERR_PANIC_CONTAINED);
    } else {
        assert_eq!(code, io::IO_STREAM_TERMINATED);
    }
    assert!(db.failure.is_none(), "{:?}", db.failure);
    assert_eq!(db.bytes, other);
}

/// DENY (the c1 "c3 duty"): a directory CRC changed under the GET refuses with the integrity error before any byte.
/// PRESERVE: the true CRC reads back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_directory_crc_changed_under_the_get() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 10);
    let wr = put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let key = wr.dir(wr.records[0]);
    let mut entry = directory_entry(wr.records[0], &bytes[..RECORD], NS_A, COMPRESSION_NONE);
    entry.payload_crc32c ^= 1;
    w.meta.put(&wr.scope, &key, &entry);
    let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(
        matches!(
            d.failure,
            Some(GetError::Integrity(Integrity::Record(
                VerifyError::Crc { .. }
            )))
        ),
        "{:?}",
        d.failure
    );
    assert!(d.bytes.is_empty());
    assert_eq!(s.emitted(), 0);
    assert_eq!(
        d.failure.unwrap().into_error().code(),
        io::IO_INTEGRITY_FAILURE
    );
    entry.payload_crc32c ^= 1;
    w.meta.put(&wr.scope, &key, &entry);
    let d = drain(&mut open(&w, &ctx, &whole(b"obj")).await.unwrap()).await;
    assert_eq!(d.bytes, bytes);
}

/// The sealed whole read (SEAM-04 §3.17): the store makes no data pass and returns every block's table CRC, so the
/// sealed verifier's per-block pass is the one pass over the bytes, and the table's combined CRC-32C is checked against
/// the directory's payload_crc32c (a consistency check derived from that table; SEAM-09 INV-TR-45 (a) unchanged).
/// - PRESERVE: the object reads back byte-exact.
/// - DENY, localized: a flipped byte in the first, the middle and the short last block of the first record is refused
///   before any byte, naming exactly that block.
/// - DENY: a record whose table is self-consistent but whose directory payload_crc32c differs (a swapped record) is
///   refused as a whole-payload CRC mismatch before any byte, whatever its blocks say.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sealed_whole_read_is_one_pass_and_refuses_flips_and_a_swapped_crc() {
    let w = world();
    w.store.sealed.store(true, Ordering::Relaxed);
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 12);
    let wr = put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let d = drain(&mut open(&w, &ctx, &whole(b"obj")).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
    // 10,000-byte records of 4 KiB blocks: blocks 0 and 1 whole, block 2 short (1,808 bytes)
    for (at, block) in [(7usize, 0usize), (4096 + 5, 1), (9_999, 2)] {
        w.store.flip(&wr.records[0], at);
        let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
        let d = drain(&mut s).await;
        assert!(
            matches!(
                d.failure,
                Some(GetError::Integrity(Integrity::Record(VerifyError::Crc {
                    block: Some(b),
                    ..
                }))) if b == block
            ),
            "flip at {at}: {:?}",
            d.failure
        );
        assert_eq!(s.emitted(), 0);
        w.store.flip(&wr.records[0], at);
    }
    let key = wr.dir(wr.records[0]);
    let mut entry = directory_entry(wr.records[0], &bytes[..RECORD], NS_A, COMPRESSION_NONE);
    entry.payload_crc32c ^= 1;
    w.meta.put(&wr.scope, &key, &entry);
    let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(
        matches!(
            d.failure,
            Some(GetError::Integrity(Integrity::Record(VerifyError::Crc {
                block: None,
                ..
            })))
        ),
        "{:?}",
        d.failure
    );
    assert_eq!(s.emitted(), 0);
    assert_eq!(
        d.failure.unwrap().into_error().code(),
        io::IO_INTEGRITY_FAILURE
    );
    entry.payload_crc32c ^= 1;
    w.meta.put(&wr.scope, &key, &entry);
    let d = drain(&mut open(&w, &ctx, &whole(b"obj")).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
}

/// DENY: a store header naming another record than the directory entry is refused by the verifier's
/// header-versus-directory check (the facts are the directory's, never the header's). PRESERVE: agreeing headers read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_store_header_that_disagrees_with_the_directory() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 11);
    let wr = put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let d = drain(&mut open(&w, &ctx, &whole(b"obj")).await.unwrap()).await;
    assert_eq!(d.bytes, bytes);
    w.store
        .recs
        .lock()
        .unwrap()
        .get_mut(&wr.records[0])
        .unwrap()
        .header
        .record_id = fresh();
    let d = drain(&mut open(&w, &ctx, &whole(b"obj")).await.unwrap()).await;
    assert!(
        matches!(
            integrity(&d.failure),
            Some(Integrity::Record(VerifyError::HeaderMismatch))
        ),
        "{:?}",
        d.failure
    );
    assert!(d.bytes.is_empty());
}

/// DENY: a root page whose SHA-256 is not the version's `root_digest` is refused before any read; a missing root page
/// and a missing directory entry too. PRESERVE: the intact object reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_manifest_or_directory_the_version_does_not_name() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 12);
    let wr = put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let d = drain(&mut open(&w, &ctx, &whole(b"obj")).await.unwrap()).await;
    assert_eq!(d.bytes, bytes);
    let reads = w.store.reads().len();
    let okey = ObjectKey::from_wire_bytes(b"obj").unwrap();
    let mut bad = wr.root.clone();
    bad.root_digest[0] ^= 1;
    let vkey = ObjectVersionKey {
        bucket: bucket_id(BUCKET),
        key: okey,
        generation: wr.generation,
    };
    w.meta.put(
        &wr.scope,
        &vkey,
        &version_body(wr.generation, EntryKind::Object, Some(bad), 25_000, None),
    );
    let e = open(&w, &ctx, &whole(b"obj")).await.unwrap_err();
    assert!(
        matches!(e, GetError::Integrity(Integrity::ManifestDigest)),
        "{e:?}"
    );
    assert_eq!(e.into_error().code(), io::IO_INTEGRITY_FAILURE);
    w.meta.put(
        &wr.scope,
        &vkey,
        &version_body(
            wr.generation,
            EntryKind::Object,
            Some(wr.root.clone()),
            25_000,
            None,
        ),
    );
    w.meta
        .remove::<RecordDirectoryEntry>(&wr.scope, &wr.dir(wr.records[2]));
    let e = open(&w, &ctx, &whole(b"obj")).await.unwrap_err();
    assert!(
        matches!(e, GetError::Integrity(Integrity::DirectoryMissing)),
        "{e:?}"
    );
    w.meta.remove::<ManifestPageBody>(
        &wr.scope,
        &wr.page(wr.root.manifest_id.clone().try_into().unwrap(), 0),
    );
    let e = open(&w, &ctx, &whole(b"obj")).await.unwrap_err();
    assert!(
        matches!(e, GetError::Integrity(Integrity::ManifestMissing)),
        "{e:?}"
    );
    assert_eq!(
        w.store.reads().len(),
        reads,
        "nothing read for a refused plan"
    );
}

/// DENY: a one-page (level-0) root whose version claims more pages is damage (`ManifestMismatch`, since the interior
/// descent), and a non-none representation is unsupported, both before any read. PRESERVE: a one-page all-none object
/// (above).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_staged_manifest_and_a_transformed_record() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    put(
        &w,
        &ctx,
        BUCKET,
        b"staged",
        &data(100, 13),
        &Opts {
            page_count: 2,
            ..Opts::default()
        },
    );
    put(
        &w,
        &ctx,
        BUCKET,
        b"lz4",
        &data(100, 14),
        &Opts {
            compression: COMPRESSION_LZ4,
            ..Opts::default()
        },
    );
    let e = open(&w, &ctx, &whole(b"staged")).await.unwrap_err();
    assert_eq!(
        integrity(&Some(e)),
        Some(Integrity::ManifestMismatch),
        "a level-0 root with page_count 2"
    );
    let e = open(&w, &ctx, &whole(b"lz4")).await.unwrap_err();
    assert!(
        matches!(e, GetError::Unsupported(Unsupported::Representation)),
        "{e:?}"
    );
    assert!(w.store.reads().is_empty());
}

/// DENY (plan M1; nv-stx's option (b), SEAM-04 0.12 §3.17): a record longer than the pool's slot is refused before any
/// read or lease, never truncated, for every GET kind with one code: the whole object, a record-aligned range covering
/// exactly such a record, a one-byte range and a range spanning two such records. A directory entry whose length
/// disagrees with the leaf is refused by the cross-check. PRESERVE: a record of exactly one slot reads back whole, and
/// a one-byte range of it is served from its covering block window only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_record_longer_than_the_slot() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let fits = data(SLOT as usize, 15);
    put(
        &w,
        &ctx,
        BUCKET,
        b"fits",
        &fits,
        &Opts {
            record: SLOT as usize,
            ..Opts::default()
        },
    );
    let d = drain(&mut open(&w, &ctx, &whole(b"fits")).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, fits);
    // PRESERVE (X5-c4): a sub-record range of a record that fits is served from its covering block window only
    let copied = w.store.copied();
    let d = drain(
        &mut open(
            &w,
            &ctx,
            &get_req(BUCKET, b"fits", VersionSelector::Current, range(5, 6)),
        )
        .await
        .unwrap(),
    )
    .await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, fits[5..6]);
    assert_eq!(w.store.copied() - copied, 4096, "one 4 KiB block window");
    let reads = w.store.reads().len();
    let grants = w.pool.stats().grants;
    // two records of one byte more than a slot each
    let rec = SLOT + 1;
    let big = data(2 * rec as usize, 15);
    put(
        &w,
        &ctx,
        BUCKET,
        b"big",
        &big,
        &Opts {
            record: rec as usize,
            ..Opts::default()
        },
    );
    // DENY, every GET kind with the one code (nv-stx ruling, option (b); SEAM-04 0.12 §3.17): the whole object, a
    // record-aligned range covering exactly the second record, a one-byte range and a range spanning both records
    for req in [
        whole(b"big"),
        get_req(
            BUCKET,
            b"big",
            VersionSelector::Current,
            range(rec, 2 * rec),
        ),
        get_req(BUCKET, b"big", VersionSelector::Current, range(5, 6)),
        get_req(
            BUCKET,
            b"big",
            VersionSelector::Current,
            range(rec - 1, rec + 1),
        ),
    ] {
        let e = open(&w, &ctx, &req).await.unwrap_err();
        assert!(
            matches!(e, GetError::Unsupported(Unsupported::RecordLargerThanSlot)),
            "{:?}: {e:?}",
            req.range
        );
        assert_eq!(e.into_error().code(), err::ERR_UNSUPPORTED);
    }
    // the leaf says 1,000 bytes and the directory more: the cross-check refuses
    let small = data(1_000, 16);
    let wr = put(&w, &ctx, BUCKET, b"lies", &small, &Opts::default());
    let mut entry = directory_entry(wr.records[0], &small, NS_A, COMPRESSION_NONE);
    entry.stored_length = 1_001;
    entry.logical_length = 1_001;
    w.meta.put(&wr.scope, &wr.dir(wr.records[0]), &entry);
    let e = open(&w, &ctx, &whole(b"lies")).await.unwrap_err();
    assert!(
        matches!(e, GetError::Integrity(Integrity::DirectoryMismatch)),
        "{e:?}"
    );
    assert_eq!(
        w.store.reads().len(),
        reads,
        "nothing read for a refused plan"
    );
    assert_eq!(w.pool.stats().grants, grants, "no lease for a refused plan");
}

// ---- X5-c4: block-level sub-record ranges (SEAM-04 0.12 §3.17 step 4; SEAM-05 OD-IO-21 (b))

const MIB: u64 = 1 << 20;
/// A record 1,000 bytes short of 4 MiB: 1,024 blocks of 4 KiB, the last one short (3,096 bytes).
const BIG: usize = 4 * MIB as usize - 1_000;

/// A world whose 4 MiB slots hold a `BIG` record, so the GET windows sub-record ranges at 1 MiB (`MAX_READ_WINDOW`).
fn big_world() -> (World, Arc<RequestContext>, Vec<u8>, Written) {
    let w = world_sized(4, 4 * MIB, 4);
    let ctx = context(NS_A, BUCKET);
    let bytes = data(BIG, 21);
    let wr = put(
        &w,
        &ctx,
        BUCKET,
        b"big",
        &bytes,
        &Opts {
            record: BIG,
            ..Opts::default()
        },
    );
    (w, ctx, bytes, wr)
}

async fn get_range(w: &World, ctx: &Arc<RequestContext>, key: &[u8], a: u64, b: u64) -> Drained {
    let mut s = open(
        w,
        ctx,
        &get_req(BUCKET, key, VersionSelector::Current, range(a, b)),
    )
    .await
    .unwrap();
    drain(&mut s).await
}

/// S6.9: a whole GET of a record longer than the read window (`BIG`, at the full 1 MiB `MAX_READ_WINDOW`) reads it in
/// four read-window pieces, each verified as a range piece.
/// - PRESERVE: the object reads back byte-exact, in four pieces, each byte read once.
/// - DENY, per piece (SEAM-04 INV-PF-13): a flipped byte in piece 0 is refused before any byte; one in piece 2 is
///   refused before any byte of piece 2 leaves (at most pieces 0 and 1 were released, and they are the object's).
/// - DENY: a directory payload_crc32c that differs from the record's self-consistent table (a swapped record) is the
///   whole read's refusal, a whole-payload CRC mismatch, and the record's last piece is never released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whole_records_longer_than_the_read_window_read_in_verified_pieces() {
    let (w, ctx, bytes, wr) = big_world();
    let copied = w.store.copied();
    let d = drain(&mut open(&w, &ctx, &whole(b"big")).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
    assert_eq!(d.chunks, 4, "four 1 MiB pieces");
    assert_eq!(w.store.copied() - copied, BIG as u64, "each byte read once");
    assert_eq!(w.pool.stats().in_use, 0);
    for (at, piece) in [(7usize, 0u64), (2 * MIB as usize + 5, 2)] {
        w.store.flip(&wr.records[0], at);
        let mut s = open(&w, &ctx, &whole(b"big")).await.unwrap();
        let d = drain(&mut s).await;
        assert!(
            matches!(
                integrity(&d.failure),
                Some(Integrity::Record(VerifyError::Crc { block: Some(_), .. }))
            ),
            "flip at {at}: {:?}",
            d.failure
        );
        let out = s.emitted();
        assert!(out <= piece * MIB, "flip at {at}: {out} bytes out");
        assert_eq!(d.bytes, bytes[..d.bytes.len()]);
        w.store.flip(&wr.records[0], at);
    }
    let key = wr.dir(wr.records[0]);
    let mut entry = directory_entry(wr.records[0], &bytes, NS_A, COMPRESSION_NONE);
    entry.payload_crc32c ^= 1;
    w.meta.put(&wr.scope, &key, &entry);
    let mut s = open(&w, &ctx, &whole(b"big")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(
        matches!(
            integrity(&d.failure),
            Some(Integrity::Record(VerifyError::Crc { block: None, .. }))
        ),
        "{:?}",
        d.failure
    );
    let out = s.emitted();
    assert!(out <= 3 * MIB, "last piece withheld: {out} out");
    assert_eq!(d.bytes, bytes[..d.bytes.len()]);
    entry.payload_crc32c ^= 1;
    w.meta.put(&wr.scope, &key, &entry);
    let d = drain(&mut open(&w, &ctx, &whole(b"big")).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
    assert_eq!(w.pool.stats().in_use, 0);
}

/// S4.12 (#2211 review M1; SEAM-05 INV-IO-12, SEAM-07 INV-S3-19): a whole record's pieces each count once toward its
/// whole check.
/// - DENY: the record's last piece fails the whole check (a self-consistent table that disagrees with the directory),
///   which is recoverable, so an erasure-coded window rebuilds it and records the same piece again: that second record
///   is the whole check's refusal (`Some(None)`), never `None` (`left` wrapping past 0 skipped the check, and the GET
///   ended OK with mixed bytes).
/// - ALLOW: a piece that failed its own check before it was recorded (the legitimate degraded read) is recorded once by
///   its rebuild and completes the record with the right combined CRC.
#[test]
fn a_whole_records_piece_counts_once_and_a_second_record_fails_closed() {
    const P: u64 = 1 << 20;
    let pieces: Vec<Vec<u8>> = (0..4u8)
        .map(|i| vec![i.wrapping_mul(37).wrapping_add(1); P as usize])
        .collect();
    let crcs: Vec<u32> = pieces.iter().map(|p| crc32c(p)).collect();
    let whole = crcs[1..]
        .iter()
        .fold(crcs[0], |acc, &c| crc32c_combine(acc, c, P));
    // DENY: pieces 0-2 from disk, piece 3 completes with a CRC that does not match, then its rebuild records it again
    let w = WholePieces::new(vec![P; 4]);
    for (i, &c) in crcs.iter().enumerate().take(3) {
        assert_eq!(w.record(i, c), None, "piece {i} does not complete the set");
    }
    let wrong = crcs[3] ^ 1;
    assert!(
        matches!(w.record(3, wrong), Some(Some(c)) if c != whole),
        "the bad last piece completes, mismatching"
    );
    assert_eq!(
        w.record(3, crcs[3]),
        Some(None),
        "a second record of piece 3 is refused, never skipped"
    );
    assert_eq!(
        w.record(0, crcs[0]),
        Some(None),
        "so is a second record of any other piece"
    );
    // ALLOW: piece 2 failed its own check unrecorded; its rebuild records it once, last, and the record completes
    let w = WholePieces::new(vec![P; 4]);
    for i in [0usize, 1, 3] {
        assert_eq!(w.record(i, crcs[i]), None, "piece {i}");
    }
    assert_eq!(
        w.record(2, crcs[2]),
        Some(Some(whole)),
        "the rebuilt piece completes the whole check"
    );
}

/// The sender's windows of one session (storage `serve.rs`): each window's wire CRC as the session derives it from the
/// table CRCs, checked against the CRC-32C of its bytes, which is the receiver's check. DENY: one changed byte in a
/// window fails that check against the derived CRC. Returns (derived, computed from the bytes).
async fn wire_windows(s: &mut GetSession, window: usize) -> (usize, usize) {
    let (mut derived, mut computed) = (0, 0);
    while let Some(item) = s.next().await {
        let lease = item.unwrap();
        for (i, chunk) in lease.view().chunks(window).enumerate() {
            let Some(crc) = s.wire_crc32c(i * window, chunk.len()) else {
                computed += 1;
                continue;
            };
            derived += 1;
            assert_eq!(crc, nv_stx_format::crc32c::crc32c(chunk), "window {i}");
            let mut changed = chunk.to_vec();
            changed[chunk.len() / 2] ^= 0x10;
            assert_ne!(
                nv_stx_format::crc32c::crc32c(&changed),
                crc,
                "window {i}: a changed byte fails the receiver's check"
            );
        }
    }
    (derived, computed)
}

/// S6.9 PRESERVE: the wire CRC a session derives from the record's table CRCs is the CRC-32C of exactly the window's
/// bytes, for every 61,440-byte window of a whole 4 MiB record read in 1 MiB pieces (17 windows and one of 4,096 bytes
/// each, all on the block grid) and for a range ending in the record's short last block; a window off the block grid,
/// or ending inside a block, gets none and the sender computes it. DENY: a byte changed after verification fails the
/// receiver's window check against the derived CRC (`wire_windows`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_wire_crc_from_the_table_is_the_windows_crc_and_a_changed_byte_fails_it() {
    let (w, ctx, _bytes, _wr) = big_world();
    let mut s = open(&w, &ctx, &whole(b"big")).await.unwrap();
    assert_eq!(wire_windows(&mut s, 61_440).await, (4 * 18, 0));
    // an unaligned window size: only each piece's first window starts on the grid, and none ends on it
    let mut s = open(&w, &ctx, &whole(b"big")).await.unwrap();
    let (derived, computed) = wire_windows(&mut s, 61_441).await;
    assert_eq!(derived, 0);
    assert!(computed > 0);
    assert_eq!(w.pool.stats().in_use, 0);
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 4);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    // records [0, 10000), [10000, 20000), [20000, 25000); 4 KiB blocks, record 0's last block is 1,808 bytes
    for (a, b, want) in [
        (4_096u64, 10_000u64, (1usize, 0usize)),
        (5_000, 9_000, (0, 1)),
        (10_000, 15_000, (0, 1)),
    ] {
        let mut s = open(
            &w,
            &ctx,
            &get_req(BUCKET, b"obj", VersionSelector::Current, range(a, b)),
        )
        .await
        .unwrap();
        assert_eq!(wire_windows(&mut s, 61_440).await, want, "[{a}, {b})");
    }
    assert_eq!(w.pool.stats().in_use, 0);
}

/// PRESERVE: a one-byte range inside a 4 MiB raw record reads only its covering 4 KiB block window: the store double
/// copies one block out, not the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_a_one_byte_range_reads_only_its_covering_window() {
    let (w, ctx, bytes, wr) = big_world();
    let copied = w.store.copied();
    let d = get_range(&w, &ctx, b"big", 2_500_000, 2_500_001).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes[2_500_000..2_500_001]);
    assert_eq!(d.chunks, 1);
    assert_eq!(w.store.copied() - copied, 4096, "one block, not the record");
    assert_eq!(w.store.reads(), vec![wr.records[0]]);
    assert_eq!(w.pool.stats().in_use, 0);
}

/// PRESERVE: a range longer than the read window inside one record is read as several windows, each at most
/// `MAX_READ_WINDOW`, and the exact requested bytes come back narrowed, for aligned, unaligned and last-short-block
/// ranges.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_sub_record_ranges_come_back_exact_from_their_windows() {
    let (w, ctx, bytes, _) = big_world();
    let big = BIG as u64;
    for (a, b, chunks, window_bytes) in [
        // unaligned, across three read windows: [0, 1 MiB) + [1 MiB, 2 MiB) + [2 MiB, 3,002,368)
        (100u64, 3_000_000u64, 3usize, 3_002_368u64),
        // block-aligned
        (8_192, 16_384, 1, 8_192),
        // unaligned inside one block
        (4_097, 4_100, 1, 4_096),
        // the record's short last block
        (big - 10, big, 1, 3_096),
        // to the record's end from an unaligned start, across the last window boundary
        (3 * MIB - 1, big, 2, big - (3 * MIB - 4_096)),
    ] {
        let copied = w.store.copied();
        let d = get_range(&w, &ctx, b"big", a, b).await;
        assert!(d.failure.is_none(), "[{a}, {b}): {:?}", d.failure);
        assert_eq!(d.bytes, bytes[a as usize..b as usize], "[{a}, {b})");
        assert_eq!(d.chunks, chunks, "[{a}, {b})");
        assert_eq!(
            w.store.copied() - copied,
            window_bytes,
            "only the covering windows: [{a}, {b})"
        );
    }
    assert_eq!(w.pool.stats().in_use, 0);
}

/// DENY: a flipped byte in the covering block refuses the range with the integrity error, before any byte; the double's
/// table is the put-time one, so the flipped bytes no longer match it. PRESERVE: a flipped byte in another block of the
/// same record does not fail a range whose window misses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_flipped_byte_in_the_covering_block_and_preserve_another_block() {
    let (w, ctx, bytes, wr) = big_world();
    w.store.flip(&wr.records[0], 2_500_000);
    let mut s = open(
        &w,
        &ctx,
        &get_req(
            BUCKET,
            b"big",
            VersionSelector::Current,
            range(2_499_999, 2_500_001),
        ),
    )
    .await
    .unwrap();
    let d = drain(&mut s).await;
    assert!(
        matches!(
            d.failure,
            Some(GetError::Integrity(Integrity::Record(VerifyError::Crc {
                block: Some(0),
                ..
            })))
        ),
        "{:?}",
        d.failure
    );
    assert!(d.bytes.is_empty());
    assert_eq!(s.emitted(), 0);
    assert_eq!(
        d.failure.unwrap().into_error().code(),
        io::IO_INTEGRITY_FAILURE
    );
    for (a, b) in [(100u64, 200u64), (2_500_000 - 4_096 * 2, 2_500_000 - 4_096)] {
        let d = get_range(&w, &ctx, b"big", a, b).await;
        assert!(d.failure.is_none(), "[{a}, {b}): {:?}", d.failure);
        assert_eq!(d.bytes, bytes[a as usize..b as usize]);
    }
    assert_eq!(w.pool.stats().in_use, 0);
}

/// DENY (asked for by nv-stx8, SEAM-09 owner, 4 November 2026): a store that returns a window shifted by one block,
/// with that window's own correct table CRCs, would pass the record verifier alone (it checks CRC against bytes and
/// length against `first_block`). The GET's covering-window check refuses it with the integrity error before
/// `into_verified` runs (the failure is `WindowMismatch`, never a verifier `Record` error), whether the shifted block
/// holds other bytes or the very same bytes. PRESERVE: the unshifted window serves the exact bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_shifted_window_that_verifies_is_refused() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let distinct = data(SLOT as usize, 22);
    let same: Vec<u8> = data(4096, 23).repeat(SLOT as usize / 4096);
    let opts = Opts {
        record: SLOT as usize,
        ..Opts::default()
    };
    put(&w, &ctx, BUCKET, b"distinct", &distinct, &opts);
    put(&w, &ctx, BUCKET, b"same", &same, &opts);
    for (key, bytes) in [(&b"distinct"[..], &distinct), (&b"same"[..], &same)] {
        for (shift, a, b) in [
            (1i64, 100u64, 200u64),
            (-1, 4_196, 4_296),
            (1, 4_095, 4_097),
        ] {
            w.store.shift(shift);
            let mut s = open(
                &w,
                &ctx,
                &get_req(BUCKET, key, VersionSelector::Current, range(a, b)),
            )
            .await
            .unwrap();
            let d = drain(&mut s).await;
            let what = format!("{} shift {shift} [{a}, {b})", String::from_utf8_lossy(key));
            assert!(
                matches!(
                    d.failure,
                    Some(GetError::Integrity(Integrity::WindowMismatch))
                ),
                "{what}: {:?}",
                d.failure
            );
            assert!(d.bytes.is_empty(), "{what}");
            assert_eq!(s.emitted(), 0, "{what}");
            assert_eq!(
                d.failure.unwrap().into_error().code(),
                io::IO_INTEGRITY_FAILURE,
                "{what}"
            );
            // PRESERVE: the same request, unshifted
            w.store.shift(0);
            let d = get_range(&w, &ctx, key, a, b).await;
            assert!(d.failure.is_none(), "{what}: {:?}", d.failure);
            assert_eq!(d.bytes, bytes[a as usize..b as usize], "{what}");
        }
    }
    assert_eq!(w.pool.stats().in_use, 0);
}

/// DENY (nv-stx8's advisory on #620): a store that reports the correct covering window as `verified` but returns the
/// bytes, `first_block` and table CRCs of the window one block away. The record verifier accepts it (its CRCs match its
/// bytes and its length matches `first_block`), and so would the narrow (it uses `verified`), so only the GET's
/// covering-window check (`first_block × cbs == verified.start`) stops it: the failure is `WindowMismatch`, nothing is
/// emitted. Unlike `deny_a_shifted_window_that_verifies_is_refused` (where `verified` moves too, so the narrow also
/// fails), skipping the window check here serves the wrong bytes, so the mutant that skips it is caught by this test
/// alone. PRESERVE: the honest store serves the exact bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_window_whose_blocks_disagree_with_its_verified_extent_is_refused() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let distinct = data(SLOT as usize, 24);
    let same: Vec<u8> = data(4096, 25).repeat(SLOT as usize / 4096);
    let opts = Opts {
        record: SLOT as usize,
        ..Opts::default()
    };
    put(&w, &ctx, BUCKET, b"distinct", &distinct, &opts);
    put(&w, &ctx, BUCKET, b"same", &same, &opts);
    for (key, bytes) in [(&b"distinct"[..], &distinct), (&b"same"[..], &same)] {
        // the windows [0, 4096), [4096, 8192) and [0, 8192) taken from one block later or earlier, inside the record
        for (lie, a, b) in [
            (1i64, 100u64, 200u64),
            (-1, 4_196, 4_296),
            (1, 4_095, 4_097),
        ] {
            w.store.lie(lie);
            let mut s = open(
                &w,
                &ctx,
                &get_req(BUCKET, key, VersionSelector::Current, range(a, b)),
            )
            .await
            .unwrap();
            let d = drain(&mut s).await;
            let what = format!("{} lie {lie} [{a}, {b})", String::from_utf8_lossy(key));
            assert!(
                matches!(
                    d.failure,
                    Some(GetError::Integrity(Integrity::WindowMismatch))
                ),
                "{what}: {:?}",
                d.failure
            );
            assert!(d.bytes.is_empty(), "{what}");
            assert_eq!(s.emitted(), 0, "{what}");
            assert_eq!(
                d.failure.unwrap().into_error().code(),
                io::IO_INTEGRITY_FAILURE,
                "{what}"
            );
            // PRESERVE: the same request against the honest store
            w.store.lie(0);
            let d = get_range(&w, &ctx, key, a, b).await;
            assert!(d.failure.is_none(), "{what}: {:?}", d.failure);
            assert_eq!(d.bytes, bytes[a as usize..b as usize], "{what}");
        }
    }
    assert_eq!(w.pool.stats().in_use, 0);
}

/// DENY (SEAM-04 0.12 §3.17, the odd-block-size note): a CRC-valid record whose `check_block_size` is not a power of
/// two (700 KiB here) can have a covering window longer than the GET's 1 MiB read window; the store refuses it
/// (`PF_LENGTH_OVERFLOW`) and the GET fails closed with the typed `BlockWindow` (`ERR_UNSUPPORTED`), never a raw PF
/// code and never a truncated or substituted read. PRESERVE: a range of the same record whose window fits reads exactly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_an_odd_block_window_beyond_the_read_window_fails_closed() {
    let w = world_sized(4, 4 * MIB, 4);
    let ctx = context(NS_A, BUCKET);
    let bytes = data(BIG, 25);
    put(
        &w,
        &ctx,
        BUCKET,
        b"odd",
        &bytes,
        &Opts {
            record: BIG,
            block: 700 * 1024,
            ..Opts::default()
        },
    );
    // [1 MiB, 2 MiB) covers 700 KiB blocks 1 and 2: the window [700 KiB, 2,100 KiB) is longer than 1 MiB
    let mut s = open(
        &w,
        &ctx,
        &get_req(
            BUCKET,
            b"odd",
            VersionSelector::Current,
            range(MIB, 2 * MIB),
        ),
    )
    .await
    .unwrap();
    let d = drain(&mut s).await;
    assert!(
        matches!(
            d.failure,
            Some(GetError::Unsupported(Unsupported::BlockWindow))
        ),
        "{:?}",
        d.failure
    );
    assert!(d.bytes.is_empty());
    assert_eq!(d.failure.unwrap().into_error().code(), err::ERR_UNSUPPORTED);
    let d = get_range(&w, &ctx, b"odd", MIB - 1, MIB).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes[MIB as usize - 1..MIB as usize]);
    assert_eq!(w.pool.stats().in_use, 0);
}

/// DENY: a sub-record range of a transformed (non-raw) record is still refused before any read (OD-IO-21:
/// compressed and encrypted records are verified whole, and only all-none is served here). PRESERVE: the same range of
/// a raw record reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_partial_range_of_a_transformed_record_before_any_read() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(5_000, 24);
    put(
        &w,
        &ctx,
        BUCKET,
        b"lz4",
        &bytes,
        &Opts {
            compression: COMPRESSION_LZ4,
            ..Opts::default()
        },
    );
    put(&w, &ctx, BUCKET, b"raw", &bytes, &Opts::default());
    let e = open(
        &w,
        &ctx,
        &get_req(BUCKET, b"lz4", VersionSelector::Current, range(5, 6)),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(e, GetError::Unsupported(Unsupported::Representation)),
        "{e:?}"
    );
    assert!(w.store.reads().is_empty());
    let d = get_range(&w, &ctx, b"raw", 5, 6).await;
    assert_eq!(d.bytes, bytes[5..6]);
}

// ---- payload digest (SEAM-03 R19; withheld last chunk)

/// DENY: a whole-object GET of a version whose `payload_sha256` differs withholds the last chunk and ends with the
/// integrity error; a range equal to the whole object counts as whole. PRESERVE: a ranged GET of the same version is
/// not digest-checked and reads back; the true digest verifies (first test).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_payload_digest_mismatch_withholds_the_last_chunk() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 16);
    let mut wrong = sha(&bytes);
    wrong[31] ^= 1;
    put(
        &w,
        &ctx,
        BUCKET,
        b"obj",
        &bytes,
        &Opts {
            digest: Some(Some(wrong)),
            ..Opts::default()
        },
    );
    for r in [None, range(0, 25_000)] {
        let mut s = open(
            &w,
            &ctx,
            &get_req(BUCKET, b"obj", VersionSelector::Current, r),
        )
        .await
        .unwrap();
        let d = drain(&mut s).await;
        assert!(
            matches!(integrity(&d.failure), Some(Integrity::PayloadDigest)),
            "{:?}",
            d.failure
        );
        // found after the first byte: the stream is terminated, the digest mismatch is its cause
        assert!(terminated(&d.failure), "{:?}", d.failure);
        assert_eq!(d.chunks, 2, "the last chunk is withheld");
        assert_eq!(d.bytes, bytes[..20_000]);
        assert_ne!(s.payload_check(), PayloadCheck::DigestVerified);
        assert_eq!(
            d.failure.unwrap().into_error().code(),
            io::IO_STREAM_TERMINATED
        );
    }
    // a one-record object: the withheld chunk is the first, so the mismatch is the integrity error itself
    let small = data(500, 18);
    let mut wrong_small = sha(&small);
    wrong_small[0] ^= 1;
    put(
        &w,
        &ctx,
        BUCKET,
        b"one",
        &small,
        &Opts {
            digest: Some(Some(wrong_small)),
            ..Opts::default()
        },
    );
    let mut s = open(&w, &ctx, &whole(b"one")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(
        matches!(
            d.failure,
            Some(GetError::Integrity(Integrity::PayloadDigest))
        ),
        "{:?}",
        d.failure
    );
    assert_eq!(d.chunks, 0);
    assert_eq!(
        d.failure.unwrap().into_error().code(),
        io::IO_INTEGRITY_FAILURE
    );
    let mut s = open(
        &w,
        &ctx,
        &get_req(
            BUCKET,
            b"obj",
            VersionSelector::Current,
            range(10_000, 25_000),
        ),
    )
    .await
    .unwrap();
    assert_eq!(s.payload_check(), PayloadCheck::RecordCrcs);
    let d = drain(&mut s).await;
    assert!(d.failure.is_none());
    assert_eq!(d.bytes, bytes[10_000..]);
    assert_eq!(
        s.payload_check(),
        PayloadCheck::RecordCrcs,
        "a range never reports digest-verified"
    );
}

/// The namespace profile's whole-object digest switch (owner nv-stx's ruling (b), 7 November 2026). ON (the default,
/// `WholeDigest::Verify`): a version whose `payload_sha256` differs withholds the last chunk and ends with the
/// integrity error. OFF (`WholeDigest::Skip`): only the digest is skipped: every byte arrives, the session reports
/// `DigestSkipped` (never verified), and a flipped stored byte is still refused by its record's CRC-32C before it is
/// sent. A ranged GET is not affected by the switch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_whole_digest_switch_on_withholds_the_last_chunk_and_off_skips_only_the_digest() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 21);
    let mut wrong = sha(&bytes);
    wrong[7] ^= 1;
    let wr = put(
        &w,
        &ctx,
        BUCKET,
        b"obj",
        &bytes,
        &Opts {
            digest: Some(Some(wrong)),
            ..Opts::default()
        },
    );
    let with = |rule: WholeDigest, req: GetRequest| {
        let (w, ctx) = (&w, &ctx);
        async move {
            w.engine
                .get_with(Arc::clone(ctx), &req, store_scope(ctx), exec(), rule)
                .await
        }
    };
    // ON: verified, the last chunk withheld
    let mut s = with(WholeDigest::Verify, whole(b"obj")).await.unwrap();
    assert_eq!(s.payload_check(), PayloadCheck::DigestPending);
    let d = drain(&mut s).await;
    assert!(
        matches!(integrity(&d.failure), Some(Integrity::PayloadDigest)),
        "{:?}",
        d.failure
    );
    assert_eq!(d.chunks, 2, "ON: the last chunk is withheld");
    assert_eq!(d.bytes, bytes[..20_000]);
    // OFF: the digest is not checked, every byte arrives, and the session says so
    let mut s = with(WholeDigest::Skip, whole(b"obj")).await.unwrap();
    assert_eq!(s.payload_check(), PayloadCheck::DigestSkipped);
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
    assert_eq!(s.payload_check(), PayloadCheck::DigestSkipped);
    // OFF on a range: as ON, record CRCs only
    let s = with(
        WholeDigest::Skip,
        get_req(
            BUCKET,
            b"obj",
            VersionSelector::Current,
            range(10_000, 25_000),
        ),
    )
    .await
    .unwrap();
    assert_eq!(s.payload_check(), PayloadCheck::RecordCrcs);
    // OFF still verifies every record: a flipped stored byte is refused before any of its bytes are sent
    w.store.flip(&wr.records[1], 4_321);
    let mut s = with(WholeDigest::Skip, whole(b"obj")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(
        matches!(
            integrity(&d.failure),
            Some(Integrity::Record(VerifyError::Crc { block: None, .. }))
        ),
        "{:?}",
        d.failure
    );
    assert_eq!(
        d.bytes,
        bytes[..10_000],
        "OFF: only the record before the bad one"
    );
}

/// An absent `payload_sha256` means no digest check, and the session never reports digest-verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_absent_digest_is_never_reported_verified() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 17);
    put(
        &w,
        &ctx,
        BUCKET,
        b"obj",
        &bytes,
        &Opts {
            digest: Some(None),
            ..Opts::default()
        },
    );
    let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    assert_eq!(s.payload_check(), PayloadCheck::RecordCrcs);
    let d = drain(&mut s).await;
    assert_eq!(d.bytes, bytes);
    assert_eq!(s.payload_check(), PayloadCheck::RecordCrcs);
}

/// Plan L2: a zero-length object is an empty stream with no lease and no read; its digest is the empty input's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_zero_length_object_is_an_empty_stream() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    put(&w, &ctx, BUCKET, b"empty", &[], &Opts::default());
    let mut s = open(&w, &ctx, &whole(b"empty")).await.unwrap();
    assert_eq!(s.payload_check(), PayloadCheck::DigestVerified);
    assert!(s.next().await.is_none());
    put(
        &w,
        &ctx,
        BUCKET,
        b"empty-bad",
        &[],
        &Opts {
            digest: Some(Some([9; 32])),
            ..Opts::default()
        },
    );
    let e = open(&w, &ctx, &whole(b"empty-bad")).await.unwrap_err();
    assert!(
        matches!(e, GetError::Integrity(Integrity::PayloadDigest)),
        "{e:?}"
    );
    let e = open(
        &w,
        &ctx,
        &get_req(BUCKET, b"empty", VersionSelector::Current, range(0, 0)),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, GetError::InvalidRange), "{e:?}");
    assert!(w.store.reads().is_empty());
    assert_eq!(w.pool.stats().grants, 0);
}

// ---- namespace isolation (both halves; shared ReadPath and HostPool)

/// Two namespaces hold the same bucket ID and key with different bytes. Interleaved on one engine (one read path, one
/// pool), each GET reads only its own bytes, and every lease's owner scope is its own request's namespace. A manifest
/// in namespace B naming a record of namespace A finds no directory entry under B's scope, and that record ID never
/// reaches `read_record`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn namespace_isolation_on_a_shared_read_path_and_pool() {
    let w = world();
    let a = context(NS_A, BUCKET);
    let b = context(NS_B, BUCKET);
    let bytes_a = data(25_000, 20);
    let bytes_b = data(25_000, 21);
    let wa = put(&w, &a, BUCKET, b"same", &bytes_a, &Opts::default());
    put(&w, &b, BUCKET, b"same", &bytes_b, &Opts::default());
    for _ in 0..3 {
        let mut sa = open(&w, &a, &whole(b"same")).await.unwrap();
        let mut sb = open(&w, &b, &whole(b"same")).await.unwrap();
        let (mut got_a, mut got_b) = (Vec::new(), Vec::new());
        let (mut done_a, mut done_b) = (false, false);
        while !(done_a && done_b) {
            for (s, got, done, own) in [
                (&mut sa, &mut got_a, &mut done_a, a.scope().namespace),
                (&mut sb, &mut got_b, &mut done_b, b.scope().namespace),
            ] {
                if *done {
                    continue;
                }
                match s.next().await {
                    Some(Ok(v)) => {
                        assert_eq!(
                            v.buf().scope().namespace,
                            own,
                            "a lease of another namespace"
                        );
                        assert_eq!(v.buf().scope().tenant, a.scope().tenant);
                        got.extend_from_slice(v.view());
                    }
                    Some(Err(e)) => panic!("{e:?}"),
                    None => *done = true,
                }
            }
        }
        assert_eq!(got_a, bytes_a);
        assert_eq!(got_b, bytes_b);
    }
    // concealment (the #601 review rule): a key and a version that exist only in A, asked for under B, are refused
    // exactly as B's own misses are: the same variant, the same code and the same message
    put(&w, &a, BUCKET, b"only-a", &data(100, 22), &Opts::default());
    let refusal = |e: GetError| {
        assert!(matches!(e, GetError::NotFound), "{e:?}");
        let e = e.into_error();
        (e.code(), e.kind(), e.message(), e.to_string())
    };
    let foreign_key = refusal(open(&w, &b, &whole(b"only-a")).await.unwrap_err());
    let own_miss = refusal(open(&w, &b, &whole(b"never-written")).await.unwrap_err());
    let foreign_version = refusal(
        open(
            &w,
            &b,
            &get_req(
                BUCKET,
                b"same",
                VersionSelector::Generation(wa.generation),
                None,
            ),
        )
        .await
        .unwrap_err(),
    );
    let own_version_miss = refusal(
        open(
            &w,
            &b,
            &get_req(
                BUCKET,
                b"same",
                VersionSelector::Generation(InternalGenerationId::from_bytes(fresh()).unwrap()),
                None,
            ),
        )
        .await
        .unwrap_err(),
    );
    assert_eq!(foreign_key, own_miss);
    assert_eq!(foreign_version, own_version_miss);
    assert_eq!(foreign_key, foreign_version);
    assert_eq!(foreign_key.0, io::IO_NOT_FOUND);
    // B's manifest names A's record 0: B's directory has no such entry, and the store is never asked for it
    let scope_b = md_scope(&b);
    let s = b.scope();
    let foreign = LeafEntry {
        logical_offset: 0,
        logical_length: 10_000,
        record_id: wa.records[0],
        record_logical_offset: 0,
        record_logical_length: 10_000,
        record_kind: LEAF_RECORD_KIND_DATA,
    };
    let manifest = fresh();
    let page = encode_manifest_page(
        &ManifestPageV1 {
            page_level: 0,
            root: true,
            assembly: false,
            manifest_id: manifest,
            page_number: 0,
            logical_start: 0,
            logical_end: 10_000,
            object_logical_length: 10_000,
            tenant_id: *s.tenant.as_bytes(),
            namespace_id: *s.namespace.as_bytes(),
            entries: Entries::Leaf(vec![foreign]),
            auth_tag: None,
        },
        AuthTagPolicy::Absent,
    )
    .unwrap();
    let root = ManifestRootRef {
        manifest_id: manifest.to_vec(),
        page_count: 1,
        root_digest: sha(&page).to_vec(),
        page_format_version: 1,
    };
    // D37 K2: in the planted object's own group, where B's GET of it reads the page
    w.meta.put(
        &scope_b,
        &page_key(BUCKET, b"planted", manifest, 0),
        &ManifestPageBody::new(page).unwrap(),
    );
    let generation = InternalGenerationId::from_bytes(fresh()).unwrap();
    let okey = ObjectKey::from_wire_bytes(b"planted").unwrap();
    w.meta.put(
        &scope_b,
        &ObjectVersionKey {
            bucket: bucket_id(BUCKET),
            key: okey.clone(),
            generation,
        },
        &version_body(
            generation,
            EntryKind::Object,
            Some(root.clone()),
            10_000,
            None,
        ),
    );
    w.meta.put(
        &scope_b,
        &ObjectHeadKey {
            bucket: bucket_id(BUCKET),
            key: okey,
        },
        &head_body(generation, EntryKind::Object, Some(root), 10_000),
    );
    let planted = Written {
        generation,
        records: vec![],
        scope: scope_b,
        root: ManifestRootRef::default(),
        key: b"planted".to_vec(),
        bucket: BUCKET,
    };
    release(&w, &planted, ReleaseStateCode::Released);
    let before = w.store.reads().len();
    let e = open(&w, &b, &whole(b"planted")).await.unwrap_err();
    assert!(
        matches!(e, GetError::Integrity(Integrity::DirectoryMissing)),
        "{e:?}"
    );
    assert_eq!(
        w.store.reads().len(),
        before,
        "a foreign record ID never reaches read_record"
    );
}

// ---- the independent SHA-256 oracle

/// The tests' SHA-256 and the product's wrapper both match FIPS 180-2's known answers, so the digests the tests record
/// (manifest `root_digest`, `payload_sha256`) come from a checked oracle, not from the code under test.
#[test]
fn the_sha256_oracles_match_known_answers() {
    assert_eq!(sha(b""), hex32(SHA256_EMPTY));
    assert_eq!(sha(b"abc"), hex32(SHA256_ABC));
    assert_eq!(sha256(b""), hex32(SHA256_EMPTY));
    assert_eq!(sha256(b"abc"), hex32(SHA256_ABC));
}

// ---- admission and binding at the GET level

/// DENY: a context minted with no bucket is the concealed not-found, identical to an absent key (variant, code, kind,
/// message), with nothing read and no lease. PRESERVE: the same request under the context with the bucket reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_context_without_a_bucket_is_the_concealed_not_found() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 31);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let refusal = |e: GetError| {
        assert!(matches!(e, GetError::NotFound), "{e:?}");
        let e = e.into_error();
        (e.code(), e.kind(), e.message(), e.to_string())
    };
    let no_bucket = context_req(NS_A, None, 15);
    // below `get`'s debug_assert (which a bucketless context trips in a debug build)
    let e = w
        .engine
        .get_admitted(
            Arc::clone(&no_bucket),
            &whole(b"obj"),
            store_scope(&no_bucket),
            exec(),
            WholeDigest::Verify,
        )
        .await
        .unwrap_err();
    let without_bucket = refusal(e);
    let absent = refusal(open(&w, &ctx, &whole(b"absent")).await.unwrap_err());
    assert_eq!(without_bucket, absent);
    assert_eq!(without_bucket.0, io::IO_NOT_FOUND);
    assert!(w.store.reads().is_empty());
    assert_eq!(w.pool.stats().grants, 0);
    let d = drain(&mut open(&w, &ctx, &whole(b"obj")).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
}

/// DENY (security MED-1): a `StoreScope` of another namespace, and one that does not grant READ, are refused at the
/// `bind_store_scope` call site with nothing read and no lease. PRESERVE: the request's own READ scope reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_store_scope_not_bound_to_the_request() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let other = context(NS_B, BUCKET);
    let bytes = data(25_000, 32);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    // the whole object and a sub-record range (X5-c4's block-window path) are refused alike (security L1 on #620)
    let ranged = get_req(
        BUCKET,
        b"obj",
        VersionSelector::Current,
        range(5_000, 5_010),
    );
    for req in [whole(b"obj"), ranged.clone()] {
        let foreign = w
            .engine
            .get(Arc::clone(&ctx), &req, store_scope(&other), exec())
            .await
            .unwrap_err();
        assert!(
            matches!(&foreign, GetError::Scope(e) if e.code() == err::ERR_INTERNAL),
            "{foreign:?}"
        );
        let mut write_only = store_scope(&ctx);
        write_only.ops = StoreOps::WRITE;
        write_only.writer_epoch = Some(1);
        let e = w
            .engine
            .get(Arc::clone(&ctx), &req, write_only, exec())
            .await
            .unwrap_err();
        assert!(
            matches!(&e, GetError::Scope(e) if e.code() == pf::PF_OWNERSHIP_MISMATCH),
            "{e:?}"
        );
        assert_eq!(foreign.into_error().code(), err::ERR_INTERNAL);
    }
    assert!(w.store.reads().is_empty());
    assert_eq!(w.pool.stats().grants, 0);
    let d = drain(&mut open(&w, &ctx, &whole(b"obj")).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
    let d = drain(&mut open(&w, &ctx, &ranged).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes[5_000..5_010]);
}

// ---- exhaustion fails at once, never waits (plan M2, the owner's ruling)

/// Collects a session's items while holding every lease, so no slot comes back during the stream.
async fn hold_all(s: &mut GetSession) -> (Vec<VerifiedLease>, Option<GetError>) {
    let mut held = Vec::new();
    while let Some(item) = s.next().await {
        match item {
            Ok(v) => held.push(v),
            Err(e) => return (held, Some(e)),
        }
    }
    (held, None)
}

/// Waits until the read path is quiet: all `streams` read-stream slots open again (probe GETs of `key`, which submit
/// nothing), so no window of an earlier stream is still in flight, since a stream's slot is freed only once every
/// window it submitted has drained; then every pool slot is back. A window queued behind its stream's refusal still
/// reaches the read stage, takes a pool slot there and is discarded only at the emitter (R7), so a pool that reads
/// `in_use` 0 is not yet quiet.
async fn quiesce(w: &World, ctx: &Arc<RequestContext>, key: &[u8], streams: usize) {
    loop {
        let mut probes = Vec::with_capacity(streams);
        for _ in 0..streams {
            match open(w, ctx, &whole(key)).await {
                Ok(s) => probes.push(s),
                Err(GetError::Backpressure) => break,
                Err(e) => panic!("a probe GET failed: {e:?}"),
            }
        }
        if probes.len() == streams {
            break;
        }
        drop(probes);
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    while w.pool.stats().in_use > 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// DENY: a GET whose pool runs out of slots mid-stream ends at once with `Backpressure` (as `Terminated` after the
/// first byte; `ERR_RESERVE_EXHAUSTED` before it), never waiting for a slot; bounded by a timeout. PRESERVE: once the
/// held leases are released, the same GET reads back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_pool_exhaustion_fails_at_once_and_never_waits() {
    let w = world_with(2, 4);
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 33);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let bound = Duration::from_secs(10);
    // mid-stream: two slots, three records, every lease held by the consumer
    let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let (held, failure) = tokio::time::timeout(bound, hold_all(&mut s))
        .await
        .expect("a pool refusal never waits");
    assert!(
        (1..=2).contains(&held.len()),
        "the leases granted before the pool ran out: {}",
        held.len()
    );
    let e = failure.expect("the stream ends with the refusal");
    assert!(
        matches!(&e, GetError::Terminated { cause } if matches!(**cause, GetError::Backpressure)),
        "{e:?}"
    );
    assert_eq!(e.into_error().code(), io::IO_STREAM_TERMINATED);
    // every slot comes back once the session and its leases are gone (bounded)
    drop(s);
    drop(held);
    tokio::time::timeout(bound, quiesce(&w, &ctx, b"obj", 4))
        .await
        .expect("every slot is released");
    // before the first byte: another GET holds both slots
    let mut first = open(
        &w,
        &ctx,
        &get_req(BUCKET, b"obj", VersionSelector::Current, range(0, 20_000)),
    )
    .await
    .unwrap();
    let (also_held, f) = tokio::time::timeout(bound, hold_all(&mut first))
        .await
        .unwrap();
    assert!(f.is_none(), "{f:?}");
    assert_eq!(also_held.len(), 2);
    let mut second = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let (none, f) = tokio::time::timeout(bound, hold_all(&mut second))
        .await
        .unwrap();
    assert!(none.is_empty());
    let e = f.expect("refused");
    assert!(matches!(e, GetError::Backpressure), "{e:?}");
    assert_eq!(e.into_error().code(), err::ERR_RESERVE_EXHAUSTED);
    // PRESERVE: the slots come back, and the GET reads. `second`'s other window may still be queued behind its refusal
    // and take a slot once `also_held` is gone, so the GET opens only once the read path is quiet (bounded)
    drop(also_held);
    drop(second);
    drop(first);
    tokio::time::timeout(bound, quiesce(&w, &ctx, b"obj", 4))
        .await
        .expect("every slot is released");
    let d = tokio::time::timeout(bound, async {
        drain(&mut open(&w, &ctx, &whole(b"obj")).await.unwrap()).await
    })
    .await
    .unwrap();
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
}

/// DENY (D36): a GET refused for want of a pool slot leaves no window behind that takes one later. Another GET holds
/// both slots; the refused GET had submitted two windows. Once the holder lets go, no grant follows, so the pool is free
/// at once and stays free. PRESERVE: the next GET reads at once. (Before, the refused GET's queued window could still
/// reach the read stage, take a slot and be discarded at the emitter: train-20261107T082323Z.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_refused_gets_queued_window_never_takes_a_slot() {
    let w = world_with(2, 4);
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 35);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let bound = Duration::from_secs(10);
    let mut holder = open(
        &w,
        &ctx,
        &get_req(BUCKET, b"obj", VersionSelector::Current, range(0, 20_000)),
    )
    .await
    .unwrap();
    let (held, f) = tokio::time::timeout(bound, hold_all(&mut holder))
        .await
        .unwrap();
    assert!(f.is_none(), "{f:?}");
    assert_eq!(held.len(), 2);
    let mut refused = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let (none, f) = tokio::time::timeout(bound, hold_all(&mut refused))
        .await
        .unwrap();
    assert!(none.is_empty());
    assert!(matches!(f, Some(GetError::Backpressure)), "{f:?}");
    let before = w.pool.stats();
    let grants = before.grants;
    let m0 = (
        w.engine.meters().read.snapshot().ops,
        w.engine.meters().emit.snapshot().ops,
    );
    drop(held);
    assert_eq!(w.pool.stats().in_use, 0, "the pool is free at once");
    // the refused GET's second window, if it was still queued, reaches the read stage well within this
    tokio::time::sleep(Duration::from_millis(50)).await;
    let st = w.pool.stats();
    let m1 = (
        w.engine.meters().read.snapshot().ops,
        w.engine.meters().emit.snapshot().ops,
    );
    assert_eq!(
        st.grants, grants,
        "a dead GET's window took a slot: before {before:?} after {st:?} read/emit ops {m0:?} -> {m1:?}"
    );
    assert_eq!(st.in_use, 0);
    let d = tokio::time::timeout(bound, async {
        drain(&mut open(&w, &ctx, &whole(b"obj")).await.unwrap()).await
    })
    .await
    .unwrap();
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
    drop(refused);
    drop(holder);
}

/// DENY: with every read-path stream slot in use, a new GET is refused at once with `Backpressure` before any read.
/// PRESERVE: once the open session ends, the GET reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_get_beyond_the_stream_slots() {
    let w = world_with(8, 1);
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 34);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let busy = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let e = open(&w, &ctx, &whole(b"obj")).await.unwrap_err();
    assert!(matches!(e, GetError::Backpressure), "{e:?}");
    assert_eq!(e.into_error().code(), err::ERR_RESERVE_EXHAUSTED);
    drop(busy);
    let d = tokio::time::timeout(Duration::from_secs(10), async {
        drain(&mut open(&w, &ctx, &whole(b"obj")).await.unwrap()).await
    })
    .await
    .unwrap();
    assert_eq!(d.bytes, bytes);
}

// ---- the snapshot's deadline (SEAM-03 0.24 §3.7b: the hold bound, rechecked on every read)

/// DENY: a GET whose context is past its deadline is refused when the snapshot opens, and a GET whose snapshot passes
/// its deadline between two reads is refused by the next read, each with `MD_DEADLINE` as is (before any byte), with
/// nothing read from the store and no lease. PRESERVE: the same object within the deadline reads back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_snapshot_past_its_deadline_reads_nothing() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 30);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &Opts::default());
    let within = context_within(NS_A, Some(BUCKET), 12, Duration::from_secs(5));
    let d = drain(&mut open(&w, &within, &whole(b"obj")).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
    let reads = w.store.reads().len();
    let grants = w.pool.stats().grants;
    // past the deadline before the snapshot opens
    let expired = context_within(NS_A, Some(BUCKET), 13, Duration::from_millis(20));
    tokio::time::sleep(Duration::from_millis(40)).await;
    let e = open(&w, &expired, &whole(b"obj")).await.unwrap_err();
    assert!(
        matches!(&e, GetError::Snapshot(m) if m.code() == md_codes::MD_DEADLINE),
        "{e:?}"
    );
    assert_eq!(e.into_error().code(), md_codes::MD_DEADLINE);
    // past the deadline after the head and the version were read: the release-row read refuses
    let mid = context_within(NS_A, Some(BUCKET), 14, Duration::from_millis(150));
    w.meta.stall_after(2, Duration::from_millis(250));
    let e = open(&w, &mid, &whole(b"obj")).await.unwrap_err();
    assert!(
        matches!(&e, GetError::Snapshot(m) if m.code() == md_codes::MD_DEADLINE),
        "{e:?}"
    );
    assert_eq!(e.into_error().code(), md_codes::MD_DEADLINE);
    assert_eq!(
        w.store.reads().len(),
        reads,
        "nothing read past the deadline"
    );
    assert_eq!(w.pool.stats().grants, grants, "no lease past the deadline");
}

// ---- the boundary mapping (one function; SEAM-05 §6 codes as IO-REG #601 and SEAM-05 0.5 registered them)

#[test]
fn every_typed_failure_maps_to_a_registered_code() {
    // a terminated stream keeps what failed as its cause
    let t = GetError::Terminated {
        cause: Box::new(GetError::Integrity(Integrity::ManifestDigest)),
    };
    assert!(matches!(
        t.cause(),
        GetError::Integrity(Integrity::ManifestDigest)
    ));
    let cases = [
        (GetError::NotFound, io::IO_NOT_FOUND),
        (
            GetError::NotReleased(Some(ReleaseState::Pending)),
            io::IO_NOT_RELEASED,
        ),
        (GetError::NotReleased(None), io::IO_NOT_RELEASED),
        (GetError::InvalidRange, dm::DM_RANGE_INVALID),
        (
            GetError::Unsupported(Unsupported::SubRecordRange),
            err::ERR_UNSUPPORTED,
        ),
        // X5-c4: a covering window the GET's read window cannot hold (an odd check_block_size) is unsupported, never a
        // raw PF code to the client; a store window that is not the covering window is an integrity failure
        (
            GetError::Unsupported(Unsupported::BlockWindow),
            err::ERR_UNSUPPORTED,
        ),
        (
            GetError::Unsupported(Unsupported::RecordLargerThanSlot),
            err::ERR_UNSUPPORTED,
        ),
        (
            GetError::Integrity(Integrity::WindowMismatch),
            io::IO_INTEGRITY_FAILURE,
        ),
        (
            GetError::Integrity(Integrity::PayloadDigest),
            io::IO_INTEGRITY_FAILURE,
        ),
        (GetError::Backpressure, err::ERR_RESERVE_EXHAUSTED),
        (
            GetError::Store(NvStxError::builder(pf::PF_IO).build()),
            pf::PF_IO,
        ),
        (GetError::Internal, err::ERR_INTERNAL),
        (GetError::PanicContained, err::ERR_PANIC_CONTAINED),
        (
            GetError::Terminated {
                cause: Box::new(GetError::PanicContained),
            },
            io::IO_STREAM_TERMINATED,
        ),
        (
            GetError::Terminated {
                cause: Box::new(GetError::Integrity(Integrity::PayloadDigest)),
            },
            io::IO_STREAM_TERMINATED,
        ),
        // a snapshot bound before the first byte keeps its registered MD code; after it, the stream is terminated
        (
            md(NvStxError::builder(md_codes::MD_DEADLINE).build()),
            md_codes::MD_DEADLINE,
        ),
        (
            md(NvStxError::builder(md_codes::MD_SNAPSHOT_TOO_OLD).build()),
            md_codes::MD_SNAPSHOT_TOO_OLD,
        ),
        (
            GetError::Terminated {
                cause: Box::new(md(NvStxError::builder(md_codes::MD_DEADLINE).build())),
            },
            io::IO_STREAM_TERMINATED,
        ),
    ];
    for code in [md_codes::MD_DEADLINE, md_codes::MD_SNAPSHOT_TOO_OLD] {
        let t = GetError::Terminated {
            cause: Box::new(md(NvStxError::builder(code).build())),
        };
        assert!(
            matches!(t.cause(), GetError::Snapshot(e) if e.code() == code),
            "{t:?}"
        );
    }
    for (e, code) in cases {
        assert_eq!(e.into_error().code(), code);
    }
    for code in [
        io::IO_NOT_FOUND,
        io::IO_NOT_RELEASED,
        dm::DM_RANGE_INVALID,
        err::ERR_UNSUPPORTED,
        io::IO_INTEGRITY_FAILURE,
        err::ERR_RESERVE_EXHAUSTED,
        err::ERR_INTERNAL,
        io::IO_STREAM_TERMINATED,
    ] {
        assert!(
            nv_stx_errors::registry::lookup(code).is_some(),
            "{code:?} is registered"
        );
    }
}

// ---- PILOT multipart S2: assembly (multipart) versions

/// PRESERVE (SEAM-05 INV-IO-24, INV-IO-28): an assembly version reads back whole and by ranges that cross part
/// boundaries, exactly, from one snapshot (the part pages included) and one pinned generation; with no
/// `payload_sha256` only the record CRCs are checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_an_assembly_reads_whole_and_across_parts() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let parts = vec![data(25_000, 21), data(12_000, 22), data(7_000, 23)];
    let all: Vec<u8> = parts.concat();
    let (wr, _) = put_assembly(&w, &ctx, b"mpu", &parts);
    let before = w.meta.opens();
    let mut s = open(&w, &ctx, &whole(b"mpu")).await.unwrap();
    assert_eq!(
        w.meta.opens(),
        before + 1,
        "one snapshot per GET, the part pages included"
    );
    assert_eq!(s.meta().generation, wr.generation);
    assert_eq!(s.meta().logical_length, 44_000);
    assert_eq!(s.payload_check(), PayloadCheck::RecordCrcs);
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, all);
    assert_eq!(d.chunks, 3 + 2 + 1, "every record of every part, in order");
    assert!(d.namespaces.iter().all(|n| *n == ctx.scope().namespace));
    assert_eq!(s.emitted(), 44_000);
    // part 1's last record to inside part 3; one byte either side of the part 1/2 boundary; part 2 whole; a
    // sub-record range at the part 2/3 boundary
    for (a, b) in [
        (20_000, 40_000),
        (24_999, 25_001),
        (25_000, 37_000),
        (36_500, 37_500),
    ] {
        let req = get_req(BUCKET, b"mpu", VersionSelector::Current, range(a, b));
        let mut s = open(&w, &ctx, &req).await.unwrap();
        assert_eq!(s.meta().generation, wr.generation);
        let d = drain(&mut s).await;
        assert!(d.failure.is_none(), "{a}..{b}: {:?}", d.failure);
        assert_eq!(d.bytes, all[a as usize..b as usize], "{a}..{b}");
    }
    let req = get_req(
        BUCKET,
        b"mpu",
        VersionSelector::Generation(wr.generation),
        range(30_000, 44_000),
    );
    let mut s = open(&w, &ctx, &req).await.unwrap();
    assert_eq!(drain(&mut s).await.bytes, all[30_000..]);
    assert_eq!(w.pool.stats().in_use, 0);
}

/// DENY (SEAM-04 INV-PF-33, SEAM-05 INV-IO-12): a part manifest page that is not the one the assembly names (another
/// valid page under the part's manifest ID, so its digest differs) is refused `ManifestDigest` before any read, for
/// the whole object and for a range inside that part. PRESERVE: a range that touches only the other part still reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_part_manifest_page_the_assembly_does_not_name() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let parts = vec![data(12_000, 31), data(9_000, 32)];
    let (_, manifests) = put_assembly(&w, &ctx, b"mpu", &parts);
    let s = ctx.scope();
    let forged = encode_manifest_page(
        &ManifestPageV1 {
            page_level: 0,
            root: true,
            assembly: false,
            manifest_id: manifests[1],
            page_number: 0,
            logical_start: 0,
            logical_end: 9_000,
            object_logical_length: 9_000,
            tenant_id: *s.tenant.as_bytes(),
            namespace_id: *s.namespace.as_bytes(),
            entries: Entries::Leaf(vec![LeafEntry {
                logical_offset: 0,
                logical_length: 9_000,
                record_id: fresh(),
                record_logical_offset: 0,
                record_logical_length: 9_000,
                record_kind: LEAF_RECORD_KIND_DATA,
            }]),
            auth_tag: None,
        },
        AuthTagPolicy::Absent,
    )
    .unwrap();
    w.meta.put(
        &md_scope(&ctx),
        &page_key(BUCKET, b"mpu", manifests[1], 0),
        &ManifestPageBody::new(forged).unwrap(),
    );
    for r in [None, range(12_000, 12_001)] {
        let req = get_req(BUCKET, b"mpu", VersionSelector::Current, r);
        let e = open(&w, &ctx, &req).await.unwrap_err();
        assert_eq!(
            integrity(&Some(e)),
            Some(Integrity::ManifestDigest),
            "{r:?}"
        );
    }
    assert!(w.store.reads().is_empty(), "no record read, no byte served");
    let req = get_req(BUCKET, b"mpu", VersionSelector::Current, range(0, 12_000));
    let mut s = open(&w, &ctx, &req).await.unwrap();
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, parts[0]);
}

// ---- multi-page manifests: the interior descent (SEAM-04 §3.13)

/// The 600 parts of the XO's case (7 November 2026): 509 on level-0 page 1 and 91 on page 2, under a level-1 root.
fn six_hundred_parts() -> Vec<Vec<u8>> {
    (0..600u32).map(|i| data(100, (i % 251) as u8)).collect()
}

/// PRESERVE (SEAM-04 §3.13, SEAM-05 INV-IO-28): a 600-part assembly whose root is a level-1 page of interior entries
/// (page_count 3) reads back whole and by ranges inside one page and across the page 1/2 boundary, byte-exact, from
/// one snapshot and one pinned generation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_a_multi_page_assembly_reads_whole_and_across_pages() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let parts = six_hundred_parts();
    let all: Vec<u8> = parts.concat();
    let (wr, _, pages) = put_paged_assembly(&w, &ctx, b"mpu600", &parts, 509);
    assert_eq!(pages.len(), 2, "509 + 91 part entries: two level-0 pages");
    assert_eq!(wr.root.page_count, 3);
    let before = w.meta.opens();
    let mut s = open(&w, &ctx, &whole(b"mpu600")).await.unwrap();
    assert_eq!(
        w.meta.opens(),
        before + 1,
        "one snapshot, every page included"
    );
    assert_eq!(s.meta().generation, wr.generation);
    assert_eq!(s.meta().logical_length, 60_000);
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(sha(&d.bytes), sha(&all), "whole object, SHA-256 equal");
    assert_eq!(s.emitted(), 60_000);
    // across the page 1/2 boundary (part 508 into part 509); inside page 2 only; inside page 1 only; the last byte
    for (a, b) in [
        (50_850, 50_950),
        (50_899, 50_901),
        (55_000, 56_000),
        (100, 40_000),
        (59_999, 60_000),
    ] {
        let req = get_req(BUCKET, b"mpu600", VersionSelector::Current, range(a, b));
        let mut s = open(&w, &ctx, &req).await.unwrap();
        assert_eq!(s.meta().generation, wr.generation);
        let d = drain(&mut s).await;
        assert!(d.failure.is_none(), "{a}..{b}: {:?}", d.failure);
        assert_eq!(sha(&d.bytes), sha(&all[a as usize..b as usize]), "{a}..{b}");
    }
    assert_eq!(w.pool.stats().in_use, 0);
}

/// DENY (SEAM-04 INV-PF-33, SEAM-05 INV-IO-12): a level-0 page whose bytes are not the ones its parent's
/// `child_sha256` names (page 1's valid bytes stored as page 2) is refused `ManifestDigest` before any record read, for
/// the whole object and for a range inside page 2. PRESERVE: a range inside page 1 still reads, so page 2 is fetched
/// only for ranges that overlap it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_child_page_its_parent_does_not_name() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let parts = six_hundred_parts();
    let all: Vec<u8> = parts.concat();
    let (_, manifest, pages) = put_paged_assembly(&w, &ctx, b"mpu600", &parts, 509);
    w.meta.put(
        &md_scope(&ctx),
        &page_key(BUCKET, b"mpu600", manifest, 2),
        &ManifestPageBody::new(pages[0].clone()).unwrap(),
    );
    for r in [None, range(55_000, 55_001), range(50_899, 50_901)] {
        let req = get_req(BUCKET, b"mpu600", VersionSelector::Current, r);
        let e = open(&w, &ctx, &req).await.unwrap_err();
        assert_eq!(
            integrity(&Some(e)),
            Some(Integrity::ManifestDigest),
            "{r:?}"
        );
    }
    assert!(w.store.reads().is_empty(), "no record read, no byte served");
    let req = get_req(
        BUCKET,
        b"mpu600",
        VersionSelector::Current,
        range(0, 50_900),
    );
    let mut s = open(&w, &ctx, &req).await.unwrap();
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(sha(&d.bytes), sha(&all[..50_900]));
}

/// D37 follow-up: the record verifier runs in the read stage's hop off the worker (`fetch_verified`), on the
/// multi-thread runtime that takes the `block_in_place` branch. PRESERVE: every record of a whole GET leaves the read
/// stage already verified (the read and verify meters count the same records and bytes) and the object reads back
/// digest-verified. DENY (SEAM-05 INV-IO-12): a flipped stored byte in the first record and a wrong `payload_sha256`
/// are each refused with the integrity error before any byte is emitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_verifier_runs_in_the_read_hop_before_any_byte() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 21);
    let wr = put(&w, &ctx, BUCKET, b"hop", &bytes, &Opts::default());
    let (r0, v0) = (
        w.engine.meters().read.snapshot(),
        w.engine.meters().verify.snapshot(),
    );
    let mut s = open(&w, &ctx, &whole(b"hop")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
    assert_eq!(s.payload_check(), PayloadCheck::DigestVerified);
    let (r1, v1) = (
        w.engine.meters().read.snapshot(),
        w.engine.meters().verify.snapshot(),
    );
    assert_eq!(r1.ops - r0.ops, 3, "three records read");
    assert_eq!(v1.ops - v0.ops, 3, "and each passed on once, verified");
    assert_eq!(
        r1.bytes - r0.bytes,
        25_000,
        "the read stage hands on the verified bytes"
    );
    assert_eq!(v1.bytes - v0.bytes, 25_000);
    // DENY: the CRC, before any byte
    w.store.flip(&wr.records[0], 3);
    let mut s = open(&w, &ctx, &whole(b"hop")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(
        matches!(
            d.failure,
            Some(GetError::Integrity(Integrity::Record(
                VerifyError::Crc { .. }
            )))
        ),
        "{:?}",
        d.failure
    );
    assert_eq!(s.emitted(), 0);
    // DENY: the payload digest, with the last chunk withheld
    w.store.flip(&wr.records[0], 3);
    put(
        &w,
        &ctx,
        BUCKET,
        b"hop-digest",
        &bytes,
        &Opts {
            digest: Some(Some([7; 32])),
            ..Opts::default()
        },
    );
    let mut s = open(&w, &ctx, &whole(b"hop-digest")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(
        matches!(integrity(&d.failure), Some(Integrity::PayloadDigest)),
        "{:?}",
        d.failure
    );
    assert!(d.bytes.len() < bytes.len(), "the last chunk is withheld");
    assert_ne!(s.payload_check(), PayloadCheck::DigestVerified);
}

/// A snapshot held from an earlier read of the request (the cells as they were then), scoped by the engine.
struct HeldMem {
    cells: Cells,
    scoped: Arc<AtomicUsize>,
}

impl HeldRead for HeldMem {
    type Snap = MemSnap;
    fn scoped(self, scope: &MetadataScope) -> Result<MemSnap, NvStxError> {
        self.scoped.fetch_add(1, Ordering::Relaxed);
        snapshot_scope(scope, None, Instant::now()).map(|scope| MemSnap {
            scope,
            cells: self.cells,
            reads: 0,
            stall: None,
            trips: Arc::default(),
        })
    }
}

/// D37 item 2: `get_held` plans from the held snapshot (the state at the view's timestamp) and opens none of its own;
/// a later commit is invisible to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_snapshot_serves_the_get_at_its_timestamp_and_opens_none() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let first = data(25_000, 1);
    put(&w, &ctx, BUCKET, b"obj", &first, &Opts::default());
    let scoped = Arc::new(AtomicUsize::new(0));
    let h = HeldMem {
        cells: w.meta.0.cells.lock().unwrap().clone(),
        scoped: Arc::clone(&scoped),
    };
    let second = data(25_000, 2);
    put(&w, &ctx, BUCKET, b"obj", &second, &Opts::default());
    let before = w.meta.opens();
    let get = |req: GetRequest, h: HeldMem| {
        let ctx = Arc::clone(&ctx);
        let w = &w;
        async move {
            let ss = store_scope(&ctx);
            w.engine
                .get_held(ctx, &req, ss, exec(), WholeDigest::Verify, h)
                .await
        }
    };
    // PRESERVE: the held state (the first PUT), no snapshot opened by the engine, the held one scoped once
    let mut s = get(whole(b"obj"), h).await.unwrap();
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, first);
    assert_eq!(s.payload_check(), PayloadCheck::DigestVerified);
    assert_eq!(w.meta.opens(), before, "no snapshot of its own");
    assert_eq!(scoped.load(Ordering::Relaxed), 1);
    // PRESERVE (paired control): a fresh GET sees the second PUT
    let mut s = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    assert_eq!(drain(&mut s).await.bytes, second);
    // DENY (tenancy): another namespace's store scope is refused at admission, before the held snapshot is scoped
    let other = context(NS_B, BUCKET);
    let scoped = Arc::new(AtomicUsize::new(0));
    let h = HeldMem {
        cells: w.meta.0.cells.lock().unwrap().clone(),
        scoped: Arc::clone(&scoped),
    };
    let e = w
        .engine
        .get_held(
            Arc::clone(&ctx),
            &whole(b"obj"),
            store_scope(&other),
            exec(),
            WholeDigest::Verify,
            h,
        )
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&e, GetError::Scope(e) if e.code() == err::ERR_INTERNAL),
        "{e:?}"
    );
    assert_eq!(scoped.load(Ordering::Relaxed), 0, "scoped before admission");
}

/// DENY: a confidential namespace never skips the whole-object digest, whatever the caller asks. PRESERVE: a
/// trusted-infrastructure namespace gets the mode it asked for.
#[test]
fn a_confidential_namespace_always_verifies_the_digest() {
    use nv_stx_types::profile::TrustClass;
    for asked in [WholeDigest::Verify, WholeDigest::Skip] {
        assert_eq!(
            whole_digest_for(TrustClass::ConfidentialNamespace, asked),
            WholeDigest::Verify
        );
        assert_eq!(
            whole_digest_for(TrustClass::TrustedInfrastructure, asked),
            asked
        );
    }
}

/// E4 (a), the multi-node bed: a worker whose store scope is another allocation of the same namespace (another node's
/// pool) holds none of the version's records. DENY: its GET is refused `NotLocal` at planning, before any read or lease
/// (SEAM-08 SOURCE_MOVED, registered as `ERR_NOT_AVAILABLE`), never an ownership failure mid-stream. PRESERVE: the
/// records' own allocation reads the object back whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e4_a_get_on_another_allocation_is_not_local_before_any_read() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 9);
    put(
        &w,
        &ctx,
        BUCKET,
        b"held-elsewhere",
        &bytes,
        &Opts::default(),
    );
    let mut other = store_scope(&ctx);
    other.allocation = AllocationId::from_bytes([0x7E; 16]).unwrap();
    let got = w
        .engine
        .get(Arc::clone(&ctx), &whole(b"held-elsewhere"), other, exec())
        .await;
    let Err(e) = got else {
        panic!("DENY: a GET on another allocation was planned")
    };
    assert!(matches!(e, GetError::NotLocal), "{e:?}");
    assert_eq!(e.into_error().code(), err::ERR_NOT_AVAILABLE);
    assert_eq!(w.pool.stats().in_use, 0, "no slot was taken");
    let mut s = open(&w, &ctx, &whole(b"held-elsewhere")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(
        d.bytes, bytes,
        "PRESERVE: the records' own allocation reads them"
    );
}

// ---- S6.27: an object striped over two pools, read under the kernel's per-pool scopes (SEAM-04 owner's Q1) ---------

/// The second pool of a striped object, and its namespace's allocation there.
const POOL_2: [u8; 16] = [0x3B; 16];
const ALLOCATION_2: [u8; 16] = [0x6B; 16];

/// Moves every odd record of `wr` to [`ALLOCATION_2`] on [`POOL_2`] (its stored copy and its directory entry), as a
/// stripe over two pools leaves them.
fn stripe_odd_records(w: &World, ctx: &RequestContext, wr: &Written) {
    let scope = md_scope(ctx);
    for r in wr.records.iter().skip(1).step_by(2) {
        let bytes = {
            let mut recs = w.store.recs.lock().unwrap();
            let rec = recs.get_mut(r).unwrap();
            rec.allocation = ALLOCATION_2;
            rec.payload.clone()
        };
        w.meta.put(
            &scope,
            &wr.dir(*r),
            &directory_entry_on(*r, &bytes, ALLOCATION_2, POOL_2, COMPRESSION_NONE),
        );
    }
}

/// `ctx`'s READ scope on the second pool: the same tenant, namespace and capability, its allocation there.
fn second_pool_scope(ctx: &RequestContext) -> StoreScope {
    StoreScope {
        allocation: AllocationId::from_bytes(ALLOCATION_2).unwrap(),
        ..store_scope(ctx)
    }
}

/// ALLOW (S6.27; SEAM-04 owner's Q1, Option A): a five-record object whose odd records lie on a second pool reads back
/// whole and by a range across three records, each record under its own pool's kernel scope (the store double checks
/// every read's scope against the record's allocation, as CP-014 does). PRESERVE the control: the home scope alone
/// reads none of it: the second pool's records are refused before any read, with the concealed answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s6_27_a_two_pool_object_reads_whole_and_by_range() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(45_000, 27);
    let wr = put(&w, &ctx, BUCKET, b"striped", &bytes, &Opts::default());
    assert_eq!(wr.records.len(), 5, "harness: five records");
    stripe_odd_records(&w, &ctx, &wr);
    let both = || {
        ReadScopes::new(
            vec![store_scope(&ctx), second_pool_scope(&ctx)],
            vec![POOL, POOL_2],
        )
        .unwrap()
    };
    let mut s = w
        .engine
        .get(Arc::clone(&ctx), &whole(b"striped"), both(), exec())
        .await
        .unwrap();
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes, "whole");
    let ranged = get_req(
        BUCKET,
        b"striped",
        VersionSelector::Current,
        range(9_000, 21_000),
    );
    let mut s = w
        .engine
        .get(Arc::clone(&ctx), &ranged, both(), exec())
        .await
        .unwrap();
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes[9_000..21_000], "by range");
    let reads = w.store.reads().len();
    let home_only = ReadScopes::new(vec![store_scope(&ctx)], vec![POOL, POOL_2]).unwrap();
    let e = w
        .engine
        .get(Arc::clone(&ctx), &whole(b"striped"), home_only, exec())
        .await
        .unwrap_err();
    assert!(
        matches!(&e, GetError::Scope(e) if e.code() == err::ERR_NOT_AVAILABLE),
        "{e:?}"
    );
    assert_eq!(w.store.reads().len(), reads, "no read");
}

/// DENY (S6.27; SEAM-04 owner's Q1): a scope set holding another namespace's allocation on the second pool, or a
/// second-pool scope with the WRITE bit, is refused at admission; a record on a pool this node does not host is
/// another node's (`NotLocal`, E4). Each before any read or lease.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s6_27_deny_read_scopes_that_are_not_the_requests_own() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let other = context(NS_B, BUCKET);
    let bytes = data(45_000, 28);
    let wr = put(&w, &ctx, BUCKET, b"striped", &bytes, &Opts::default());
    stripe_odd_records(&w, &ctx, &wr);
    // another namespace's allocation on that pool
    let foreign = ReadScopes::new(
        vec![store_scope(&ctx), second_pool_scope(&other)],
        vec![POOL, POOL_2],
    )
    .unwrap();
    let e = w
        .engine
        .get(Arc::clone(&ctx), &whole(b"striped"), foreign, exec())
        .await
        .unwrap_err();
    assert!(
        matches!(&e, GetError::Scope(e) if e.code() == err::ERR_INTERNAL),
        "{e:?}"
    );
    // a WRITE bit
    let mut rw = second_pool_scope(&ctx);
    rw.ops = StoreOps::READ.union(StoreOps::WRITE);
    rw.writer_epoch = Some(1);
    let write = ReadScopes::new(vec![store_scope(&ctx), rw], vec![POOL, POOL_2]).unwrap();
    let e = w
        .engine
        .get(Arc::clone(&ctx), &whole(b"striped"), write, exec())
        .await
        .unwrap_err();
    assert!(
        matches!(&e, GetError::Scope(e) if e.code() == pf::PF_OWNERSHIP_MISMATCH),
        "{e:?}"
    );
    // an unknown pool: the second pool is not this node's
    let unknown = ReadScopes::new(vec![store_scope(&ctx)], vec![POOL]).unwrap();
    let e = w
        .engine
        .get(Arc::clone(&ctx), &whole(b"striped"), unknown, exec())
        .await
        .unwrap_err();
    assert!(matches!(e, GetError::NotLocal), "{e:?}");
    assert!(w.store.reads().is_empty(), "no read");
    assert_eq!(w.pool.stats().grants, 0, "no lease");
}

// ---- WP-M0-20 4c slice 2b: sealed (encrypted) records through the injected opener

/// The SEAM-02 `aes-256-gcm` record suite code.
const SEALED_SUITE: u16 = 0x0202;
/// The KEY_CONTEXT value every test record carries.
const TEST_KEY_CONTEXT: [u8; 40] = [0x4B; 40];

/// A test opener with no cryptography: what is under test is the GET path's order (directory checks, open before any
/// byte, narrowing, failure mapping), not an AEAD (CP-011's, in nv-stx-storage). A record's payload is its plaintext
/// XOR 0x5A, and it "authenticates" only when its KEY_CONTEXT is the test's and its AEAD_PARAMS begin with the CRC-32C
/// of its SEAM-04 §3.11 AAD followed by its plaintext, so any change to an AAD field or to KEY_CONTEXT is refused.
#[derive(Default)]
struct XorOpener {
    key_error: bool,
    /// (S4.12b part (b), R3) `Some(busy)`: every open is refused as the KMS's `KeyUnavailable { busy }`.
    key_unavailable: Option<bool>,
    opens: AtomicUsize,
    /// (S4.3 PR-B) The superseding envelope each open was handed, in call order.
    seen: std::sync::Mutex<Vec<Option<crate::pipeline::seal::Superseding>>>,
}

fn xor_tag(header: &RecordHeaderV1, plain: &[u8]) -> [u8; 4] {
    let mut aad = Vec::new();
    nv_stx_format::record::record_aad_into(header, &mut aad).unwrap();
    aad.extend_from_slice(plain);
    crc32c(&aad).to_le_bytes()
}

impl RecordOpener for XorOpener {
    fn open(
        &self,
        _ctx: &RequestContext,
        header: &RecordHeaderV1,
        superseding: Option<&crate::pipeline::seal::Superseding>,
        buf: &mut [u8],
    ) -> Result<(), OpenError> {
        use nv_stx_format::record::{TLV_AEAD_PARAMS, TLV_KEY_CONTEXT};
        self.opens.fetch_add(1, Ordering::Relaxed);
        self.seen.lock().unwrap().push(superseding.cloned());
        if self.key_error {
            buf.fill(0);
            return Err(OpenError::Key(
                NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build(),
            ));
        }
        if let Some(busy) = self.key_unavailable {
            buf.fill(0);
            return Err(OpenError::KeyUnavailable { busy });
        }
        let tlv = |typ| header.tlvs.iter().find(|t| t.typ == typ);
        for b in buf.iter_mut() {
            *b ^= 0x5A;
        }
        let ok = match (tlv(TLV_KEY_CONTEXT), tlv(TLV_AEAD_PARAMS)) {
            (Some(k), Some(a)) => {
                k.value == TEST_KEY_CONTEXT && a.value[..4] == xor_tag(header, buf)
            }
            _ => false,
        };
        if !ok {
            buf.fill(0);
            return Err(OpenError::Authentication);
        }
        Ok(())
    }
}

/// Rewrites every record of `wr` (published by [`put`] from `bytes` in records of `o.record` bytes) as a sealed record:
/// header with the suite's code, the ENCRYPTED bit and its three key TLVs, payload the [`XorOpener`]'s ciphertext, and a
/// directory entry naming the suite and the ciphertext's CRC (as a sealed PUT's receipt would).
fn seal_written(w: &World, ctx: &RequestContext, wr: &Written, bytes: &[u8], o: &Opts) {
    use nv_stx_format::record::{
        REQ_ENCRYPTED, TLV_AEAD_PARAMS, TLV_CRITICAL, TLV_IN_AAD, TLV_KEY_CONTEXT, TLV_WRAPPED_DEK,
        Tlv,
    };
    let n = ctx.scope().namespace.as_bytes()[0];
    for (record, plain) in wr.records.iter().zip(bytes.chunks(o.record)) {
        let mut recs = w.store.recs.lock().unwrap();
        let rec = recs.get_mut(record).unwrap();
        let mut h = rec.header.clone();
        h.required_features = REQ_ENCRYPTED;
        h.encryption_code = SEALED_SUITE;
        h.tlvs = vec![Tlv {
            typ: TLV_KEY_CONTEXT,
            flags: TLV_CRITICAL | TLV_IN_AAD,
            value: TEST_KEY_CONTEXT.to_vec(),
        }];
        let mut aead = vec![0u8; 32];
        aead[..4].copy_from_slice(&xor_tag(&h, plain));
        h.tlvs.push(Tlv {
            typ: TLV_AEAD_PARAMS,
            flags: TLV_CRITICAL,
            value: aead,
        });
        h.tlvs.push(Tlv {
            typ: TLV_WRAPPED_DEK,
            flags: TLV_CRITICAL,
            value: vec![0x77; 72],
        });
        let sealed: Vec<u8> = plain.iter().map(|b| b ^ 0x5A).collect();
        *rec = StoredRec::new(rec.tenant, rec.namespace, rec.allocation, h, sealed.clone());
        drop(recs);
        let mut entry = directory_entry(*record, &sealed, n, o.compression);
        if let Some(r) = entry.representation.as_mut() {
            r.encryption = Some(ReprTag {
                code: u32::from(SEALED_SUITE),
                version: 0,
            });
        }
        w.meta.put(&wr.scope, &wr.dir(*record), &entry);
    }
}

/// ALLOW (SEAM-15 §3.8 GET sequence; SEAM-05 INV-IO-11): with an opener injected, a sealed object reads back as its
/// plaintext whole (the whole-object digest verified over the opened bytes), as a sub-record range and as a range
/// across two records; each record is opened once per read, whole, never as a block window. PRESERVE: a raw object on
/// the same engine reads as before and never reaches the opener.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_a_sealed_object_reads_back_as_its_plaintext_through_the_opener() {
    let w = world();
    let opener = Arc::new(XorOpener::default());
    assert!(w.engine.set_record_opener(Arc::clone(&opener) as _));
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 41);
    let o = Opts::default();
    let wr = put(&w, &ctx, BUCKET, b"sealed", &bytes, &o);
    seal_written(&w, &ctx, &wr, &bytes, &o);
    let mut s = open(&w, &ctx, &whole(b"sealed")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
    assert_eq!(s.payload_check(), PayloadCheck::DigestVerified);
    assert_eq!(opener.opens.load(Ordering::Relaxed), 3);
    for (a, b) in [(100, 5_100), (9_000, 11_000)] {
        let req = get_req(BUCKET, b"sealed", VersionSelector::Current, range(a, b));
        let mut s = open(&w, &ctx, &req).await.unwrap();
        let d = drain(&mut s).await;
        assert!(d.failure.is_none(), "{a}..{b}: {:?}", d.failure);
        assert_eq!(d.bytes, &bytes[a as usize..b as usize], "{a}..{b}");
    }
    let opened = opener.opens.load(Ordering::Relaxed);
    let raw = data(12_000, 42);
    put(&w, &ctx, BUCKET, b"raw", &raw, &o);
    let mut s = open(&w, &ctx, &whole(b"raw")).await.unwrap();
    assert_eq!(drain(&mut s).await.bytes, raw);
    assert_eq!(
        opener.opens.load(Ordering::Relaxed),
        opened,
        "a raw record makes no key call"
    );
    assert_eq!(w.pool.stats().in_use, 0);
}

/// DENY (SEAM-05 INV-IO-11; the default build): an engine with no opener refuses a sealed record's representation
/// before any read or lease, never serving the ciphertext as if it were raw.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_sealed_object_without_an_opener_is_refused_before_any_read() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(12_000, 43);
    let o = Opts::default();
    let wr = put(&w, &ctx, BUCKET, b"sealed", &bytes, &o);
    seal_written(&w, &ctx, &wr, &bytes, &o);
    let e = open(&w, &ctx, &whole(b"sealed")).await.unwrap_err();
    assert!(
        matches!(e, GetError::Unsupported(Unsupported::Representation)),
        "{e:?}"
    );
    assert_eq!(e.into_error().code(), err::ERR_UNSUPPORTED);
    assert!(w.store.reads().is_empty());
    assert_eq!(w.pool.stats().grants, 0);
}

/// DENY (SEAM-15 INV-KEY-28; SEAM-05 INV-IO-12): a sealed record whose AAD (here its namespace field) or KEY_CONTEXT was
/// changed after sealing does not open: `IO_INTEGRITY_FAILURE` and no byte of it; a flipped ciphertext byte is refused
/// by the directory CRC before the opener runs; an opener that has no key fails the GET closed with its own code. Each
/// paired with the unchanged object reading back (PRESERVE).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_a_tampered_sealed_record_releases_no_byte() {
    use nv_stx_format::record::TLV_KEY_CONTEXT;
    let w = world();
    let opener = Arc::new(XorOpener::default());
    w.engine.set_record_opener(Arc::clone(&opener) as _);
    let ctx = context(NS_A, BUCKET);
    let bytes = data(9_000, 44);
    let o = Opts::default();
    type Tamper = fn(&mut StoredRec);
    let tampers: [(&[u8], Tamper); 2] = [
        (b"aad", |r| r.header.namespace[0] ^= 1),
        (b"key-context", |r| {
            r.header
                .tlvs
                .iter_mut()
                .find(|t| t.typ == TLV_KEY_CONTEXT)
                .unwrap()
                .value[0] ^= 1;
        }),
    ];
    for (key, tamper) in tampers {
        let wr = put(&w, &ctx, BUCKET, key, &bytes, &o);
        seal_written(&w, &ctx, &wr, &bytes, &o);
        let mut s = open(&w, &ctx, &whole(key)).await.unwrap();
        assert_eq!(
            drain(&mut s).await.bytes,
            bytes,
            "PRESERVE before the change"
        );
        tamper(
            w.store
                .recs
                .lock()
                .unwrap()
                .get_mut(&wr.records[0])
                .unwrap(),
        );
        let mut s = open(&w, &ctx, &whole(key)).await.unwrap();
        let d = drain(&mut s).await;
        assert!(d.bytes.is_empty(), "{key:?}: no byte of the record");
        assert_eq!(integrity(&d.failure), Some(Integrity::Sealed), "{key:?}");
        assert_eq!(
            d.failure.unwrap().into_error().code(),
            io::IO_INTEGRITY_FAILURE
        );
    }
    let wr = put(&w, &ctx, BUCKET, b"flip", &bytes, &o);
    seal_written(&w, &ctx, &wr, &bytes, &o);
    let before = opener.opens.load(Ordering::Relaxed);
    w.store.flip(&wr.records[0], 10);
    let mut s = open(&w, &ctx, &whole(b"flip")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(d.bytes.is_empty());
    assert!(
        matches!(integrity(&d.failure), Some(Integrity::Record(_))),
        "{:?}",
        d.failure
    );
    assert_eq!(
        opener.opens.load(Ordering::Relaxed),
        before,
        "refused before the opener"
    );
    // no key: the opener's own code, nothing released
    let w = world();
    w.engine.set_record_opener(Arc::new(XorOpener {
        key_error: true,
        ..XorOpener::default()
    }));
    let wr = put(&w, &ctx, BUCKET, b"nokey", &bytes, &o);
    seal_written(&w, &ctx, &wr, &bytes, &o);
    let mut s = open(&w, &ctx, &whole(b"nokey")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(d.bytes.is_empty());
    let e = d.failure.unwrap();
    assert!(matches!(e.cause(), GetError::Key(_)), "{e:?}");
    assert_eq!(e.into_error().code(), err::ERR_DEPENDENCY_UNAVAILABLE);
    assert_eq!(w.pool.stats().in_use, 0);
}

/// S4.12b part (b), nv-stx7's R3: a GET whose unwrap the KMS refused with a status that is not the envelope's integrity
/// (`KeyUnavailable`, quiet or busy) answers exactly today's error, the one a refused envelope (`Authentication`) gets:
/// `Integrity::Sealed`, `IO_INTEGRITY_FAILURE`, no byte of the record and no lease left. PRESERVE: the same object with an
/// opener that opens reads back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s412b_r3_a_get_with_a_refused_unwrap_answers_todays_exact_error() {
    let ctx = context(NS_A, BUCKET);
    let bytes = data(9_000, 45);
    let o = Opts::default();
    let mut answers = Vec::new();
    for unavailable in [None, Some(false), Some(true)] {
        let w = world();
        w.engine.set_record_opener(Arc::new(XorOpener {
            key_unavailable: unavailable,
            ..XorOpener::default()
        }));
        let wr = put(&w, &ctx, BUCKET, b"refused", &bytes, &o);
        seal_written(&w, &ctx, &wr, &bytes, &o);
        let mut s = open(&w, &ctx, &whole(b"refused")).await.unwrap();
        let d = drain(&mut s).await;
        if unavailable.is_none() {
            assert!(d.failure.is_none(), "PRESERVE: {:?}", d.failure);
            assert_eq!(d.bytes, bytes);
            continue;
        }
        assert!(d.bytes.is_empty(), "{unavailable:?}: no byte of the record");
        assert_eq!(
            integrity(&d.failure),
            Some(Integrity::Sealed),
            "{unavailable:?}"
        );
        answers.push(d.failure.unwrap().into_error().code());
        assert_eq!(w.pool.stats().in_use, 0);
    }
    // today's error: the one a tampered envelope gets (`deny_a_tampered_sealed_record_releases_no_byte`)
    assert_eq!(
        answers,
        vec![io::IO_INTEGRITY_FAILURE, io::IO_INTEGRITY_FAILURE],
        "a refused unwrap answers exactly as a refused envelope"
    );
}

/// A SupersedingEnvelope `0x26` row of `record` under key version `v` of key ID `[0x0D; 16]`: KEY_CONTEXT `kc`, a
/// WRAPPED_DEK of `v` repeated, and a `KeyRef v1` naming that key ID and version (R9).
fn superseding_row(
    record: [u8; 16],
    v: u64,
    kc: [u8; 40],
) -> (
    nv_stx_metadata::authority::SupersedingEnvelopeKey,
    nv_stx_metadata::records::record_directory::SupersedingEnvelope,
) {
    let mut key_ref = vec![0x11u8; 96];
    key_ref[72..88].copy_from_slice(&[0x0D; 16]);
    key_ref[88..96].copy_from_slice(&v.to_be_bytes());
    (
        nv_stx_metadata::authority::SupersedingEnvelopeKey {
            record: RecordId::from_bytes(record).unwrap(),
            key_id: [0x0D; 16],
            key_version: v,
        },
        nv_stx_metadata::records::record_directory::SupersedingEnvelope {
            key_context: kc.to_vec(),
            wrapped_dek_value: vec![u8::try_from(v).unwrap(); 72],
            key_ref,
            commit_ts: 7,
            at_ms: 1,
        },
    )
}

/// ALLOW (S4.3 PR-B; SEAM-15 §3.7, SEAM-04 OD-PF-18 (b)): the opener of a sealed record is handed the record's newest
/// SupersedingEnvelope `0x26` row from the GET's own snapshot (key version 3 over 2, whatever order they were written
/// in), and nothing when the record has no row; another record's rows never reach it. PRESERVE: the bytes read back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preserve_the_newest_superseding_row_reaches_the_opener_and_none_without_one() {
    use crate::pipeline::seal::Superseding;
    let w = world();
    let opener = Arc::new(XorOpener::default());
    w.engine.set_record_opener(Arc::clone(&opener) as _);
    let ctx = context(NS_A, BUCKET);
    let bytes = data(9_000, 45);
    let o = Opts::default();
    // no row: None
    let plain = put(&w, &ctx, BUCKET, b"plain", &bytes, &o);
    seal_written(&w, &ctx, &plain, &bytes, &o);
    let mut s = open(&w, &ctx, &whole(b"plain")).await.unwrap();
    assert_eq!(drain(&mut s).await.bytes, bytes);
    assert_eq!(*opener.seen.lock().unwrap(), vec![None]);
    // rows of version 3 and 2 (written oldest last), and a row of another record
    let wr = put(&w, &ctx, BUCKET, b"rewrapped", &bytes, &o);
    seal_written(&w, &ctx, &wr, &bytes, &o);
    let record = wr.records[0];
    for v in [3, 2] {
        let (k, row) = superseding_row(record, v, TEST_KEY_CONTEXT);
        w.meta.put(&wr.scope, &k, &row);
    }
    let (k, row) = superseding_row(plain.records[0], 9, TEST_KEY_CONTEXT);
    w.meta.put(&plain.scope, &k, &row);
    opener.seen.lock().unwrap().clear();
    let mut s = open(&w, &ctx, &whole(b"rewrapped")).await.unwrap();
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
    assert_eq!(
        *opener.seen.lock().unwrap(),
        vec![Some(Superseding {
            key_context: TEST_KEY_CONTEXT.to_vec(),
            wrapped_dek_value: vec![3; 72],
        })],
        "the newest row of this record only"
    );
}

// ---- q79 C7: a part over 16 records (leaf pages of its own manifest under an Interior root)

/// q79 C7: a paged part's manifest, root page bytes, leaf pages' bytes and records ([`paged_part_manifest`]).
type PagedPart = ([u8; 16], Vec<u8>, Vec<Vec<u8>>, Vec<[u8; 16]>);
/// q79 C7: rewrites a paged part's root (its manifest and root bytes) before the assembly names it.
type RootEdit<'a> = &'a dyn Fn([u8; 16], &[u8]) -> Vec<u8>;

/// q79 C7: the manifest of one part over `bytes` in records of `o.record` bytes, as `commit_part` stages it: leaf pages
/// 1..=n of at most `per_page` records each (level 0, not the root, entries at part offsets) under an Interior root
/// (page 0, level 1) naming each page's number, range and SHA-256. Returns the manifest, the root page's bytes, each
/// leaf page's bytes and the records.
fn paged_part_manifest(
    w: &World,
    ctx: &RequestContext,
    (bucket, key): (u8, &[u8]),
    bytes: &[u8],
    per_page: usize,
    o: &Opts,
) -> PagedPart {
    let scope = md_scope(ctx);
    let s = ctx.scope();
    let n = s.namespace.as_bytes()[0];
    let manifest = fresh();
    let len = bytes.len() as u64;
    let mut records = Vec::new();
    let mut leaf_pages = Vec::new();
    let mut interior = Vec::new();
    let pieces: Vec<&[u8]> = bytes.chunks(o.record).collect();
    for (p, group) in pieces.chunks(per_page).enumerate() {
        let mut leaves = Vec::new();
        let first = p * per_page;
        for (j, chunk) in group.iter().enumerate() {
            let i = first + j;
            let record = fresh();
            records.push(record);
            let mut h = header(ctx, record, chunk.len() as u64, i as u64);
            h.check_block_size = o.block;
            w.store.recs.lock().unwrap().insert(
                record,
                StoredRec::new(
                    *s.tenant.as_bytes(),
                    *s.namespace.as_bytes(),
                    allocation(n),
                    h,
                    chunk.to_vec(),
                ),
            );
            w.meta.put(
                &scope,
                &dir_key(bucket, key, record),
                &directory_entry(record, chunk, n, o.compression),
            );
            leaves.push(LeafEntry {
                logical_offset: (i * o.record) as u64,
                logical_length: chunk.len() as u64,
                record_id: record,
                record_logical_offset: 0,
                record_logical_length: chunk.len() as u64,
                record_kind: LEAF_RECORD_KIND_DATA,
            });
        }
        let start = (first * o.record) as u64;
        let end = (start + group.iter().map(|c| c.len() as u64).sum::<u64>()).min(len);
        let page_number = p as u32 + 1;
        let page = encode_manifest_page(
            &ManifestPageV1 {
                page_level: 0,
                root: false,
                assembly: false,
                manifest_id: manifest,
                page_number,
                logical_start: start,
                logical_end: end,
                object_logical_length: len,
                tenant_id: *s.tenant.as_bytes(),
                namespace_id: *s.namespace.as_bytes(),
                entries: Entries::Leaf(leaves),
                auth_tag: None,
            },
            AuthTagPolicy::Absent,
        )
        .unwrap();
        w.meta.put(
            &scope,
            &page_key(bucket, key, manifest, page_number),
            &ManifestPageBody::new(page.clone()).unwrap(),
        );
        interior.push(InteriorEntry {
            child_page_number: page_number,
            logical_start: start,
            logical_end: end,
            child_sha256: sha(&page),
        });
        leaf_pages.push(page);
    }
    let root = encode_manifest_page(
        &ManifestPageV1 {
            page_level: 1,
            root: true,
            assembly: false,
            manifest_id: manifest,
            page_number: 0,
            logical_start: 0,
            logical_end: len,
            object_logical_length: len,
            tenant_id: *s.tenant.as_bytes(),
            namespace_id: *s.namespace.as_bytes(),
            entries: Entries::Interior(interior),
            auth_tag: None,
        },
        AuthTagPolicy::Absent,
    )
    .unwrap();
    w.meta.put(
        &scope,
        &page_key(bucket, key, manifest, 0),
        &ManifestPageBody::new(root.clone()).unwrap(),
    );
    (manifest, root, leaf_pages, records)
}

/// q79 C7: publishes `big` (a paged part, [`paged_part_manifest`] with 16 records a page) then `small` (a one-page part)
/// at `(BUCKET, key)` under a one-page ASSEMBLY root, as Complete does; `root` replaces the paged part's root bytes in
/// the assembly entry (and is written as its page 0) when `Some`. Returns the version, the paged part's manifest and
/// its leaf pages.
fn put_c7_assembly(
    w: &World,
    ctx: &RequestContext,
    key: &[u8],
    big: &[u8],
    small: &[u8],
    o: &Opts,
    root: Option<RootEdit<'_>>,
) -> (Written, [u8; 16], Vec<Vec<u8>>) {
    let s = ctx.scope();
    let (m1, mut root1, leaves, mut records) =
        paged_part_manifest(w, ctx, (BUCKET, key), big, 16, o);
    if let Some(f) = root {
        root1 = f(m1, &root1);
        w.meta.put(
            &md_scope(ctx),
            &page_key(BUCKET, key, m1, 0),
            &ManifestPageBody::new(root1.clone()).unwrap(),
        );
    }
    let (m2, page2, recs2) = leaf_manifest(w, ctx, (BUCKET, key), small, o);
    records.extend(recs2);
    let a = big.len() as u64;
    let b = a + small.len() as u64;
    let entries = vec![
        PartEntry {
            part_manifest_id: m1,
            logical_start: 0,
            logical_end: a,
            part_root_sha256: sha(&root1),
        },
        PartEntry {
            part_manifest_id: m2,
            logical_start: a,
            logical_end: b,
            part_root_sha256: sha(&page2),
        },
    ];
    let manifest = fresh();
    let page = encode_manifest_page(
        &ManifestPageV1 {
            page_level: 0,
            root: true,
            assembly: true,
            manifest_id: manifest,
            page_number: 0,
            logical_start: 0,
            logical_end: b,
            object_logical_length: b,
            tenant_id: *s.tenant.as_bytes(),
            namespace_id: *s.namespace.as_bytes(),
            entries: Entries::Part(entries),
            auth_tag: None,
        },
        AuthTagPolicy::Absent,
    )
    .unwrap();
    w.meta.put(
        &md_scope(ctx),
        &page_key(BUCKET, key, manifest, 0),
        &ManifestPageBody::new(page.clone()).unwrap(),
    );
    let wr = publish_root(
        w,
        ctx,
        (BUCKET, key),
        (manifest, page),
        (b, None),
        records,
        o,
    );
    (wr, m1, leaves)
}

/// q79 C7 ALLOW (nv-stx's ruling Q1(c); SEAM-05 INV-IO-24, INV-IO-28): an assembly whose first part is 40 records under
/// an Interior root (leaf pages of 16, 16 and 8 records) reads back whole and by ranges inside one leaf page, across a
/// leaf page boundary and across the part boundary, byte-exact, from one snapshot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c7_an_assembly_over_a_paged_part_reads_whole_and_across_leaf_and_part_boundaries() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let o = Opts {
        record: 1_000,
        ..Opts::default()
    };
    let big = data(40_000, 51);
    let small = data(7_000, 52);
    let all: Vec<u8> = [big.clone(), small.clone()].concat();
    let (wr, _, leaves) = put_c7_assembly(&w, &ctx, b"mpu", &big, &small, &o, None);
    assert_eq!(leaves.len(), 3);
    let before = w.meta.opens();
    let mut s = open(&w, &ctx, &whole(b"mpu")).await.unwrap();
    assert_eq!(
        w.meta.opens(),
        before + 1,
        "one snapshot, the part's pages included"
    );
    assert_eq!(s.meta().generation, wr.generation);
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, all);
    assert_eq!(d.chunks, 40 + 7, "every record of both parts, in order");
    for (a, b) in [
        (33_000, 34_000),
        (15_999, 16_001),
        (10_000, 36_000),
        (39_500, 40_500),
        (0, 47_000),
    ] {
        let req = get_req(BUCKET, b"mpu", VersionSelector::Current, range(a, b));
        let mut s = open(&w, &ctx, &req).await.unwrap();
        let d = drain(&mut s).await;
        assert!(d.failure.is_none(), "{a}..{b}: {:?}", d.failure);
        assert_eq!(d.bytes, all[a as usize..b as usize], "{a}..{b}");
    }
    assert_eq!(w.pool.stats().in_use, 0);
}

/// q79 C7 DENY (nv-stx's ruling Q1(a): one level only; SEAM-04 INV-PF-33): a part root above level 1 (a level-2 root
/// over a level-1 page of the same leaves) is `ManifestMismatch`, never a deeper descent; a leaf page that is not the
/// one its root entry's digest names is `ManifestDigest`. Either way nothing is read or served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c7_a_part_root_above_one_level_or_a_forged_leaf_is_refused() {
    let o = Opts {
        record: 1_000,
        ..Opts::default()
    };
    let big = data(40_000, 61);
    let small = data(7_000, 62);
    // a level-2 root whose one entry names page 4, the level-1 page of the leaves (the original root re-numbered)
    let two_levels = |m: [u8; 16], root: &[u8]| -> Vec<u8> {
        let mut mid = decode_manifest_page(root, AuthTagPolicy::Absent).unwrap();
        mid.root = false;
        mid.page_number = 4;
        let mid_bytes = encode_manifest_page(&mid, AuthTagPolicy::Absent).unwrap();
        let top = ManifestPageV1 {
            page_level: 2,
            root: true,
            page_number: 0,
            entries: Entries::Interior(vec![InteriorEntry {
                child_page_number: 4,
                logical_start: 0,
                logical_end: mid.logical_end,
                child_sha256: sha(&mid_bytes),
            }]),
            manifest_id: m,
            ..mid
        };
        encode_manifest_page(&top, AuthTagPolicy::Absent).unwrap()
    };
    for case in ["two levels", "forged leaf"] {
        let w = world();
        let ctx = context(NS_A, BUCKET);
        let (_, m1, leaves) = match case {
            "two levels" => put_c7_assembly(&w, &ctx, b"mpu", &big, &small, &o, Some(&two_levels)),
            _ => put_c7_assembly(&w, &ctx, b"mpu", &big, &small, &o, None),
        };
        let want = if case == "forged leaf" {
            // page 2 replaced by page 1's bytes: a valid page, not the one the root's entry names
            w.meta.put(
                &md_scope(&ctx),
                &page_key(BUCKET, b"mpu", m1, 2),
                &ManifestPageBody::new(leaves[0].clone()).unwrap(),
            );
            Integrity::ManifestDigest
        } else {
            Integrity::ManifestMismatch
        };
        let e = open(&w, &ctx, &whole(b"mpu")).await.unwrap_err();
        assert_eq!(integrity(&Some(e)), Some(want), "{case}");
        assert!(w.store.reads().is_empty(), "{case}: no record read");
    }
}

/// S4.18 T2-1c-1 (SEAM-14 INV-AUZ-13, nv-stx7's write-only condition). DENY: a backup writer's context never reads: the
/// concealed miss before any read, although the same context passes the GET's own bucket admission (so the refusal is the
/// principal's, not the request's). PRESERVE: the owner's context of the same bucket is admitted.
#[test]
fn deny_a_backup_writers_context_never_reads() {
    use nv_stx_kernel::authority::{
        BackupTicketAuthority, JobAuthorityRead, mint_backup_write_context,
    };
    let writer = mint_backup_write_context(
        &local(),
        BackupTicketAuthority {
            scope: ns(2),
            namespace_epoch: NamespaceEpoch::new(1).unwrap(),
            authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
            principal: PrincipalId::from_bytes([0x5B; 16]).unwrap(),
        },
        JobAuthorityRead {
            profile: NamespaceProfileRef {
                profile_id: NamespaceProfileId::from_bytes([9; 16]).unwrap(),
                profile_version: ProfileVersion::new(3).unwrap(),
                trust_class: TrustClass::TrustedInfrastructure,
            },
            policy_generation: PolicyGeneration::new(4).unwrap(),
            storage_format: StorageFormatVersion(1),
            namespace_epoch: NamespaceEpoch::new(1).unwrap(),
            bucket: owned(2, BUCKET),
        },
        RequestId::from_bytes([12; 16]).unwrap(),
        Deadline::after(Instant::now(), Duration::from_secs(30)),
    )
    .unwrap();
    assert_eq!(writer.principal().kind, PrincipalKind::BackupWriter);
    let req = whole(b"snap/0000000000000002/p0000.sp");
    assert!(admit_get(&writer, &req).is_ok());
    let scopes = ReadScopes::new(vec![store_scope(&writer)], vec![POOL]).unwrap();
    assert!(matches!(
        admit_and_bind(&writer, &req, &scopes),
        Err(GetError::NotFound)
    ));
    let owner = context(2, BUCKET);
    let scopes = ReadScopes::new(vec![store_scope(&owner)], vec![POOL]).unwrap();
    assert!(admit_and_bind(&owner, &req, &scopes).is_ok());
}

// ---- s629p-lb-reserve-exhausted-503: what holds the GET streams at a Backpressure refusal (diagnostics only)

/// Waits up to 10 s for every stream slot of `w`'s read path to be free again; the time it took.
async fn until_streams_free(w: &World, streams: usize) -> Duration {
    let started = Instant::now();
    while w.engine.backpressure_view().1 < streams && started.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    started.elapsed()
}

/// s629p hypothesis (b), saturation: every stream slot is held by a live GET while no window is in flight anywhere
/// (one GET opened and waiting, one read to its end and not yet dropped), so the next GET is refused `Backpressure`
/// with `free_streams` 0 and each holder's `in_flight` 0. The holder snapshot the refusal's WARN is built from names
/// each slot's state and site: the holder's own mark, and the emitter's end. A dropped holder frees its slot at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s629p_held_gets_fill_every_stream_and_the_holders_name_their_state_and_site() {
    use crate::pipeline::read::{StreamState, sites};
    let w = world_with(8, 2);
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 7);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &no_digest());
    let waiting = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    waiting.mark_holder("test.holder_waits");
    let mut ended = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let d = drain(&mut ended).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
    assert_eq!((waiting.in_flight(), ended.in_flight()), (0, 0));
    assert!(matches!(
        open(&w, &ctx, &whole(b"obj")).await,
        Err(GetError::Backpressure)
    ));
    let (pool, free_streams) = w.engine.backpressure_view();
    assert_eq!((free_streams, pool.in_use), (0, 0), "the run's signature");
    let h = w.engine.stream_holders();
    assert_eq!(
        (
            h.streams,
            h.free,
            h.open_idle,
            h.reading,
            h.ended_held,
            h.draining
        ),
        (2, 0, 1, 0, 1, 0)
    );
    assert_eq!((h.serving(), h.inflight_windows), (1, 0));
    assert_eq!((h.acquired_total, h.released_total), (2, 0));
    assert_eq!(h.last_acquire.map(|s| s.site), Some(GET_OPEN_SITE));
    assert_eq!(h.last_release, None);
    assert_eq!(
        h.by_site_text(),
        "open_idle@test.holder_waits=1,ended_held@read.emit_end=1"
    );
    let oldest = h.oldest.unwrap();
    assert_eq!(
        (oldest.state, oldest.site),
        (StreamState::OpenIdle, "test.holder_waits")
    );
    assert!(oldest.held_ms >= oldest.site_age_ms);
    // the holder lets go: its slot is free at once, at its drop
    drop(ended);
    let h = w.engine.stream_holders();
    assert_eq!((h.free, h.ended_held, h.released_total), (1, 0, 1));
    assert_eq!(h.last_release.map(|s| s.site), Some(sites::STREAM_DROP));
    let mut next = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let d = drain(&mut next).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
}

/// s629p hypothesis (a), late release after a client abort: a GET whose client went away mid-stream (its `next` is
/// dropped while it waits, and the session with it, as the serving thread returns on the lb's Cancel) does not free its
/// stream slot at once: the slot drains until each window already in flight reaches the emitter. A window still queued
/// is not read (the read stage skips a dropped stream's window), but a store read in progress runs to its end first.
/// While both aborted streams drain, a new GET is refused `Backpressure` with no GET serving; the snapshot names
/// `draining@read.stream_drop`, and the release comes from the emitter (`read.drain_emit`) once the in-progress reads
/// end, about one store read after the abort.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s629p_aborted_gets_hold_their_streams_draining_until_their_reads_end() {
    use crate::pipeline::read::{StreamState, sites};
    let pause = Duration::from_millis(800);
    let mut w = world_with(16, 2);
    // this test pins the holder snapshot of a refusal while slots drain: the open does not wait for the drain here
    // (the wait is `s629p_a_get_against_a_full_table_with_a_draining_slot_waits_for_it_and_is_served`)
    w.engine.drain_wait = Duration::ZERO;
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 8);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &no_digest());
    // every store read blocks its thread, as a busy drive's read does
    *w.store.read_pause.lock().unwrap() = Some(pause);
    let mut a = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let mut b = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    // each GET submits its read-ahead (2 windows) and waits for its first; the client aborts before it arrives
    for s in [&mut a, &mut b] {
        assert!(
            tokio::time::timeout(Duration::from_millis(50), s.next())
                .await
                .is_err(),
            "the read is still in progress"
        );
    }
    drop(a);
    drop(b);
    let aborted = Instant::now();
    assert!(matches!(
        open(&w, &ctx, &whole(b"obj")).await,
        Err(GetError::Backpressure)
    ));
    let h = w.engine.stream_holders();
    assert!(
        aborted.elapsed() < pause / 2,
        "the snapshot was taken while the reads ran"
    );
    assert_eq!(w.engine.backpressure_view().1, 0);
    assert_eq!(
        (
            h.streams,
            h.free,
            h.open_idle,
            h.reading,
            h.ended_held,
            h.draining
        ),
        (2, 0, 0, 0, 0, 2)
    );
    assert_eq!(h.serving(), 0, "no GET serving, every slot held");
    assert_eq!(
        h.inflight_windows, 4,
        "two windows each, submitted before the abort"
    );
    assert_eq!((h.acquired_total, h.released_total), (2, 0));
    assert_eq!(h.by_site_text(), "draining@read.stream_drop=2");
    let oldest = h.oldest.unwrap();
    assert_eq!(
        (oldest.state, oldest.site),
        (StreamState::Draining, sites::STREAM_DROP)
    );
    // the release: once the in-progress reads end, both slots are freed by the emitter
    until_streams_free(&w, 2).await;
    let held = aborted.elapsed();
    let h = w.engine.stream_holders();
    assert_eq!((h.free, h.draining, h.released_total), (2, 0, 2));
    assert_eq!(h.last_release.map(|s| s.site), Some(sites::DRAIN_EMIT));
    assert!(
        held >= pause / 2 && held < pause * 3,
        "held for the rest of the in-progress read ({held:?}), then freed"
    );
    assert_eq!(
        w.store.reads().len(),
        2,
        "only the two reads in progress at the abort ran; the queued windows were skipped"
    );
    // PRESERVE: the next GET reads the object
    *w.store.read_pause.lock().unwrap() = None;
    let mut next = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let d = drain(&mut next).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
}

// ---- s629p fix: a GET open waits for a draining stream slot instead of answering 503 at once

/// Opens a GET of `key` on `w`, lets it submit its read-ahead and start its store reads (its first window does not
/// arrive within 50 ms, the store's `read_pause` holding it), then drops it as an aborted client's GET is dropped: its
/// slot drains until those reads end.
async fn abort_mid_read(w: &World, ctx: &Arc<RequestContext>, key: &[u8]) -> Instant {
    let mut s = open(w, ctx, &whole(key)).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), s.next())
            .await
            .is_err(),
        "the read is still in progress"
    );
    drop(s);
    Instant::now()
}

/// s629p fix: a GET that finds every stream slot taken, one of them draining (an aborted GET's store read still runs),
/// waits for that slot to settle and is served; it is never refused, and it gets the slot only once the drain ended
/// (not early). A second GET at the same time is refused at once: one slot drains, so one caller may wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s629p_a_get_against_a_full_table_with_a_draining_slot_waits_for_it_and_is_served() {
    use crate::pipeline::read::sites;
    let pause = Duration::from_millis(400);
    let mut w = world_with(16, 1);
    w.engine.drain_wait = Duration::from_secs(10);
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 11);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &no_digest());
    *w.store.read_pause.lock().unwrap() = Some(pause);
    let aborted = abort_mid_read(&w, &ctx, b"obj").await;
    let h = w.engine.stream_holders();
    assert_eq!(
        (h.streams, h.free, h.draining),
        (1, 0, 1),
        "a full table, one slot draining"
    );
    let (waited, second) = tokio::join!(
        async {
            let got = open(&w, &ctx, &whole(b"obj")).await;
            (got, aborted.elapsed())
        },
        async {
            // DENY (waiters bounded): one slot drains and one caller already waits for it
            tokio::time::sleep(Duration::from_millis(20)).await;
            let at = Instant::now();
            let got = open(&w, &ctx, &whole(b"obj")).await;
            (got.map(|_| ()), at.elapsed())
        }
    );
    let (got, held) = waited;
    let mut s = got.expect("the GET waited for the drain and was never refused");
    assert!(
        held >= pause / 2,
        "it got the slot only once the in-progress read ended ({held:?}), not early"
    );
    assert!(held < pause * 4, "and soon after the drain ({held:?})");
    let h = w.engine.stream_holders();
    assert_eq!((h.acquired_total, h.released_total), (2, 1));
    assert_eq!(h.last_release.map(|s| s.site), Some(sites::DRAIN_EMIT));
    let (second, second_took) = second;
    assert!(matches!(second, Err(GetError::Backpressure)), "{second:?}");
    assert!(
        second_took < pause / 4,
        "the caller beyond the draining slots is refused at once ({second_took:?})"
    );
    // PRESERVE: the GET that waited reads the object
    *w.store.read_pause.lock().unwrap() = None;
    let d = drain(&mut s).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
}

/// s629p fix, DENY: the true reserve-exhausted case is unchanged. Every stream slot serves a live GET (none drains), so
/// a new GET is refused `Backpressure` (`ERR_RESERVE_EXHAUSTED`) at once, never after the drain wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s629p_a_full_table_with_every_stream_serving_is_refused_at_once() {
    let mut w = world_with(8, 2);
    w.engine.drain_wait = Duration::from_secs(10);
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 12);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &no_digest());
    let a = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let b = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    let h = w.engine.stream_holders();
    assert_eq!((h.free, h.serving(), h.draining), (0, 2, 0));
    let at = Instant::now();
    let e = open(&w, &ctx, &whole(b"obj")).await.unwrap_err();
    let took = at.elapsed();
    assert!(matches!(e, GetError::Backpressure), "{e:?}");
    assert_eq!(e.into_error().code(), err::ERR_RESERVE_EXHAUSTED);
    assert!(took < Duration::from_secs(1), "refused at once ({took:?})");
    drop((a, b));
}

/// s629p fix: the wait is bounded. A drain longer than the bound gives the same refusal (`Backpressure`) about one
/// bound after the open, not at once and not at the drain's end; the slot is still freed by the drain afterwards, and
/// the next GET reads (the refused waiter left nothing reserved).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s629p_a_drain_longer_than_the_bound_is_refused_after_the_bound() {
    let pause = Duration::from_millis(1_500);
    let bound = Duration::from_millis(150);
    let mut w = world_with(16, 1);
    w.engine.drain_wait = bound;
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 13);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &no_digest());
    *w.store.read_pause.lock().unwrap() = Some(pause);
    abort_mid_read(&w, &ctx, b"obj").await;
    let at = Instant::now();
    let e = open(&w, &ctx, &whole(b"obj")).await.unwrap_err();
    let took = at.elapsed();
    assert!(matches!(e, GetError::Backpressure), "{e:?}");
    assert_eq!(e.into_error().code(), err::ERR_RESERVE_EXHAUSTED);
    assert!(
        took >= bound && took < pause / 2,
        "refused after about the bound ({took:?}), not at the drain's end"
    );
    assert_eq!(
        w.engine.stream_holders().draining,
        1,
        "the slot still drains"
    );
    // PRESERVE: the drain frees the slot, and the next GET takes it with no wait
    until_streams_free(&w, 1).await;
    *w.store.read_pause.lock().unwrap() = None;
    let at = Instant::now();
    let mut next = open(&w, &ctx, &whole(b"obj")).await.unwrap();
    assert!(
        at.elapsed() < bound,
        "nothing left reserved for the refused waiter"
    );
    let d = drain(&mut next).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
}

/// s629p fix, cancellation: a GET dropped while it waits for a draining slot leaves no waiter counted and no slot
/// reserved. Once the drain ends the slot is free, and a new GET takes it at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s629p_a_get_cancelled_while_it_waits_leaks_no_slot() {
    let pause = Duration::from_millis(400);
    let mut w = world_with(16, 1);
    w.engine.drain_wait = Duration::from_secs(10);
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 14);
    put(&w, &ctx, BUCKET, b"obj", &bytes, &no_digest());
    *w.store.read_pause.lock().unwrap() = Some(pause);
    abort_mid_read(&w, &ctx, b"obj").await;
    // the waiting GET's caller goes away (the lb's Cancel) before the drain ends
    assert!(
        tokio::time::timeout(Duration::from_millis(50), open(&w, &ctx, &whole(b"obj")))
            .await
            .is_err(),
        "the GET was waiting"
    );
    until_streams_free(&w, 1).await;
    *w.store.read_pause.lock().unwrap() = None;
    let mut next = tokio::time::timeout(Duration::from_millis(100), open(&w, &ctx, &whole(b"obj")))
        .await
        .expect("a free slot is taken at once")
        .unwrap();
    let d = drain(&mut next).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
}

/// S4.3 max-object GET (MAJOR, XO 20 Nov; card row 45b: a 6158-part GET planned for 19-21 s before its first byte).
/// RED until fixed: the metadata round trips a GET makes before `get` returns its session (its first byte) do not grow
/// with the part count. Today the plan reads each part's root page and its directory entries one part at a time, so a
/// 400-part assembly costs about eight times the round trips of a 50-part one before any byte. PRESERVE: both still
/// read back whole and exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn red_an_assembly_gets_round_trips_before_its_first_byte_do_not_grow_with_its_parts() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let mut trips = Vec::new();
    for (key, count) in [(&b"mpu-50"[..], 50usize), (&b"mpu-400"[..], 400)] {
        let parts: Vec<Vec<u8>> = (0..count).map(|i| data(100, (i % 251) as u8)).collect();
        let all = parts.concat();
        put_assembly(&w, &ctx, key, &parts);
        let before = w.meta.trips();
        let mut s = open(&w, &ctx, &whole(key)).await.unwrap();
        trips.push((count, w.meta.trips() - before));
        let d = drain(&mut s).await;
        assert!(d.failure.is_none(), "{count} parts: {:?}", d.failure);
        assert_eq!(d.bytes, all, "{count} parts read back whole and exact");
    }
    let (small, large) = (trips[0], trips[1]);
    assert!(
        large.1 <= small.1,
        "metadata round trips before the first byte grow with the part count: {small:?} vs {large:?} (parts, trips)"
    );
}

// ---- S4.9 slice 1: a version reading records another key of its bucket owns (CP-009 dedup, single node)

/// The stored record at `k`, decoded (the harness's read of what was seeded).
fn stored<R: SnapshotRecord>(w: &World, scope: &MetadataScope, k: &R::Key) -> Option<R> {
    let key = snapshot_key::<R>(scope, k, Instant::now()).unwrap();
    w.meta
        .0
        .cells
        .lock()
        .unwrap()
        .get(&key)
        .map(|(v, body)| R::decode_body(body, *v).unwrap())
}

/// Moves the directory entries of `wr`'s `records` from `wr`'s object to `(owner_bucket, owner_key)` and writes each
/// record's RecordOwner `0x2B` row naming that object, as a dedup PUT of `wr`'s key that reused records the owner
/// wrote leaves them; with `pin_holder`, also the version pin `(record, Version, pin_holder)` on each.
fn owned_elsewhere(
    w: &World,
    wr: &Written,
    records: &[[u8; 16]],
    (owner_bucket, owner_key): (u8, &[u8]),
    pin_holder: Option<InternalGenerationId>,
) {
    for &r in records {
        let entry = stored::<RecordDirectoryEntry>(w, &wr.scope, &wr.dir(r)).unwrap();
        w.meta.remove::<RecordDirectoryEntry>(&wr.scope, &wr.dir(r));
        w.meta
            .put(&wr.scope, &dir_key(owner_bucket, owner_key, r), &entry);
        let record = RecordId::from_bytes(r).unwrap();
        w.meta.put(
            &wr.scope,
            &RecordOwnerKey { record },
            &RecordOwner {
                record_id: r.to_vec(),
                bucket_id: bucket_id(owner_bucket).as_bytes().to_vec(),
                key: owner_key.to_vec(),
                generation: fresh().to_vec(),
                staging_lease: fresh().to_vec(),
            },
        );
        if let Some(holder) = pin_holder {
            w.meta.put(
                &wr.scope,
                &RecordPinKey {
                    record,
                    kind: PinKind::Version,
                    holder: *holder.as_bytes(),
                },
                &RecordPin {
                    live_generation_at_pin: 1,
                    created_ns: 1,
                    expires_ns: None,
                },
            );
        }
    }
}

/// S4.9 slice 1 ALLOW: a version whose records another key of its bucket owns (their entries under the owner's object,
/// found through their RecordOwner rows) and that holds its version pin on each reads back whole, and a range across
/// two of them, byte-exact. PRESERVE: the extra reads run only on a directory miss (three batch reads in the GET's
/// snapshot: owner rows, the owner's entries, the pins); a version with every entry under its own object makes none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allow_s49_a_version_reading_another_keys_records_with_its_pins_reads_byte_exact() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 41);
    let plain = put(
        &w,
        &ctx,
        BUCKET,
        b"plain",
        &data(25_000, 42),
        &Opts::default(),
    );
    let before = w.meta.trips();
    let d = drain(&mut open(&w, &ctx, &whole(b"plain")).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    let plain_trips = w.meta.trips() - before;
    assert_eq!(plain.records.len(), 3);
    let wr = put(&w, &ctx, BUCKET, b"reuser", &bytes, &Opts::default());
    // two of the three records are the owner's; the third is the reuser's own
    owned_elsewhere(
        &w,
        &wr,
        &wr.records[..2],
        (BUCKET, b"owner"),
        Some(wr.generation),
    );
    let before = w.meta.trips();
    let d = drain(&mut open(&w, &ctx, &whole(b"reuser")).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes, "the reused records read byte-exact");
    assert_eq!(
        w.meta.trips() - before,
        plain_trips + 3,
        "a miss costs three batch reads; a version with no miss none"
    );
    let d = drain(
        &mut open(
            &w,
            &ctx,
            &get_req(
                BUCKET,
                b"reuser",
                VersionSelector::Current,
                range(9_000, 21_000),
            ),
        )
        .await
        .unwrap(),
    )
    .await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(
        d.bytes,
        bytes[9_000..21_000],
        "a range across two reused records"
    );
}

/// S4.9 slice 1 DENY (SEAM-05 owner nv-stx's binding deny test): a version that does not hold its version pin on a
/// record another key of its bucket owns (no pin, or only another version's pin) gets the normal directory-miss
/// answer, never bytes, and nothing is read from the store.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_s49_a_version_without_its_pin_on_another_keys_record_gets_the_directory_miss() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 43);
    let wr = put(&w, &ctx, BUCKET, b"reuser", &bytes, &Opts::default());
    let other_version = InternalGenerationId::from_bytes(fresh()).unwrap();
    for (what, holder) in [
        ("no pin", None),
        ("another version's pin", Some(other_version)),
    ] {
        owned_elsewhere(&w, &wr, &wr.records[1..2], (BUCKET, b"owner"), holder);
        let reads = w.store.reads().len();
        let e = open(&w, &ctx, &whole(b"reuser")).await.unwrap_err();
        assert!(
            matches!(e, GetError::Integrity(Integrity::DirectoryMissing)),
            "{what}: {e:?}"
        );
        assert_eq!(e.into_error().code(), io::IO_INTEGRITY_FAILURE, "{what}");
        assert_eq!(w.store.reads().len(), reads, "{what}: no record read");
        // the entry back under the reuser's object, for the next case
        let entry = stored::<RecordDirectoryEntry>(
            &w,
            &wr.scope,
            &dir_key(BUCKET, b"owner", wr.records[1]),
        )
        .unwrap();
        w.meta
            .remove::<RecordDirectoryEntry>(&wr.scope, &dir_key(BUCKET, b"owner", wr.records[1]));
        w.meta.put(&wr.scope, &wr.dir(wr.records[1]), &entry);
    }
    // PRESERVE: with the entry back under its own object the version reads
    let d = drain(&mut open(&w, &ctx, &whole(b"reuser")).await.unwrap()).await;
    assert!(d.failure.is_none(), "{:?}", d.failure);
    assert_eq!(d.bytes, bytes);
}

/// S4.9 slice 1 DENY (SEAM-05 INV-IO-14; slice 1 reuses within one bucket): a RecordOwner row naming an object in
/// another bucket of the namespace is never followed, even with this version's pin: the normal directory miss, and
/// nothing read from the store.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_s49_an_owner_in_another_bucket_is_a_directory_miss() {
    let w = world();
    let ctx = context(NS_A, BUCKET);
    let bytes = data(25_000, 44);
    let wr = put(&w, &ctx, BUCKET, b"reuser", &bytes, &Opts::default());
    owned_elsewhere(
        &w,
        &wr,
        &wr.records[..1],
        (OTHER_BUCKET, b"owner"),
        Some(wr.generation),
    );
    let reads = w.store.reads().len();
    let e = open(&w, &ctx, &whole(b"reuser")).await.unwrap_err();
    assert!(
        matches!(e, GetError::Integrity(Integrity::DirectoryMissing)),
        "{e:?}"
    );
    assert_eq!(w.store.reads().len(), reads, "no record read");
}
