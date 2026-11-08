//! D36 rule (a) for the GET wiring (X5-c3, plan M5): once a GET is planned, streaming it allocates nothing per record.
//! Streaming a 16-record object must allocate no more than streaming a 2-record one: the read path, the kernel leases
//! (pooled slots), the sealed verifier, the narrowing and the session's credit-bounded submits all reuse what exists.
//! The plan itself (the snapshot's decoded records, the window list) is per GET and is not counted. A current-thread
//! runtime keeps every stage on the counting thread. The doubles are fed through public trait APIs only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_alloc_count::{CountingAlloc, count};
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{
    EncodedRecord, EncodedStore, PfError, ReadRequest, StoreOps, StoreScope, StoredRange,
    VerifiedBlocks, WriteBatch,
};
use nv_stx_errors::{Deadline, NvStxError, err};
use nv_stx_format::crc32c::crc32c;
use nv_stx_format::locator::{RecordLocatorV1, encode_locator};
use nv_stx_format::manifest::{
    AuthTagPolicy, Entries, LEAF_RECORD_KIND_DATA, LeafEntry, ManifestPageV1, encode_manifest_page,
};
use nv_stx_format::record::{RecordHeaderV1, RecordKind};
use nv_stx_format::segment::FIRST_RECORD_OFFSET;
use nv_stx_kernel::authority::{
    AuthenticatedNamespaceAuthority, LocalService, OwnedBucket, RequestParts, mint_request_context,
};
use nv_stx_kernel::resources::buffers::{HostPool, PoolConfig};
use nv_stx_metadata::authority::{
    ManifestPageKey, MdError, MetadataScope, ObjectHeadKey, ObjectVersionKey, ReadSnapshot,
    RecordDirectoryKey, ScopePurpose, SnapshotRecord, VersionReleaseRowKey, Versioned,
    snapshot_key, snapshot_scope,
};
use nv_stx_metadata::records::publication::{
    DIGEST_ALG_SHA256, EntryKind, HeadSummary, ManifestRootRef, ObjectHead, ObjectVersion,
    PublicVersionKind, ReleaseStateCode, Representation, VersionReleaseRow,
};
use nv_stx_metadata::records::record_directory::{
    ManifestPageBody, Placement, ProtectionState, RecordDirectoryEntry, RecordRepresentation,
    ReprTag,
};
use nv_stx_object_io::pipeline::engine::{GetRequest, VersionSelector};
use nv_stx_object_io::pipeline::get::{GetEngine, SnapshotSource};
use nv_stx_object_io::pipeline::read::ReadConfig;
use nv_stx_object_io::pipeline::stage::DEFAULT_RESPAWN;
use nv_stx_types::ByteRange;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BucketContext, BucketEncryptionSummary, EncryptionSummary,
    EndpointBinding, OperationCode, RequestContext, StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, BucketGeneration, CredentialGeneration, EndpointGeneration,
    ExecutionGeneration, NamespaceEpoch, PipelineGeneration, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::id::{
    AdmissionId, AllocationId, BucketEncryptionProfileId, BucketId, ClusterId, CredentialId,
    EndpointId, InternalGenerationId, ManifestId, NamespaceId, NamespaceProfileId, NodeId,
    PrincipalId, RecordId, RequestId, ScopedCapabilityId, SecurityDomainId, TenantId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
use nv_stx_types::repr::{CHUNKING_RAW_FRAMING, COMPRESSION_NONE, ENCRYPTION_NONE};
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

const RECORD: usize = 4096;
const DOMAIN: [u8; 16] = [15; 16];
const ALLOCATION: [u8; 16] = [21; 16];

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
    }
}

fn context() -> Arc<RequestContext> {
    let issuer = ServiceInstanceRef {
        node: NodeId::from_bytes([8; 16]).unwrap(),
        role: ServiceRole::Storage,
    };
    let authority = AuthenticatedNamespaceAuthority::for_test(
        ns(),
        Some(EndpointBinding {
            endpoint: EndpointId::from_bytes([5; 16]).unwrap(),
            generation: EndpointGeneration::new(1).unwrap(),
        }),
        PrincipalContext {
            principal: PrincipalId::from_bytes([6; 16]).unwrap(),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(TenantId::from_bytes([1; 16]).unwrap()),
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
    );
    let local = LocalService {
        issuer,
        admission: AdmissionRef {
            admission: AdmissionId::from_bytes([10; 16]).unwrap(),
            generation: AdmissionGeneration::new(1).unwrap(),
            service: issuer,
        },
    };
    let bucket = BucketId::from_bytes([3; 16]).unwrap();
    mint_request_context(
        &authority,
        &local,
        RequestParts {
            request_id: RequestId::from_bytes([11; 16]).unwrap(),
            target_scope: ns(),
            operation: OperationCode(1),
            access: AccessClass::Read,
            bucket: Some(OwnedBucket {
                scope: BucketScope { ns: ns(), bucket },
                context: BucketContext {
                    bucket,
                    bucket_generation: BucketGeneration::new(1).unwrap(),
                    pipeline_generation: PipelineGeneration::new(1).unwrap(),
                    deduplication: Selection::None,
                    compression: Selection::None,
                    encryption: BucketEncryptionSummary {
                        id: BucketEncryptionProfileId::from_bytes([14; 16]).unwrap(),
                        mode: EncryptionSummary::None,
                        security_domain: SecurityDomainId::from_bytes(DOMAIN).unwrap(),
                    },
                },
            }),
            object: None,
            authorized_range: None,
            writer: None,
            placement: None,
            deadline: Deadline::after(Instant::now(), Duration::from_secs(60)),
        },
    )
    .unwrap()
}

/// Encoded key → (`schema_version`, body bytes).
type Cells = BTreeMap<Vec<u8>, (u16, Vec<u8>)>;

#[derive(Clone, Default)]
struct MemMeta(Arc<Mutex<Cells>>);

impl MemMeta {
    fn put<R: SnapshotRecord>(&self, scope: &MetadataScope, k: &R::Key, v: &R) {
        let mut body = Vec::new();
        v.encode_body(&mut body).unwrap();
        self.0.lock().unwrap().insert(
            snapshot_key::<R>(scope, k, Instant::now()).unwrap(),
            (R::SCHEMA_VERSION, body),
        );
    }
}

struct MemSnap {
    scope: MetadataScope,
    cells: Cells,
}

impl ReadSnapshot for MemSnap {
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
        let out = snapshot_key::<R>(&self.scope, k, Instant::now()).and_then(|key| {
            match self.cells.get(&key) {
                None => Ok(None),
                Some((v, body)) => R::decode_body(body, *v).map(|record| {
                    Some(Versioned {
                        record,
                        revision: 1,
                    })
                }),
            }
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
        let snap = snapshot_scope(scope, None, Instant::now()).map(|scope| MemSnap {
            scope,
            cells: self.0.lock().unwrap().clone(),
        });
        async move { snap }
    }
}

/// An `EncodedStore` that allocates nothing per read (no log; an empty-TLV header clones without allocating).
/// Record ID → (the header `read_record` returns, the stored payload, its block table computed once at put time).
type Records = HashMap<[u8; 16], (RecordHeaderV1, Vec<u8>, Vec<u32>)>;

#[derive(Default)]
struct MemStore(Mutex<Records>);

impl MemStore {
    fn read_into<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        scope.ops.check(StoreOps::READ)?;
        let recs = self.0.lock().unwrap();
        let (header, payload, table) = recs.get(req.record_id.as_bytes()).unwrap();
        let stored = payload.len() as u64;
        // Rule (SEAM-04 §3.17 step 4, 0.12), as CP-014 does: a range read is its covering block window with the
        // table's CRCs
        let (window, blocks) = match req.range {
            None => (
                StoredRange {
                    start: 0,
                    len: stored,
                },
                None,
            ),
            Some(r) => {
                let cbs = header.check_block_size;
                let w = r.covering_window(cbs, stored)?;
                let first = w.start / u64::from(cbs);
                let count = w.len.div_ceil(u64::from(cbs)) as usize;
                let crcs = &table[first as usize..first as usize + count];
                (w, Some(VerifiedBlocks::from_table(cbs, first, crcs)?))
            }
        };
        let (out, _) = buf.split_at_mut(window.len as usize);
        out.copy_from_slice(&payload[window.start as usize..(window.start + window.len) as usize]);
        Ok(EncodedRecord {
            header: header.clone(),
            payload: out,
            verified: window,
            blocks,
        })
    }
}

async fn drain(s: &mut nv_stx_object_io::pipeline::get::GetSession) -> u64 {
    let mut n = 0u64;
    while let Some(v) = s.next().await {
        n += v.unwrap().view().len() as u64;
    }
    n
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
        let out = self.read_into(scope, req, buf);
        async move { out }
    }
}

fn id(tag: u8, i: usize) -> [u8; 16] {
    let mut b = [tag; 16];
    b[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
    b
}

/// Publishes an object of `records` records of `record_len` bytes under key `key`.
fn publish(
    meta: &MemMeta,
    store: &MemStore,
    ctx: &RequestContext,
    key: &[u8],
    records: usize,
    record_len: usize,
) {
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let s = ctx.scope();
    let tag = key[0];
    let locator = encode_locator(&RecordLocatorV1 {
        span_len: 65_536,
        offset: FIRST_RECORD_OFFSET,
        segment_generation: 1,
        pool_id: [30; 16],
        allocation_id: ALLOCATION,
        segment_id: [31; 16],
        prefix_crc: 0,
    })
    .unwrap();
    // D37 K2: the object's pages and directory entries sit in its own group, where the GET reads them
    let bucket = BucketId::from_bytes([3; 16]).unwrap();
    let okey = ObjectKey::from_wire_bytes(key).unwrap();
    let mut leaves = Vec::new();
    let mut all = Vec::new();
    for i in 0..records {
        let record = id(tag, i);
        let bytes: Vec<u8> = (0..record_len).map(|j| (j + i) as u8).collect();
        let table: Vec<u32> = bytes.chunks(4096).map(crc32c).collect();
        all.extend_from_slice(&bytes);
        let header = RecordHeaderV1 {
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
            security_domain: DOMAIN,
            record_id: record,
            allocation_id: ALLOCATION,
            allocation_generation: 1,
            segment_generation: 1,
            logical_length: record_len as u64,
            stored_length: record_len as u64,
            check_block_size: 4096,
            record_sequence: i as u64,
            staging_lease_id: [40; 16],
            tlvs: Vec::new(),
        };
        let tag_of = |code: u16| {
            Some(ReprTag {
                code: u32::from(code),
                version: 0,
            })
        };
        meta.put(
            &scope,
            &RecordDirectoryKey {
                bucket,
                key: okey.clone(),
                record: RecordId::from_bytes(record).unwrap(),
            },
            &RecordDirectoryEntry {
                record_id: record.to_vec(),
                security_domain: DOMAIN.to_vec(),
                representation: Some(RecordRepresentation {
                    compression: tag_of(COMPRESSION_NONE),
                    encryption: tag_of(ENCRYPTION_NONE),
                    chunking: tag_of(CHUNKING_RAW_FRAMING),
                    representation_version: 1,
                    checksum_code: 1,
                }),
                logical_length: record_len as u64,
                stored_length: record_len as u64,
                placements: vec![Placement {
                    node_id: [8; 16].to_vec(),
                    pool_id: [30; 16].to_vec(),
                    locator: locator.to_vec(),
                    placement_generation: 1,
                    allocation_generation: 1,
                    flush_profile: 1,
                    qualification: 1,
                    writer_epoch: 1,
                }],
                protection_state: ProtectionState::Protected as i32,
                live_generation: 1,
                payload_crc32c: crc32c(&bytes),
                ..Default::default()
            },
        );
        store
            .0
            .lock()
            .unwrap()
            .insert(record, (header, bytes, table));
        leaves.push(LeafEntry {
            logical_offset: (i * record_len) as u64,
            logical_length: record_len as u64,
            record_id: record,
            record_logical_offset: 0,
            record_logical_length: record_len as u64,
            record_kind: LEAF_RECORD_KIND_DATA,
        });
    }
    let len = all.len() as u64;
    let manifest = id(tag ^ 0x80, 0);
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
    let sha = |b: &[u8]| {
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
            .as_ref()
            .to_vec()
    };
    let root = ManifestRootRef {
        manifest_id: manifest.to_vec(),
        page_count: 1,
        root_digest: sha(&page),
        page_format_version: 1,
    };
    meta.put(
        &scope,
        &ManifestPageKey {
            bucket,
            key: okey.clone(),
            manifest: ManifestId::from_bytes(manifest).unwrap(),
            page: 0,
        },
        &ManifestPageBody::new(page).unwrap(),
    );
    let generation = InternalGenerationId::from_bytes(id(tag ^ 0x40, 0)).unwrap();
    meta.put(
        &scope,
        &ObjectVersionKey {
            bucket,
            key: okey.clone(),
            generation,
        },
        &ObjectVersion {
            generation: generation.as_bytes().to_vec(),
            version_seq: 1,
            public_version: PublicVersionKind::Versioned as i32,
            kind: EntryKind::Object as i32,
            commit_id: id(tag ^ 0x20, 0).to_vec(),
            logical_length: len,
            manifest_root: Some(root.clone()),
            representation: Some(Representation {
                encryption_profile: [14; 16].to_vec(),
                pipeline_digest_alg: DIGEST_ALG_SHA256,
                pipeline_digest: vec![7; 32],
                record_format_version: 1,
            }),
            policy_generation: 4,
            owner_principal: [6; 16].to_vec(),
            // the whole-object digest runs on the streaming path too
            payload_sha256: sha(&all),
            ..Default::default()
        },
    );
    meta.put(
        &scope,
        &ObjectHeadKey {
            bucket,
            key: okey.clone(),
        },
        &ObjectHead {
            current: generation.as_bytes().to_vec(),
            current_kind: EntryKind::Object as i32,
            last_version_seq: 1,
            manifest_root: Some(root),
            summary: Some(HeadSummary {
                logical_length: len,
                ..Default::default()
            }),
            head_revision: 1,
            last_commit_id: id(tag ^ 0x20, 0).to_vec(),
            ..Default::default()
        },
    );
    meta.put(
        &scope,
        &VersionReleaseRowKey {
            bucket,
            key: okey,
            generation,
        },
        &VersionReleaseRow {
            release_state: ReleaseStateCode::Released as i32,
            ..Default::default()
        },
    );
}

#[test]
fn streaming_a_get_allocates_nothing_per_record() {
    // positive control: the counting allocator is installed in this binary
    let (_, on) = count(|| Box::new(1u64));
    assert!(on.allocs >= 1, "harness: allocator not installed");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime (harness)");
    let _guard = rt.enter();
    let meta = MemMeta::default();
    let store = Arc::new(MemStore::default());
    let ctx = context();
    publish(&meta, &store, &ctx, b"a2", 2, RECORD);
    publish(&meta, &store, &ctx, b"b16", 16, RECORD);
    let pool = HostPool::new(PoolConfig {
        slots: 8,
        slot_bytes: RECORD as u64,
        align: 64,
    })
    .unwrap();
    let engine = GetEngine::start(
        meta,
        store,
        pool,
        ReadConfig {
            read_workers: 2,
            verify_workers: 2,
            decode_workers: 1,
            depth: 4,
            max_streams: 2,
            readahead: 3,
            respawn: DEFAULT_RESPAWN,
        },
    );
    let scope = StoreScope {
        capability: ScopedCapabilityId::from_bytes([20; 16]).unwrap(),
        tenant: ctx.scope().tenant,
        namespace: ctx.scope().namespace,
        allocation: AllocationId::from_bytes(ALLOCATION).unwrap(),
        allocation_generation: 1,
        ops: StoreOps::READ,
        writer_epoch: None,
    };
    let exec = ExecutionGeneration::new(1).unwrap();
    // plans outside the count, streaming inside it
    let stream = |key: &[u8], records: usize| {
        let req = GetRequest {
            bucket: BucketId::from_bytes([3; 16]).unwrap(),
            key: ObjectKey::from_wire_bytes(key).unwrap(),
            version: VersionSelector::Current,
            range: None.into(),
        };
        let mut session = rt
            .block_on(engine.get(Arc::clone(&ctx), &req, scope.clone(), exec))
            .unwrap();
        let (bytes, stats) = count(|| rt.block_on(drain(&mut session)));
        assert_eq!(bytes, (records * RECORD) as u64, "every record came back");
        stats.allocs + stats.reallocs
    };
    // warm up: first-use allocations, and every channel's message index past several of tokio's 32-slot block
    // boundaries, so the channels recycle their blocks instead of allocating new ones
    for _ in 0..12 {
        stream(b"b16", 16);
        stream(b"a2", 2);
    }
    // then the same number of GETs of 2 and of 16 records: anything per record would show as growth
    let small: u64 = (0..8).map(|_| stream(b"a2", 2)).sum();
    let large: u64 = (0..8).map(|_| stream(b"b16", 16)).sum();
    assert!(
        large <= small,
        "allocations grew with the record count: {small} for 2 records, {large} for 16"
    );
}

/// X5-c4 (SEAM-04 0.12): block-level sub-record ranges stream with no allocation per window either. One record per
/// object; a range `[1, len − 1)` of a 2 MiB record reads 2 windows of at most 1 MiB (`MAX_READ_WINDOW`), of a 16 MiB
/// record 16 windows. Each window carries its `VerifiedBlocks` inline (`Copy`) through the read and verify stages, is
/// checked against its covering window, verified through `CheckRange::Blocks` and narrowed. The same number of GETs of
/// each: anything per window would show as growth. The pool's slots are 16 MiB (records must fit a slot, nv-stx's
/// option (b)); only the touched first MiB of each is ever written.
#[test]
fn streaming_a_sub_record_range_allocates_nothing_per_window() {
    let (_, on) = count(|| Box::new(1u64));
    assert!(on.allocs >= 1, "harness: allocator not installed");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime (harness)");
    let _guard = rt.enter();
    let meta = MemMeta::default();
    let store = Arc::new(MemStore::default());
    let ctx = context();
    const MIB: usize = 1 << 20;
    // `publish` derives every ID from the key's first byte: the two keys must differ there
    publish(&meta, &store, &ctx, b"w2", 1, 2 * MIB);
    publish(&meta, &store, &ctx, b"x16", 1, 16 * MIB);
    let pool = HostPool::new(PoolConfig {
        slots: 8,
        slot_bytes: 16 * MIB as u64,
        align: 64,
    })
    .unwrap();
    let engine = GetEngine::start(
        meta,
        store,
        pool,
        ReadConfig {
            read_workers: 2,
            verify_workers: 2,
            decode_workers: 1,
            depth: 4,
            max_streams: 2,
            readahead: 3,
            respawn: DEFAULT_RESPAWN,
        },
    );
    let scope = StoreScope {
        capability: ScopedCapabilityId::from_bytes([20; 16]).unwrap(),
        tenant: ctx.scope().tenant,
        namespace: ctx.scope().namespace,
        allocation: AllocationId::from_bytes(ALLOCATION).unwrap(),
        allocation_generation: 1,
        ops: StoreOps::READ,
        writer_epoch: None,
    };
    let exec = ExecutionGeneration::new(1).unwrap();
    let stream = |key: &[u8], len: usize| {
        let req = GetRequest {
            bucket: BucketId::from_bytes([3; 16]).unwrap(),
            key: ObjectKey::from_wire_bytes(key).unwrap(),
            version: VersionSelector::Current,
            range: ByteRange::new(1, len as u64 - 1).into(),
        };
        let mut session = rt
            .block_on(engine.get(Arc::clone(&ctx), &req, scope.clone(), exec))
            .unwrap();
        let (bytes, stats) = count(|| rt.block_on(drain(&mut session)));
        assert_eq!(bytes, len as u64 - 2, "the exact range came back");
        stats.allocs + stats.reallocs
    };
    for _ in 0..12 {
        stream(b"x16", 16 * MIB);
        stream(b"w2", 2 * MIB);
    }
    let small: u64 = (0..8).map(|_| stream(b"w2", 2 * MIB)).sum();
    let large: u64 = (0..8).map(|_| stream(b"x16", 16 * MIB)).sum();
    assert!(
        large <= small,
        "allocations grew with the window count: {small} for 2 windows, {large} for 16"
    );
}
