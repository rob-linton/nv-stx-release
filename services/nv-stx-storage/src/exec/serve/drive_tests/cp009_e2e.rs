//! S4.9 slice 1, end to end (`provider-cp-009` builds, so `default` and `generic`): CP-009 dedup on PUT over a real
//! CP-014 pool, the real PUT session (`PutSession::begin_deduped`), object-io's `MdReuse` over the in-memory metadata
//! store, the real publication and GET engine, and the retire of superseded versions. The fingerprints come from
//! storage's one keyed function ([`keyed_fingerprint`], through [`TestFingerprinter`] under a key the test chooses);
//! the KMS lease path is `fingerprint_key`'s and is not exercised here.
//!
//! Oracles: the bodies are the test's own bytes; "reused" is the record IDs each manifest names and the rows the
//! metadata store holds (RecordDirectory hint, RecordPin rows), read back with plain gets, never the session's word.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nv_stx_cp_014_xfs_store::store::{BaselineRepr, XfsStore, XfsStoreConfig};
use nv_stx_errors::{Deadline, NvStxError, err};
use nv_stx_format::desc::{FlushProfile, Qualification};
use nv_stx_format::record::ReprRegistry;
use nv_stx_metadata::authority::{
    GuardedTxn, MetadataAuthority, MetadataScope, RecordDirectoryKey, RecordPinKey, ScopePurpose,
    TxnOptions,
};
use nv_stx_metadata::records::fingerprint_index::FingerprintIndexEntry;
use nv_stx_metadata::records::record_directory::{
    PinKind, ProtectionState, RecordDirectoryEntry, RecordPin,
};
use nv_stx_object_io::pipeline::dedup::{
    DedupRows, Fingerprint, MdReuse, RecordFingerprinter, index_fresh,
};
use nv_stx_object_io::pipeline::engine::{EngineLimits, GetRequest, VersionSelector};
use nv_stx_object_io::pipeline::get::{GetEngine, GetError};
use nv_stx_object_io::pipeline::publication::{PublishRequest, publish};
use nv_stx_object_io::pipeline::put::{PutReady, PutSession};
use nv_stx_object_io::pipeline::read::ReadConfig;
use nv_stx_object_io::pipeline::reclaim::{Superseded, retire};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary, RequestContext};
use nv_stx_types::generation::ExecutionGeneration;
use nv_stx_types::id::{
    AuditEventId, BucketId, CommitId, InternalGenerationId, ManifestId, NodeId, OutboxEventId,
    RecordId, SecurityDomainId, StagingLeaseId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::profile::{
    BUILTIN_CP009_CHUNKING, BUILTIN_CP009_PROVIDER, DedupSelection, Selection,
};
use nv_stx_types::scope::NamespaceScope;

use super::{
    CAP, Ids, PoolData, Root, SegIds, Snaps, publish_request_default, put_req, read_scopes,
    store_scope_only, write_scopes,
};
use crate::drives::{DriveConfig, DriveSet};
use crate::exec::audit_sealer::run_tests::{Mem, ctx_for_dedup, tid};
use crate::exec::serve::{Allocation, placement};
use crate::fingerprint_key::{TestFingerprinter, keyed_fingerprint};

/// 256 KiB records: several per object, all on one manifest page.
const RECORD: u64 = 256 << 10;
/// The security domain of every bucket here.
const SD: u8 = 0x0F;

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: tid(0x01),
        namespace: tid(0x02),
    }
}

fn sd_id() -> SecurityDomainId {
    tid(SD)
}

fn bucket_a() -> BucketId {
    tid(0x0D)
}

fn dedup() -> Selection<DedupSelection> {
    Selection::Selected(
        DedupSelection::new(BUILTIN_CP009_PROVIDER, BUILTIN_CP009_CHUNKING).unwrap(),
    )
}

/// A dedup bucket `bucket` of `scope` (raw, unencrypted).
fn ctx_in(scope: NamespaceScope, bucket: BucketId) -> Arc<RequestContext> {
    ctx_for_dedup(
        scope,
        bucket,
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::None,
            security_domain: tid(SD),
        },
        Selection::None,
        dedup(),
    )
}

/// One real CP-014 pool over a fresh plain directory (named by `tag`) holding one allocation of each of `scopes`.
struct Bed {
    _root: Root,
    set: Arc<DriveSet<XfsStore>>,
    pools: Vec<PoolData>,
}

fn bed(tag: &str, scopes: &[NamespaceScope]) -> Bed {
    use nv_stx_cp_014_xfs_store::lane::allocation_dir;
    use nv_stx_format::desc::{
        AllocationDescriptorV1, AllocationState, encode_allocation_descriptor,
    };
    let pool_id = [0x95; 16];
    let path = std::env::temp_dir().join(format!("nvstx-cp009-pool-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    let mut allocations = Vec::new();
    for (i, scope) in scopes.iter().enumerate() {
        let mut alloc = [0xA5; 16];
        alloc[15] = u8::try_from(i).unwrap();
        std::fs::create_dir_all(path.join(allocation_dir(&alloc))).unwrap();
        let a = Allocation {
            tenant: *scope.tenant.as_bytes(),
            namespace: *scope.namespace.as_bytes(),
            id: alloc,
            generation: 1,
            gate: Arc::new(placement::WriteGate::new(Ok(()), Instant::now())),
        };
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
        allocations.push(a);
    }
    std::fs::create_dir(path.join("t")).unwrap();
    let store = store_at(&path, pool_id, Arc::new(BaselineRepr));
    let set = Arc::new(DriveSet::new(vec![store], DriveConfig::GENERIC).unwrap());
    for a in &allocations {
        set.bind_allocation(a.id, pool_id).unwrap();
    }
    Bed {
        _root: Root(path),
        set,
        pools: vec![PoolData {
            id: pool_id,
            allocations,
            placement: None,
        }],
    }
}

fn store_at(path: &Path, pool_id: [u8; 16], repr: Arc<dyn ReprRegistry + Send + Sync>) -> XfsStore {
    let root = std::os::fd::OwnedFd::from(std::fs::File::open(path).unwrap());
    let segment_source: Arc<dyn nv_stx_cp_014_xfs_store::store::SegmentIdSource> =
        Arc::new(SegIds(AtomicU64::new(0)));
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
            target_size_bytes: 1 << 26,
            first_segment_generation: 1,
        },
        segment_source,
        repr,
    )
}

fn engine(md: Mem, b: &Bed) -> GetEngine<Snaps> {
    let slots = nv_stx_kernel::resources::buffers::HostPool::new(
        nv_stx_kernel::resources::buffers::PoolConfig {
            slots: 8,
            slot_bytes: crate::pools::GET_SLOT_BYTES,
            align: 64,
        },
    )
    .unwrap();
    GetEngine::start(
        Snaps(md, None),
        Arc::clone(&b.set),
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
    )
}

fn copy_of(md: &Mem) -> Mem {
    let m = Mem::default();
    *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
    m
}

fn limits() -> EngineLimits {
    EngineLimits {
        record_size: RECORD,
        ..EngineLimits::DEFAULT
    }
}

fn generation(n: u8) -> InternalGenerationId {
    InternalGenerationId::from_bytes([0x11 + n; 16]).unwrap()
}

fn md_scope(ctx: &RequestContext) -> MetadataScope {
    MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap()
}

/// `n` pseudo-random bytes from `seed` (xorshift64: no two records of a body, nor two seeds, share bytes).
fn body(n: usize, seed: u8) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15_u64 ^ u64::from(seed);
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A session of a dedup PUT of `len` bytes at `key` in `ctx`'s bucket under IDs drawn from `n`: its reuse lookup reads
/// the bed's READ scope of `ctx`'s namespace.
fn begin<'s>(
    b: &'s Bed,
    ctx: &Arc<RequestContext>,
    md: &'s Mem,
    key: &[u8],
    len: usize,
    n: u8,
    fp: Arc<dyn RecordFingerprinter>,
) -> Result<
    (
        PutSession<'s, DriveSet<XfsStore>>,
        nv_stx_object_io::pipeline::engine::PutRequest,
    ),
    NvStxError,
> {
    let home = write_scopes(&b.pools, ctx, CAP).unwrap()[0].1.clone();
    let mut req = put_req(len as u64, key);
    req.bucket = ctx.bucket().unwrap().bucket;
    req.generation = generation(n);
    let read = vec![store_scope_only(&b.pools[0], ctx)];
    let lookup = MdReuse::new(md, md_scope(ctx), &*b.set, read, 1, Box::new(mint));
    let s = PutSession::begin_deduped(
        ctx,
        &*b.set,
        home,
        &req,
        &limits(),
        StagingLeaseId::from_bytes([0x41 + n; 16]).unwrap(),
        fp,
        Box::new(lookup),
    )?;
    Ok((s, req))
}

/// Writes `data` through a dedup session (as [`begin`]) and finishes it, unpublished.
async fn write_all(
    b: &Bed,
    ctx: &Arc<RequestContext>,
    md: &Mem,
    key: &[u8],
    data: &[u8],
    n: u8,
    fp: Arc<dyn RecordFingerprinter>,
) -> (PutReady, nv_stx_object_io::pipeline::engine::PutRequest) {
    let (mut s, req) = begin(b, ctx, md, key, data.len(), n, fp).unwrap();
    let mut rids = Ids(0xC5 + n, 0);
    for w in data.chunks(100_000) {
        s.write(w, &mut rids).await.unwrap();
    }
    (s.finish().unwrap(), req)
}

/// [`write_all`], then the publication with its dedup rows, then the FingerprintIndex insert: the PUT's dedup rows.
async fn put_dedup(
    b: &Bed,
    ctx: &Arc<RequestContext>,
    md: &Mem,
    key: &[u8],
    data: &[u8],
    n: u8,
    fp: Arc<dyn RecordFingerprinter>,
) -> DedupRows {
    let (ready, req) = write_all(b, ctx, md, key, data, n, fp).await;
    let sha = *ready.sha256().expect("whole digest");
    let verdict = ready
        .verdict(commit_of(n), [0x5A; 16], data.len() as u64, &sha)
        .unwrap();
    publish(
        md,
        &PublishRequest {
            commit_id: commit_of(n),
            manifest_id: ManifestId::from_bytes([0x71 + n; 16]).unwrap(),
            receipts: ready.receipts(),
            key_refs: ready.key_refs(),
            inline: ready.inline(),
            etag: b"\"e\"".to_vec(),
            committed_at_ns: 1,
            audit_event_id: AuditEventId::from_bytes([0xA3 + n; 16]).unwrap(),
            outbox_event_id: OutboxEventId::from_bytes([0x22 + 4 * n; 16]).unwrap(),
            handoff_event_id: OutboxEventId::from_bytes([0x23 + 4 * n; 16]).unwrap(),
            staged_event_id: Some(OutboxEventId::from_bytes([0x24 + 4 * n; 16]).unwrap()),
            dedup: ready.dedup(),
            ..publish_request_default(ctx, &req, &verdict)
        },
    )
    .await
    .unwrap();
    let rows = ready.dedup().expect("a dedup PUT has rows").clone();
    index_fresh(
        md,
        &md_scope(ctx),
        ctx.bucket().unwrap().bucket,
        sd_id(),
        &rows.fresh,
        &mint,
    )
    .await;
    rows
}

/// Commits `t` (it publishes no object) under a standalone marker of a fresh id.
async fn commit_standalone<T: GuardedTxn>(t: T) {
    let id = mint().unwrap();
    nv_stx_metadata::authority::commit_placed(
        t,
        nv_stx_metadata::authority::MarkerPut::standalone,
        nv_stx_metadata::records::publication::PublicationMarker {
            commit_id: id.as_bytes().to_vec(),
            outcome: nv_stx_metadata::records::publication::MarkerOutcome::Committed as i32,
            bucket_id: bucket_a().as_bytes().to_vec(),
            key: Vec::new(),
            generation: id.as_bytes().to_vec(),
            expires_after_ns: 0,
        },
    )
    .await
    .unwrap();
}

/// Harness: `ctx`'s bucket record (unversioned, Active), as CreateBucket writes it; the retire's reachability check
/// reads its versioning and keeps every version of a bucket without one.
async fn seed_bucket(md: &Mem, ctx: &RequestContext) {
    use nv_stx_metadata::authority::BucketRecordKey;
    use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState, Versioning};
    let bucket = ctx.bucket().unwrap().bucket;
    let sc = md_scope(ctx);
    let mut t = md
        .begin(&sc, TxnOptions::publication(sc.deadline()))
        .await
        .unwrap();
    t.put(
        &BucketRecordKey { bucket },
        &BucketRecord {
            bucket_id: bucket.as_bytes().to_vec(),
            name: b"dedup".to_vec(),
            owner_principal: [0x50; 16].to_vec(),
            created_at_ns: 1,
            versioning: Versioning::Unversioned as i32,
            encryption_profile: ctx.bucket().unwrap().encryption.id.as_bytes().to_vec(),
            pipeline_generation: ctx.bucket().unwrap().pipeline_generation.get(),
            bucket_policy_generation: 1,
            state: BucketState::Active as i32,
            context: nv_stx_types::canon::Cbe::to_cbe_vec(ctx.bucket().unwrap()),
            ..BucketRecord::default()
        },
    )
    .unwrap();
    commit_standalone(t).await;
}

/// Fresh CommitIds for the standalone markers of reuse pins and index appends.
fn mint() -> Result<CommitId, NvStxError> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let [.., a, b] = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
    Ok(CommitId::from_bytes([0xEA, a, b, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3]).unwrap())
}

fn commit_of(n: u8) -> CommitId {
    CommitId::from_bytes([0x61 + n; 16]).unwrap()
}

/// The records of a PUT in object order: the fresh ones and the reused ones at their positions.
fn records_of(rows: &DedupRows) -> Vec<RecordId> {
    let total = rows.fresh.len() + rows.reused.len();
    let mut fresh = rows.fresh.iter().map(|(r, _)| *r);
    (0..total)
        .map(|i| {
            rows.reused
                .iter()
                .find(|(p, _)| *p == i)
                .map_or_else(|| fresh.next().unwrap(), |(_, r)| r.record_id)
        })
        .collect()
}

/// What a GET of `key` in `ctx`'s bucket delivered, and the failure that ended it.
async fn get(
    engine: &GetEngine<Snaps>,
    b: &Bed,
    ctx: &Arc<RequestContext>,
    key: &[u8],
) -> (Vec<u8>, Option<GetError>) {
    let req = GetRequest {
        bucket: ctx.bucket().unwrap().bucket,
        key: ObjectKey::from_wire_bytes(key).unwrap(),
        version: VersionSelector::Current,
        range: None.into(),
    };
    let scopes = read_scopes(&b.pools, ctx, CAP).unwrap();
    let exec = ExecutionGeneration::new(1).unwrap();
    let mut g = match engine.get(Arc::clone(ctx), &req, scopes, exec).await {
        Ok(g) => g,
        Err(e) => return (Vec::new(), Some(e)),
    };
    let (mut bytes, mut failure) = (Vec::new(), None);
    while let Some(item) = g.next().await {
        match item {
            Ok(v) => bytes.extend_from_slice(v.view()),
            Err(e) => failure = Some(e),
        }
    }
    (bytes, failure)
}

/// The directory entry of `record` owned by `key` in `ctx`'s bucket (a plain read).
async fn entry(
    md: &Mem,
    ctx: &RequestContext,
    key: &[u8],
    record: RecordId,
) -> Option<RecordDirectoryEntry> {
    let sc = md_scope(ctx);
    let mut t = md
        .begin(&sc, TxnOptions::publication(sc.deadline()))
        .await
        .unwrap();
    let got = t
        .get::<RecordDirectoryEntry>(&RecordDirectoryKey {
            bucket: ctx.bucket().unwrap().bucket,
            key: ObjectKey::from_wire_bytes(key).unwrap(),
            record,
        })
        .await
        .unwrap()
        .map(|v| v.record);
    let _ = t.rollback().await;
    got
}

/// Whether the pin row `kind`/`holder` on `record` exists (a plain read).
async fn pinned(
    md: &Mem,
    ctx: &RequestContext,
    record: RecordId,
    kind: PinKind,
    holder: [u8; 16],
) -> bool {
    let sc = md_scope(ctx);
    let mut t = md
        .begin(&sc, TxnOptions::publication(sc.deadline()))
        .await
        .unwrap();
    let got = t
        .get::<RecordPin>(&RecordPinKey {
            record,
            kind,
            holder,
        })
        .await
        .unwrap()
        .is_some();
    let _ = t.rollback().await;
    got
}

/// The FingerprintIndex entry of `fp` in the bed's security domain (a plain read).
async fn index_of(
    md: &Mem,
    ctx: &RequestContext,
    fp: &Fingerprint,
) -> Option<FingerprintIndexEntry> {
    let sc = md_scope(ctx);
    let mut t = md
        .begin(&sc, TxnOptions::publication(sc.deadline()))
        .await
        .unwrap();
    let got = t
        .get::<FingerprintIndexEntry>(&fp.index_key(tid(SD)))
        .await
        .unwrap()
        .map(|v| v.record);
    let _ = t.rollback().await;
    got
}

/// Retires the superseded version `n` of `key` in `ctx`'s bucket (an overwrite's, root in its version row): the rows
/// it flipped to `Retiring`.
async fn retire_version(md: &Mem, ctx: &RequestContext, key: &[u8], n: u8) -> usize {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let scope = MetadataScope::for_maintenance(
        ctx,
        Deadline::after(Instant::now(), Duration::from_secs(30)),
    );
    retire(
        md,
        &scope,
        &Superseded {
            bucket: ctx.bucket().unwrap().bucket,
            key: ObjectKey::from_wire_bytes(key).unwrap(),
            generation: generation(n),
            root: None,
        },
        1_000,
        || {
            let [.., a, b] = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
            Ok(CommitId::from_bytes([0xE9, a, b, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]).unwrap())
        },
    )
    .await
    .unwrap()
}

fn fingerprinter(key: u8, version: u64) -> Arc<TestFingerprinter> {
    Arc::new(TestFingerprinter::new([key; 32], version))
}

/// Three records: two full, one short.
fn len3() -> usize {
    2 * RECORD as usize + 70_001
}

/// ALLOW (S4.9 slice 1; nv-stx's rulings (2), (3), (7)): a second PUT of the same bytes at another key of the same
/// bucket writes no record: every record is reused (its manifest names the first PUT's records), the shared rows count
/// both holders (hint 2, both Version pins present, the reuser's Staging pins converted away) and both GETs read the
/// body back byte for byte. The first PUT's records are self-pinned and indexed. Also nv-stx's ruling (4): the
/// fingerprint is keyed, never the plain SHA-256 of the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allow_s49_dup_put_reuses_every_record_and_both_get_byte_exact() {
    let b = bed("reuse", &[ns()]);
    let ctx = ctx_in(ns(), bucket_a());
    let md = Mem::default();
    let fp = fingerprinter(0x11, 1);
    let data = body(len3(), 3);
    let first = put_dedup(&b, &ctx, &md, b"a", &data, 0, fp.clone()).await;
    assert_eq!((first.fresh.len(), first.reused.len()), (3, 0));
    for (r, f) in &first.fresh {
        let e = entry(&md, &ctx, b"a", *r).await.unwrap();
        assert_eq!(e.pin_count_hint, 1);
        assert_eq!(e.fingerprint, f.entry_bytes());
        assert!(pinned(&md, &ctx, *r, PinKind::Version, *generation(0).as_bytes()).await);
        let idx = index_of(&md, &ctx, f)
            .await
            .expect("indexed after the commit");
        assert_eq!(idx.candidates.len(), 1);
        assert_eq!(idx.candidates[0].record_id, r.as_bytes().to_vec());
        assert_eq!(idx.candidates[0].key_version, 1);
    }
    // nv-stx's ruling (4): keyed, and never the record's plain SHA-256
    let rec0 = &data[..RECORD as usize];
    let plain = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, rec0);
    assert_ne!(first.fresh[0].1.bytes().as_slice(), plain.as_ref());
    assert_eq!(
        *first.fresh[0].1.bytes(),
        keyed_fingerprint(&[0x11; 32], &sd_id(), rec0).unwrap()
    );

    let second = put_dedup(&b, &ctx, &md, b"b", &data, 1, fp.clone()).await;
    assert_eq!((second.fresh.len(), second.reused.len()), (0, 3));
    assert_eq!(records_of(&second), records_of(&first));
    for r in records_of(&first) {
        let e = entry(&md, &ctx, b"a", r).await.unwrap();
        assert_eq!(e.pin_count_hint, 2, "owner and reuser");
        assert_eq!(e.protection_state, ProtectionState::Protected as i32);
        assert!(pinned(&md, &ctx, r, PinKind::Version, *generation(0).as_bytes()).await);
        assert!(pinned(&md, &ctx, r, PinKind::Version, *generation(1).as_bytes()).await);
        assert!(
            !pinned(&md, &ctx, r, PinKind::Staging, [0x42; 16]).await,
            "the reuser's Staging pin is converted"
        );
        assert!(
            entry(&md, &ctx, b"b", r).await.is_none(),
            "no second directory row"
        );
    }
    let g = engine(copy_of(&md), &b);
    for key in [b"a", b"b"] {
        let (bytes, failure) = get(&g, &b, &ctx, key).await;
        assert!(failure.is_none(), "{failure:?}");
        assert!(bytes == data, "byte-exact");
    }
}

/// XO durability rule, owner deleted first: two deduplicated objects; overwriting and retiring the owner's version
/// leaves the reuser byte-exact with each shared row `Protected`, hint 1 and only the reuser's pin. Retiring the
/// reuser then releases the last pin and every shared row goes `Retiring` (the sweep's input; CP-017's sweep of a
/// `Retiring` row is `reclaim_tests`'s).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xo_s49_owner_deleted_first_reuser_stays_byte_exact_last_delete_retires() {
    xo_durability(true).await;
}

/// XO durability rule, reuser deleted first: as above with the order swapped; the owner stays byte-exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xo_s49_reuser_deleted_first_owner_stays_byte_exact_last_delete_retires() {
    xo_durability(false).await;
}

async fn xo_durability(owner_first: bool) {
    let b = bed(if owner_first { "xo-o" } else { "xo-r" }, &[ns()]);
    let ctx = ctx_in(ns(), bucket_a());
    let md = Mem::default();
    seed_bucket(&md, &ctx).await;
    let fp = fingerprinter(0x12, 1);
    let data = body(len3(), 5);
    let owner = put_dedup(&b, &ctx, &md, b"a", &data, 0, fp.clone()).await;
    let reuser = put_dedup(&b, &ctx, &md, b"b", &data, 1, fp.clone()).await;
    let shared = records_of(&owner);
    assert_eq!(records_of(&reuser), shared);
    let (first, survivor, first_gen, survivor_gen) = if owner_first {
        (&b"a"[..], &b"b"[..], 0, 1)
    } else {
        (&b"b"[..], &b"a"[..], 1, 0)
    };
    // the first delete: the key overwritten by other bytes (fresh records), then its old version retired
    put_dedup(
        &b,
        &ctx,
        &md,
        first,
        &body(1000 + RECORD as usize, 9),
        2,
        fp.clone(),
    )
    .await;
    assert_eq!(
        retire_version(&md, &ctx, first, first_gen).await,
        0,
        "still pinned"
    );
    for r in &shared {
        let e = entry(&md, &ctx, b"a", *r).await.unwrap();
        assert_eq!(e.protection_state, ProtectionState::Protected as i32);
        assert_eq!(e.pin_count_hint, 1);
        assert!(
            !pinned(
                &md,
                &ctx,
                *r,
                PinKind::Version,
                *generation(first_gen).as_bytes()
            )
            .await
        );
        assert!(
            pinned(
                &md,
                &ctx,
                *r,
                PinKind::Version,
                *generation(survivor_gen).as_bytes()
            )
            .await
        );
    }
    let g = engine(copy_of(&md), &b);
    let (bytes, failure) = get(&g, &b, &ctx, survivor).await;
    assert!(failure.is_none(), "{failure:?}");
    assert!(bytes == data, "the survivor is byte-exact");
    // the last delete
    put_dedup(
        &b,
        &ctx,
        &md,
        survivor,
        &body(2000 + RECORD as usize, 10),
        3,
        fp.clone(),
    )
    .await;
    assert_eq!(
        retire_version(&md, &ctx, survivor, survivor_gen).await,
        shared.len(),
        "the last holder retires every shared row"
    );
    for r in &shared {
        let e = entry(&md, &ctx, b"a", *r).await.unwrap();
        assert_eq!(e.protection_state, ProtectionState::Retiring as i32);
        assert_eq!(e.pin_count_hint, 0);
        assert!(
            !pinned(
                &md,
                &ctx,
                *r,
                PinKind::Version,
                *generation(survivor_gen).as_bytes()
            )
            .await
        );
    }
}

/// DENY (nv-stx's ruling (3); SEAM-05 INV-IO-14): the same bytes in another bucket of the same namespace, in another
/// namespace, and in another tenant are written fresh: no record crosses a bucket. PRESERVE: the original object reads
/// back byte-exact, and the same bytes in the original bucket are still reused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deny_s49_no_reuse_across_buckets_namespaces_or_tenants() {
    let other_ns = NamespaceScope {
        tenant: tid(0x01),
        namespace: tid(0x03),
    };
    let other_tenant = NamespaceScope {
        tenant: tid(0x04),
        namespace: tid(0x05),
    };
    let b = bed("iso", &[ns(), other_ns, other_tenant]);
    let ctx = ctx_in(ns(), bucket_a());
    let md = Mem::default();
    let fp = fingerprinter(0x13, 1);
    let data = body(len3(), 7);
    let first = put_dedup(&b, &ctx, &md, b"a", &data, 0, fp.clone()).await;
    for (i, c) in [
        ctx_in(ns(), tid(0x1D)),
        ctx_in(other_ns, bucket_a()),
        ctx_in(other_tenant, bucket_a()),
    ]
    .iter()
    .enumerate()
    {
        let rows = put_dedup(&b, c, &md, b"a", &data, 1 + i as u8, fp.clone()).await;
        assert_eq!((rows.fresh.len(), rows.reused.len()), (3, 0), "case {i}");
        assert!(
            records_of(&rows)
                .iter()
                .all(|r| !records_of(&first).contains(r))
        );
    }
    let again = put_dedup(&b, &ctx, &md, b"z", &data, 5, fp.clone()).await;
    assert_eq!(again.reused.len(), 3, "PRESERVE: reuse within the bucket");
    let g = engine(copy_of(&md), &b);
    let (bytes, failure) = get(&g, &b, &ctx, b"a").await;
    assert!(failure.is_none() && bytes == data);
}

/// DENY (nv-stx7's SEAM-15 ruling (b)): after the namespace's fingerprint key version moves, identical content is
/// fingerprinted under the new version and never matches a record fingerprinted under the old one: written fresh.
/// Also (nv-stx's ruling (4)): two keys give two fingerprints, so a different key never matches either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deny_s49_a_key_version_change_or_another_key_gets_no_reuse() {
    let b = bed("kv", &[ns()]);
    let ctx = ctx_in(ns(), bucket_a());
    let md = Mem::default();
    let fp = fingerprinter(0x14, 1);
    let data = body(len3(), 8);
    let first = put_dedup(&b, &ctx, &md, b"a", &data, 0, fp.clone()).await;
    fp.version.store(2, Ordering::SeqCst);
    let moved = put_dedup(&b, &ctx, &md, b"b", &data, 1, fp.clone()).await;
    assert_eq!((moved.fresh.len(), moved.reused.len()), (3, 0));
    assert!(moved.fresh.iter().all(|(_, f)| f.key_version() == 2));
    // the same bytes, the same version, another key: other fingerprints, no candidate
    let other = put_dedup(&b, &ctx, &md, b"c", &data, 2, fingerprinter(0x15, 1)).await;
    assert_eq!(other.reused.len(), 0);
    for ((_, a), (_, o)) in first.fresh.iter().zip(&other.fresh) {
        assert_ne!(a.bytes(), o.bytes());
    }
}

/// DENY (nv-stx7's SEAM-15 ruling (a)): a refused fingerprint key lease fails the PUT `ERR_DEPENDENCY_UNAVAILABLE`
/// when the session begins, before any byte is written: no record reaches the pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deny_s49_a_refused_key_fails_the_put_before_any_byte() {
    let b = bed("refused", &[ns()]);
    let ctx = ctx_in(ns(), bucket_a());
    let md = Mem::default();
    let fp = fingerprinter(0x16, 1);
    fp.refuse.store(true, Ordering::SeqCst);
    let Err(e) = begin(&b, &ctx, &md, b"a", len3(), 0, fp.clone()) else {
        panic!("a refused key must refuse the session");
    };
    assert_eq!(e.code(), err::ERR_DEPENDENCY_UNAVAILABLE);
    assert_eq!(
        fp.calls.load(Ordering::SeqCst),
        1,
        "asked once, at begin: no session, so no byte"
    );
}

/// A fingerprinter whose every fingerprint is the same (a forced collision).
struct Colliding;

impl RecordFingerprinter for Colliding {
    fn current_key_version(&self, _scope: &NamespaceScope) -> Result<u64, NvStxError> {
        Ok(1)
    }
    fn fingerprint(
        &self,
        _scope: &NamespaceScope,
        _security_domain: SecurityDomainId,
        _chunk: &[u8],
    ) -> Result<Fingerprint, NvStxError> {
        Fingerprint::new([0xC0; 32], 1)
    }
    fn tlv_value(&self, fp: &Fingerprint) -> Vec<u8> {
        nv_stx_cp_009_dedup::tlv_value(fp.bytes()).to_vec()
    }
}

/// ALLOW (collision): a candidate whose fingerprint matches but whose bytes differ is never reused: the record is
/// written fresh and appended as a further candidate, and both objects read back byte-exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allow_s49_a_fingerprint_collision_writes_fresh_and_adds_a_candidate() {
    let b = bed("collide", &[ns()]);
    let ctx = ctx_in(ns(), bucket_a());
    let md = Mem::default();
    let one = body(RECORD as usize + 10, 1);
    let two = body(RECORD as usize + 10, 2);
    let fp: Arc<dyn RecordFingerprinter> = Arc::new(Colliding);
    let first = put_dedup(&b, &ctx, &md, b"a", &one, 0, Arc::clone(&fp)).await;
    // the second record of `first` already collides with its first: written fresh too
    assert_eq!(first.reused.len(), 0);
    let second = put_dedup(&b, &ctx, &md, b"b", &two, 1, Arc::clone(&fp)).await;
    assert_eq!(second.reused.len(), 0);
    let idx = index_of(&md, &ctx, &first.fresh[0].1).await.unwrap();
    assert_eq!(
        idx.candidates.len(),
        4,
        "every record a candidate of the one fingerprint"
    );
    let g = engine(copy_of(&md), &b);
    assert!(get(&g, &b, &ctx, b"a").await.0 == one);
    assert!(get(&g, &b, &ctx, b"b").await.0 == two);
}

/// DENY (nv-stx's ruling (2)): an owner published without a self-pin (a plain PUT's record, here indexed by hand as a
/// stale or forged index row would be) is never a candidate: the same bytes are written fresh.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deny_s49_an_owner_without_a_self_pin_is_never_a_candidate() {
    let b = bed("noself", &[ns()]);
    let ctx = ctx_in(ns(), bucket_a());
    let md = Mem::default();
    let fp = fingerprinter(0x17, 1);
    let data = body(len3(), 4);
    let first = put_dedup(&b, &ctx, &md, b"a", &data, 0, fp.clone()).await;
    // the owner's self-pins removed (a record published before dedup holds none), the index rows kept
    let sc = md_scope(&ctx);
    let mut t = md
        .begin(&sc, TxnOptions::publication(sc.deadline()))
        .await
        .unwrap();
    for (r, _) in &first.fresh {
        t.delete::<RecordPin>(&RecordPinKey {
            record: *r,
            kind: PinKind::Version,
            holder: *generation(0).as_bytes(),
        })
        .unwrap();
    }
    commit_standalone(t).await;
    let rows = put_dedup(&b, &ctx, &md, b"b", &data, 1, fp.clone()).await;
    assert_eq!((rows.fresh.len(), rows.reused.len()), (3, 0));
}

/// DENY (crash after a reuse pin, before publication): a PUT that pinned the owner's records `Staging` and never
/// published keeps them: the owner's retire leaves every row `Protected` (the Staging pin is a holder, read by the
/// flip, not the hint's word), and nothing is reclaimed under the abandoned PUT.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deny_s49_a_staging_pin_of_an_abandoned_put_keeps_the_record() {
    let b = bed("staging", &[ns()]);
    let ctx = ctx_in(ns(), bucket_a());
    let md = Mem::default();
    seed_bucket(&md, &ctx).await;
    let fp = fingerprinter(0x18, 1);
    let data = body(len3(), 6);
    let owner = put_dedup(&b, &ctx, &md, b"a", &data, 0, fp.clone()).await;
    // the reusing PUT pins and is then dropped unpublished (its process died)
    let (ready, _req) = write_all(&b, &ctx, &md, b"b", &data, 1, fp.clone()).await;
    assert_eq!(ready.dedup().unwrap().reused.len(), 3);
    drop(ready);
    for r in records_of(&owner) {
        assert!(pinned(&md, &ctx, r, PinKind::Staging, [0x42; 16]).await);
    }
    put_dedup(
        &b,
        &ctx,
        &md,
        b"a",
        &body(500 + RECORD as usize, 11),
        2,
        fp.clone(),
    )
    .await;
    assert_eq!(retire_version(&md, &ctx, b"a", 0).await, 0);
    for r in records_of(&owner) {
        let e = entry(&md, &ctx, b"a", r).await.unwrap();
        assert_eq!(e.protection_state, ProtectionState::Protected as i32);
        // the retire ran: the owner's own pin is released, the abandoned PUT's Staging pin alone keeps the row
        assert!(!pinned(&md, &ctx, r, PinKind::Version, *generation(0).as_bytes()).await);
        assert!(pinned(&md, &ctx, r, PinKind::Staging, [0x42; 16]).await);
    }
}

/// S6.21 gap 3f(i) A over the real pieces (SEAM-05 owner conditions 1-4): the real dedup session on a real CP-014 pool,
/// object-io's `MdReuse` and the real publication over the in-memory metadata store, the product's index port
/// (`MdPublisher::index_fresh`, which the background publication and the replay reach through `MdBackground`), and the
/// replay's own readers (`serve`'s `read_earlier` and `read_fingerprint`) over the pool reopened after a crash. As one
/// record and as a v5 carrier of three:
/// - ALLOW: an all-miss body keeps its held record as the carrier (`DeferredRecord::dedup_key_version` the key's), which
///   is written with its OBJECT_META (dedup section) and its DEDUP_FINGERPRINT; the publication with the body's dedup
///   rows writes a directory entry carrying each record's fingerprint (the carrier's included) and its self Version
///   pin, and indexes nothing itself; the index port then indexes every record in the carrier's namespace only (none
///   under another namespace's scope); a second PUT of the same bytes reuses every record, and both GETs read the body
///   back byte for byte.
/// - DENY (condition 1, real lookup): the same bytes again with the carrier allowed find every record, the held one
///   included, a hit: nothing is held (no carrier), nothing is written, every record is reused.
/// - Replay (condition 2): the reopened pool's scan finds the carrier with its key version, and every record of its body
///   reads back with the DEDUP_FINGERPRINT the publication's rows hold; DENY (condition 3) the reader refuses a carrier
///   named in another namespace; DENY (condition 2, multi) one byte of an earlier record's DEDUP_FINGERPRINT flipped on
///   disk fails that record's prefix CRC, so its fingerprint is never read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s621_3f_an_all_miss_carrier_publishes_fingerprinted_self_pinned_records_and_replays() {
    use nv_stx_format::object_meta::{MetaAudit, ObjectMetaV1};
    let other_ns = NamespaceScope {
        tenant: tid(0x01),
        namespace: tid(0x03),
    };
    for (multi, len) in [(false, RECORD as usize / 2), (true, len3())] {
        let tag = if multi { "3f-multi" } else { "3f-single" };
        let b = bed(tag, &[ns(), other_ns]);
        let ctx = ctx_in(ns(), bucket_a());
        let other = ctx_in(other_ns, bucket_a());
        let md = Mem::default();
        let fp = fingerprinter(0x3F, 4);
        let data = body(len, 0x3F);
        let n = len.div_ceil(RECORD as usize);
        // the held record, decided all-miss before anything of it is written
        let (mut s, req) = begin(&b, &ctx, &md, b"k", len, 0, fp.clone()).unwrap();
        assert!(s.allow_dedup_miss_carrier(), "{tag}: a dedup session");
        let holds = if multi {
            s.defer_last_record()
        } else {
            s.defer_single_record()
        };
        assert!(holds, "{tag}: the held record");
        let mut rids = Ids(0xC5, 0);
        for w in data.chunks(100_000) {
            s.write(w, &mut rids).await.unwrap();
        }
        let (mut ready, held) = s.finish_deferred().unwrap();
        let held = held.expect("an all-miss body keeps its carrier");
        assert_eq!(held.dedup_key_version(), Some(4), "{tag}");
        let meta = ObjectMetaV1 {
            bucket: *bucket_a().as_bytes(),
            generation: *generation(0).as_bytes(),
            commit_id: *commit_of(0).as_bytes(),
            manifest_id: [0x71; 16],
            policy_generation: 1,
            placement_generation: 1,
            committed_at_ns: 1,
            logical_length: ready.logical_length(),
            sha256: ready.sha256().copied(),
            etag: b"\"e\"".to_vec(),
            key: b"k".to_vec(),
            content_type: Vec::new(),
            principal: vec![0x16; 59],
            user_metadata: Vec::new(),
            tags: Vec::new(),
            records: Vec::new(),
            carrier_is_object: !multi,
            audit: Some(MetaAudit {
                request_id: [0x27; 16],
                audit_event_id: [0x28; 16],
            }),
            part: None,
            complete: None,
            earlier: held.earlier().to_vec(),
            chain: None,
            condition: None,
            dedup_key_version: held.dedup_key_version(),
        };
        let carrier_id = RecordId::from_bytes([0xCA; 16]).unwrap();
        let receipt = held
            .write(carrier_id, Some(meta.encode().unwrap()))
            .await
            .unwrap();
        ready.push_deferred_record(&held, receipt).unwrap();
        drop(held);
        let rows = ready.dedup().expect("dedup rows").clone();
        let ids: Vec<RecordId> = ready.receipts().iter().map(|r| r.record_id).collect();
        assert_eq!(ids.len(), n, "{tag}");
        assert_eq!(*ids.last().unwrap(), carrier_id, "{tag}: the carrier last");
        assert!(rows.reused.is_empty(), "{tag}");
        assert_eq!(
            rows.fresh.iter().map(|(r, _)| *r).collect::<Vec<_>>(),
            ids,
            "{tag}: every record fresh, the carrier included"
        );
        // the publication, with the body's dedup rows (as the background job's request carries them)
        let sha = *ready.sha256().expect("whole digest");
        let verdict = ready
            .verdict(commit_of(0), [0x5A; 16], len as u64, &sha)
            .unwrap();
        let mut preq = put_req(len as u64, b"k");
        preq.bucket = bucket_a();
        preq.generation = generation(0);
        assert_eq!(preq.key, req.key);
        publish(
            &md,
            &PublishRequest {
                commit_id: commit_of(0),
                manifest_id: ManifestId::from_bytes([0x71; 16]).unwrap(),
                receipts: ready.receipts(),
                key_refs: ready.key_refs(),
                inline: ready.inline(),
                etag: b"\"e\"".to_vec(),
                committed_at_ns: 1,
                audit_event_id: AuditEventId::from_bytes([0xA3; 16]).unwrap(),
                outbox_event_id: OutboxEventId::from_bytes([0x22; 16]).unwrap(),
                handoff_event_id: OutboxEventId::from_bytes([0x23; 16]).unwrap(),
                staged_event_id: Some(OutboxEventId::from_bytes([0x24; 16]).unwrap()),
                answered: true,
                dedup: ready.dedup(),
                ..publish_request_default(&ctx, &preq, &verdict)
            },
        )
        .await
        .unwrap();
        for (r, f) in &rows.fresh {
            let e = entry(&md, &ctx, b"k", *r).await.unwrap();
            assert_eq!(
                e.fingerprint,
                f.entry_bytes(),
                "{tag}: a fingerprinted entry"
            );
            assert_eq!(e.pin_count_hint, 1, "{tag}");
            assert!(
                pinned(&md, &ctx, *r, PinKind::Version, *generation(0).as_bytes()).await,
                "{tag}: its self Version pin"
            );
            assert!(
                index_of(&md, &ctx, f).await.is_none(),
                "{tag}: the publication indexes nothing itself"
            );
        }
        // after the commit: the product's index port, in the carrier's namespace and security domain
        let port = crate::exec::route_put::MdPublisher(
            &md,
            None,
            None,
            None,
            None,
            None,
            nv_stx_kernel::resources::metering::Metering::Disabled,
        );
        assert_eq!(
            crate::exec::put::Publish::index_fresh(&port, &ctx, &rows.fresh).await,
            n,
            "{tag}"
        );
        for (r, f) in &rows.fresh {
            let idx = index_of(&md, &ctx, f).await.expect("indexed");
            assert_eq!(idx.candidates[0].record_id, r.as_bytes().to_vec());
            assert_eq!(idx.candidates[0].key_version, 4);
            assert!(
                index_of(&md, &other, f).await.is_none(),
                "{tag}: nothing indexed under another namespace"
            );
        }
        // the index serves: the same bytes again reuse every record
        let again = put_dedup(&b, &ctx, &md, b"again", &data, 1, fp.clone()).await;
        assert_eq!((again.fresh.len(), again.reused.len()), (0, n), "{tag}");
        assert_eq!(records_of(&again), ids, "{tag}");
        // DENY (condition 1, real lookup): the carrier allowed, every record a hit, the held one included
        let (mut s, _) = begin(&b, &ctx, &md, b"hit", len, 2, fp.clone()).unwrap();
        assert!(s.allow_dedup_miss_carrier());
        assert!(if multi {
            s.defer_last_record()
        } else {
            s.defer_single_record()
        });
        let mut rids = Ids(0xD5, 0);
        for w in data.chunks(100_000) {
            s.write(w, &mut rids).await.unwrap();
        }
        let (hit, held) = s.finish_deferred().unwrap();
        assert!(held.is_none(), "{tag}: a hit releases the hold");
        assert!(hit.receipts().is_empty(), "{tag}: nothing written");
        assert_eq!(hit.dedup().unwrap().reused.len(), n, "{tag}: all reused");
        let g = engine(copy_of(&md), &b);
        for key in [&b"k"[..], b"again"] {
            let (bytes, failure) = get(&g, &b, &ctx, key).await;
            assert!(failure.is_none(), "{tag}: {failure:?}");
            assert!(bytes == data, "{tag}: byte-exact");
        }
        drop(g);
        // the crash and the restart: the replay's own readers over the reopened pool
        let Bed {
            _root: root,
            set,
            pools,
        } = b;
        drop(set);
        let st = store_at(&root.0, pools[0].id, Arc::new(BaselineRepr));
        let found = st
            .scan_object_meta_blocking(&store_scope_only(&pools[0], &ctx))
            .unwrap();
        let (m, carrier) = found
            .iter()
            .find(|(_, c)| c.record_id == carrier_id)
            .cloned()
            .expect("the carrier on the pool");
        assert_eq!(m.dedup_key_version, Some(4), "{tag}");
        let node: Vec<(&XfsStore, &[Allocation])> = vec![(&st, pools[0].allocations.as_slice())];
        let mut body_receipts =
            crate::exec::serve::read_earlier(&node, CAP, &m.earlier, &carrier).unwrap();
        body_receipts.push(carrier.clone());
        assert_eq!(
            body_receipts
                .iter()
                .map(|r| r.record_id)
                .collect::<Vec<_>>(),
            ids,
            "{tag}"
        );
        for (r, (_, f)) in body_receipts.iter().zip(&rows.fresh) {
            let v = crate::exec::serve::read_fingerprint(&node, CAP, r, &carrier)
                .unwrap()
                .expect("a DEDUP_FINGERPRINT");
            assert_eq!(
                v,
                fp.tlv_value(f),
                "{tag}: the publication's own fingerprint"
            );
        }
        // DENY (condition 3): a carrier named in another namespace reads nothing of this one
        let mut foreign = carrier.clone();
        foreign.namespace = other_ns.namespace;
        assert!(
            crate::exec::serve::read_fingerprint(&node, CAP, &carrier, &foreign).is_err(),
            "{tag}: another namespace's carrier"
        );
        if multi {
            // DENY (condition 2): one byte of the first record's DEDUP_FINGERPRINT flipped on disk
            let value = fp.tlv_value(&rows.fresh[0].1);
            let mut flipped = 0;
            let mut stack = vec![root.0.clone()];
            while let Some(dir) = stack.pop() {
                for e in std::fs::read_dir(&dir).unwrap() {
                    let p = e.unwrap().path();
                    if p.is_dir() {
                        stack.push(p);
                        continue;
                    }
                    let mut bytes = std::fs::read(&p).unwrap();
                    if let Some(at) = bytes.windows(value.len()).position(|w| w == value) {
                        bytes[at + 7] ^= 0x01;
                        std::fs::write(&p, &bytes).unwrap();
                        flipped += 1;
                    }
                }
            }
            assert_eq!(flipped, 1, "harness: the value sits once on the pool");
            let st = store_at(&root.0, pools[0].id, Arc::new(BaselineRepr));
            let node: Vec<(&XfsStore, &[Allocation])> =
                vec![(&st, pools[0].allocations.as_slice())];
            assert!(
                crate::exec::serve::read_fingerprint(&node, CAP, &body_receipts[0], &carrier)
                    .is_err(),
                "a flipped DEDUP_FINGERPRINT is never read"
            );
        }
    }
}
