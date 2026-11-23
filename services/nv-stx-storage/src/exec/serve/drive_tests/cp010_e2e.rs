//! S4.8 task 3 (slice A), end to end (`provider-cp-010` builds, so `default` and `generic`): storage's CP-010 codec over
//! a real CP-014 pool with storage's store registry ([`Cp010Repr`] over the baseline, as `pools::store_repr` builds it),
//! the real PUT session, publication and GET engine. No KMS: compression never makes a key call (SEAM-05 INV-IO-10).
//!
//! Oracles: the body is the test's own bytes; "stored compressed" is the record header the store reads back from disk
//! (code `0x0102`, version 3) and its lengths; a record flipped on disk must fail its CRC with no byte delivered.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Instant;

use nv_stx_cp_014_xfs_store::store::{BaselineRepr, XfsStore, XfsStoreConfig};
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{EncodedStore, ReadRequest, Representation, StoreScope};
use nv_stx_errors::{err, pf};
use nv_stx_format::desc::{FlushProfile, Qualification};
use nv_stx_format::record::ReprRegistry;
use nv_stx_object_io::pipeline::codec::RecordCodec;
use nv_stx_object_io::pipeline::engine::{EngineLimits, GetRequest, VersionSelector};
use nv_stx_object_io::pipeline::get::{GetEngine, GetError, PayloadCheck, Unsupported};
use nv_stx_object_io::pipeline::publication::{PublishRequest, publish};
use nv_stx_object_io::pipeline::put::PutSession;
use nv_stx_object_io::pipeline::read::ReadConfig;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary, RequestContext};
use nv_stx_types::generation::ExecutionGeneration;
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{AuditEventId, CommitId, ManifestId, NodeId, OutboxEventId, StagingLeaseId};
use nv_stx_types::profile::{
    BUILTIN_CP010_CODEC, BUILTIN_CP010_PROVIDER, CodecSelection, Selection,
};
use nv_stx_types::repr::COMPRESSION_LZ4;
use nv_stx_types::scope::NamespaceScope;

use super::{
    CAP, Ids, PoolData, Root, SegIds, Snaps, publish_request_default, put_req, read_scopes,
    write_scopes,
};
use crate::cp010::{Cp010Codec, Cp010Repr, decoder};
use crate::drives::{DriveConfig, DriveSet};
use crate::exec::audit_sealer::run_tests::{Mem, ctx_for_transforms, tid};
use crate::exec::serve::{Allocation, placement};

/// 256 KiB records: small enough for a quick test, several per object.
const RECORD: u64 = 256 << 10;

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: tid(0x01),
        namespace: tid(0x02),
    }
}

/// A bucket of `ns` selecting the built-in CP-010 codec (or, with `compressed` false, no compression).
fn ctx(compressed: bool) -> Arc<RequestContext> {
    let compression = if compressed {
        Selection::Selected(
            CodecSelection::new(BUILTIN_CP010_PROVIDER, BUILTIN_CP010_CODEC).unwrap(),
        )
    } else {
        Selection::None
    };
    ctx_for_transforms(
        ns(),
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::None,
            security_domain: tid(0x0F),
        },
        1,
        compression,
    )
}

/// One real CP-014 pool over a fresh plain directory (named by `tag`) holding one allocation of `ns`, with registry
/// `repr`; its pool data, scopes' set and root.
struct Bed {
    root: Root,
    set: Arc<DriveSet<XfsStore>>,
    pools: Vec<PoolData>,
}

fn bed(tag: &str, repr: Arc<dyn ReprRegistry + Send + Sync>) -> Bed {
    use nv_stx_cp_014_xfs_store::lane::allocation_dir;
    use nv_stx_format::desc::{
        AllocationDescriptorV1, AllocationState, encode_allocation_descriptor,
    };
    let (pool_id, alloc) = ([0x94; 16], [0xA4; 16]);
    let scope = ns();
    let path = std::env::temp_dir().join(format!("nvstx-cp010-pool-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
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
    std::fs::create_dir(path.join("t")).unwrap();
    let store = store_at(&path, pool_id, repr);
    let set = Arc::new(DriveSet::new(vec![store], DriveConfig::GENERIC).unwrap());
    set.bind_allocation(alloc, pool_id).unwrap();
    Bed {
        root: Root(path),
        set,
        pools: vec![PoolData {
            id: pool_id,
            allocations: vec![a],
            placement: None,
        }],
    }
}

/// A CP-014 store over the pool root `path` as it is on disk, with registry `repr` (S6.21 T1: reopened after a crash).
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

fn product_repr() -> Arc<dyn ReprRegistry + Send + Sync> {
    Arc::new(Cp010Repr(BaselineRepr))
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

/// A copy of `md`'s committed rows (each GET engine owns its metadata source).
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

/// Writes `body` as object `key` through a compressed PUT session with storage's codec and publishes it into `md`
/// under IDs drawn from `n`; the receipts.
async fn put_publish(
    b: &Bed,
    ctx: &Arc<RequestContext>,
    md: &Mem,
    key: &[u8],
    body: &[u8],
    n: u8,
) -> Vec<DurabilityReceipt> {
    let home = write_scopes(&b.pools, ctx, CAP).unwrap()[0].1.clone();
    let mut req = put_req(body.len() as u64, key);
    req.generation = nv_stx_types::id::InternalGenerationId::from_bytes([0x11 + n; 16]).unwrap();
    let codec = crate::cp010::codec_for(ctx, false, false)
        .unwrap()
        .expect("a compressed bucket");
    let mut s = PutSession::begin_compressed(
        ctx,
        &*b.set,
        home,
        &req,
        &limits(),
        StagingLeaseId::from_bytes([0x41 + n; 16]).unwrap(),
        codec,
    )
    .unwrap();
    let mut rids = Ids(0xC5 + n, 0);
    for w in body.chunks(100_000) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    let sha = *ready.sha256().expect("whole digest");
    let verdict = ready
        .verdict(commit_of(n), [0x5A; 16], body.len() as u64, &sha)
        .unwrap();
    publish_as(md, ctx, &req, &ready, &verdict, n).await;
    ready.receipts().to_vec()
}

/// The `CommitId` of the publication drawn from `n`.
fn commit_of(n: u8) -> CommitId {
    CommitId::from_bytes([0x61 + n; 16]).unwrap()
}

/// Publishes `ready`, its permit matched by `verdict`, as object `req` into `md` under IDs drawn from `n`.
async fn publish_as(
    md: &Mem,
    ctx: &RequestContext,
    req: &nv_stx_object_io::pipeline::engine::PutRequest,
    ready: &nv_stx_object_io::pipeline::put::PutReady,
    verdict: &nv_stx_object_io::pipeline::put::PermitVerdict,
    n: u8,
) {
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
            ..publish_request_default(ctx, req, verdict)
        },
    )
    .await
    .unwrap();
}

/// What a GET of `key` (by `range`) delivered before it ended, the failure that ended it, and its payload check.
async fn get(
    engine: &GetEngine<Snaps>,
    b: &Bed,
    ctx: &Arc<RequestContext>,
    key: &[u8],
    range: Option<ByteRange>,
) -> (Vec<u8>, Option<GetError>, Option<PayloadCheck>) {
    let req = GetRequest {
        bucket: put_req(0, key).bucket,
        key: nv_stx_types::name::ObjectKey::from_wire_bytes(key).unwrap(),
        version: VersionSelector::Current,
        range: range.into(),
    };
    let scopes = read_scopes(&b.pools, ctx, CAP).unwrap();
    let exec = ExecutionGeneration::new(1).unwrap();
    let mut g = match engine.get(Arc::clone(ctx), &req, scopes, exec).await {
        Ok(g) => g,
        Err(e) => return (Vec::new(), Some(e), None),
    };
    let (mut bytes, mut failure) = (Vec::new(), None);
    while let Some(item) = g.next().await {
        match item {
            Ok(v) => bytes.extend_from_slice(v.view()),
            Err(e) => {
                assert!(failure.is_none(), "nothing follows a failure");
                failure = Some(e);
            }
        }
    }
    (bytes, failure, Some(g.payload_check()))
}

/// The header the store reads back from disk for receipt `r` (its whole record).
async fn header_of(
    b: &Bed,
    ctx: &RequestContext,
    r: &DurabilityReceipt,
) -> nv_stx_format::record::RecordHeaderV1 {
    let scope: StoreScope = super::store_scope_only(&b.pools[0], ctx);
    let mut raw = vec![0u8; r.stored_length as usize];
    b.set
        .read_record(
            &scope,
            ReadRequest {
                record_id: r.record_id,
                security_domain: r.security_domain,
                locator: r.locator,
                range: None,
            },
            &mut raw,
        )
        .await
        .unwrap()
        .header
}

/// Compressible text (several KiB-period phrases).
fn text(n: usize) -> Vec<u8> {
    b"nv-stx stores objects on BlueField DPUs; lz4 shrinks repetitive records. "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

/// A pseudo-random body no LZ4 form shrinks (xorshift64).
fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// ALLOW (S4.8 task 3; SEAM-05 W3/R6, SEAM-02 §3.11, the SEAM-05 owner's conditions 1-3 and 5): over a real CP-014 pool
/// with the product registry,
/// - a compressible object of three records (two full, one short) is stored with every record under `lz4` v3 (the
///   header read back from disk) with stored < logical, and its GET
///   returns it byte for byte with the whole-object digest verified (over the logical bytes);
/// - an incompressible object's records are stored `none`, stored == logical, and read back exactly;
/// - a mixed object (compressible, incompressible, compressible) records each record's own representation and reads
///   back exactly, whole and by ranges inside a compressed record, across a compressed and a raw record, and across a
///   raw and the last compressed record.
///
/// DENY: the same versions' GET by an engine with no decoder is refused as an unsupported representation before any
/// read; a compressed record's byte flipped on disk (CRCs not rewritten) ends its GET with the store's checksum
/// failure, no byte delivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cp010_e2e_compressed_put_and_get_over_a_real_pool() {
    let b = bed("rt", product_repr());
    let ctx = ctx(true);
    let md = Mem::default();
    let lz4 = Representation {
        compression: BUILTIN_CP010_CODEC,
        ..nv_stx_object_io::pipeline::put::RAW
    };
    let raw = nv_stx_object_io::pipeline::put::RAW;
    let r = RECORD as usize;
    // compressible: three records
    let text_body = text(2 * r + 70_001);
    let receipts = put_publish(&b, &ctx, &md, b"text", &text_body, 0).await;
    assert_eq!(receipts.len(), 3);
    for rc in &receipts {
        assert_eq!(rc.representation, lz4);
        assert!(rc.stored_length < rc.logical_length / 4, "{rc:?}");
        let h = header_of(&b, &ctx, rc).await;
        assert_eq!(
            (h.compression_code, h.compression_version),
            (COMPRESSION_LZ4, 3)
        );
        assert_eq!(
            (h.logical_length, h.stored_length),
            (rc.logical_length, rc.stored_length)
        );
    }
    // incompressible: two records, both `none`
    let noise_body = noise(r + 5000, 7);
    let receipts = put_publish(&b, &ctx, &md, b"noise", &noise_body, 1).await;
    assert_eq!(receipts.len(), 2);
    for rc in &receipts {
        assert_eq!(rc.representation, raw);
        assert_eq!(rc.stored_length, rc.logical_length);
        let h = header_of(&b, &ctx, rc).await;
        assert_eq!(h.compression_code, nv_stx_types::repr::COMPRESSION_NONE);
    }
    // mixed: compressible, incompressible, compressible
    let mut mixed = text(r);
    mixed.extend(noise(r, 11));
    mixed.extend(text(9000));
    let receipts = put_publish(&b, &ctx, &md, b"mixed", &mixed, 2).await;
    let reps: Vec<Representation> = receipts.iter().map(|r| r.representation).collect();
    assert_eq!(reps, [lz4, raw, lz4]);
    let with = engine(copy_of(&md), &b);
    assert!(with.set_record_codec(decoder()));
    for (key, body) in [
        (b"text".as_slice(), &text_body),
        (b"noise".as_slice(), &noise_body),
        (b"mixed".as_slice(), &mixed),
    ] {
        let (bytes, failure, check) = get(&with, &b, &ctx, key, None).await;
        assert!(failure.is_none(), "{failure:?}");
        assert!(bytes == *body, "{} bytes back", bytes.len());
        assert_eq!(check, Some(PayloadCheck::DigestVerified));
    }
    for (lo, hi) in [
        (1000, 9000),
        (r - 3000, r + 5000),
        (2 * r - 100, 2 * r + 8000),
        (17, mixed.len()),
    ] {
        let range = ByteRange::new(lo as u64, hi as u64).unwrap();
        let (bytes, failure, _) = get(&with, &b, &ctx, b"mixed", Some(range)).await;
        assert!(failure.is_none(), "{lo}..{hi}: {failure:?}");
        assert!(bytes == mixed[lo..hi], "{lo}..{hi}");
    }
    // DENY: no decoder, no read
    let without = engine(copy_of(&md), &b);
    let (bytes, failure, _) = get(&without, &b, &ctx, b"text", None).await;
    assert!(bytes.is_empty());
    let e = failure.expect("refused without a decoder");
    assert!(
        matches!(e, GetError::Unsupported(Unsupported::Representation)),
        "{e:?}"
    );
    assert_eq!(e.into_error().code(), err::ERR_UNSUPPORTED);
    // DENY: a compressed record's stored byte flipped on disk fails its CRC, no byte delivered
    // a 4 KiB noise block repeated: compressible, and its literals occur in no other object's record
    let one: Vec<u8> = noise(4096, 99).repeat(r / 4096);
    let rc = put_publish(&b, &ctx, &md, b"flip", &one, 3).await;
    assert_eq!(rc[0].representation, lz4);
    let scope = super::store_scope_only(&b.pools[0], &ctx);
    let mut stored = vec![0u8; rc[0].stored_length as usize];
    let payload = b
        .set
        .read_record(
            &scope,
            ReadRequest {
                record_id: rc[0].record_id,
                security_domain: rc[0].security_domain,
                locator: rc[0].locator,
                range: None,
            },
            &mut stored,
        )
        .await
        .unwrap()
        .payload
        .to_vec();
    // inside the first block's literals (past the frame and block headers)
    flip_once(&b.root.0, &payload[100..132]);
    let flipped = engine(md, &b);
    assert!(flipped.set_record_codec(decoder()));
    let (bytes, failure, _) = get(&flipped, &b, &ctx, b"flip", None).await;
    assert!(bytes.is_empty(), "{} bytes delivered", bytes.len());
    assert_eq!(
        failure.expect("the GET fails").into_error().code(),
        pf::PF_CHECKSUM_MISMATCH
    );
}

/// The forwarded update body CP-023 sends for `compression_default` = the built-in reference (laid by the independent
/// encoder, `tools/fixture-ref/md_nsp_body.py`; CP-023's own test proves it forwards exactly these bytes).
fn update_compression_fixture() -> Vec<u8> {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../schemas/records/md/fixtures/namespace-security-profile-bodies/v1/update-compression-builtin.hex",
    );
    let hex = std::fs::read_to_string(p).unwrap();
    let hex = hex.trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// ALLOW (S4.8 task 3 slice B, end to end on a `provider-cp-010` build): the namespace default selected through the
/// PATCH route reaches a new bucket and its PUT/GET. The forwarded body of `PATCH .../security-profile` with
/// `compression_default` = the built-in reference is admitted by storage's update check (the one `update_input` runs),
/// becomes the 0xC0 row CP-019's writer builds (`next_profile`), stored and read back through the record codec; the
/// bucket created afterwards takes its compression from that row (`compression_for_new_bucket`) into the 0x03 record's
/// BucketContext, stored and read back; a PUT under that context over a real CP-014 pool stores a compressible object
/// LZ4 (`0x0102` v3 read back from disk, stored < logical) and its GET returns the bytes exactly, digest verified.
/// The transaction wiring of the two writes is CP-019's own test over its in-memory store
/// (`namespace_profile_compression_tests`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cp010_e2e_s48_patch_default_then_create_bucket_then_put_get_round_trips_lz4() {
    use nv_stx_cp_019_tikv_metadata::bucket_admin::compression_for_new_bucket;
    use nv_stx_cp_019_tikv_metadata::namespace_profile::next_profile;
    use nv_stx_metadata::records::namespace_security_profile::{
        NamespaceSecurityProfile, decode_defaults_update,
    };
    use nv_stx_metadata::records::policy_state::BucketRecord;
    use nv_stx_metadata::records::publication::{decode_body, encode_body};
    use nv_stx_types::Cbe;
    use nv_stx_types::generation::{BucketGeneration, PipelineGeneration};
    use nv_stx_types::profile::{BucketTransformConfig, EncryptionMode, MetadataValueProtection};
    // PATCH: the forwarded body, admitted by this build (CP-010 linked) before any grant
    let update = decode_defaults_update(&update_compression_fixture()).unwrap();
    crate::scc_metadata::admit_compression(&update, cfg!(feature = "provider-cp-010")).unwrap();
    // CP-019's next 0xC0 version (no stored profile: version 1), through the record codec as TiKV would hold it
    let row = next_profile(None, 1, update, MetadataValueProtection::None).unwrap();
    let row: NamespaceSecurityProfile = decode_body(&encode_body(&row).unwrap()).unwrap();
    // CreateBucket: the bucket's compression from that row, into the 0x03 record's context, stored and read back
    let compression = compression_for_new_bucket(Some(&row), &EncryptionMode::None).unwrap();
    let context = BucketTransformConfig {
        pipeline_generation: PipelineGeneration::new(1).unwrap(),
        deduplication: Selection::None,
        compression,
        encryption: tid(0x0E),
    }
    .bucket_context(
        tid(0x30),
        BucketGeneration::new(1).unwrap(),
        &EncryptionMode::None,
        tid(0x0F),
    );
    let record = BucketRecord {
        context: context.to_cbe_vec(),
        ..BucketRecord::default()
    };
    let stored_ctx = record.bucket_context().unwrap();
    assert_eq!(
        stored_ctx.compression,
        Selection::Selected(
            CodecSelection::new(BUILTIN_CP010_PROVIDER, BUILTIN_CP010_CODEC).unwrap()
        )
    );
    // PUT then GET under the stored context
    let ctx = ctx_for_transforms(
        ns(),
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::None,
            security_domain: tid(0x0F),
        },
        1,
        stored_ctx.compression,
    );
    let b = bed("s48b", product_repr());
    let md = Mem::default();
    let body = text(2 * RECORD as usize + 4321);
    let receipts = put_publish(&b, &ctx, &md, b"patched", &body, 5).await;
    assert_eq!(receipts.len(), 3);
    for rc in &receipts {
        assert!(rc.stored_length < rc.logical_length, "{rc:?}");
        let h = header_of(&b, &ctx, rc).await;
        assert_eq!(
            (h.compression_code, h.compression_version),
            (COMPRESSION_LZ4, 3)
        );
    }
    let with = engine(md, &b);
    assert!(with.set_record_codec(decoder()));
    let (bytes, failure, check) = get(&with, &b, &ctx, b"patched", None).await;
    assert!(failure.is_none(), "{failure:?}");
    assert!(bytes == body, "{} bytes back", bytes.len());
    assert_eq!(check, Some(PayloadCheck::DigestVerified));
}

/// Flips one byte of the only place `window` occurs in the pool's files, in place (no CRC rewritten).
fn flip_once(dir: &Path, window: &[u8]) {
    fn files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            if e.metadata().unwrap().is_dir() {
                files(&e.path(), out);
            } else {
                out.push(e.path());
            }
        }
    }
    let mut all = Vec::new();
    files(dir, &mut all);
    let hits: Vec<(std::path::PathBuf, usize)> = all
        .into_iter()
        .filter_map(|p| {
            let bytes = std::fs::read(&p).unwrap();
            bytes
                .windows(window.len())
                .position(|w| w == window)
                .map(|at| (p, at))
        })
        .collect();
    assert_eq!(hits.len(), 1, "harness: the window is in exactly one file");
    let (path, at) = &hits[0];
    let mut bytes = std::fs::read(path).unwrap();
    bytes[*at + 10] ^= 0x01;
    std::fs::write(path, bytes).unwrap();
}

/// DENY (SEAM-16 owner condition (b), the store half of a build without CP-010): a store whose registry is the
/// baseline alone (a build without `provider-cp-010`) refuses to write an `lz4` record, `PF_FORMAT_UNSUPPORTED`, so no
/// compressed record is ever stored under a registry that cannot read it; the codec's session is the only writer of
/// one. PRESERVE: the same store writes the raw (default-off) bucket's PUT, every record `none`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cp010_e2e_a_baseline_registry_refuses_lz4_records_and_writes_raw() {
    let b = bed("baseline", Arc::new(BaselineRepr));
    let ctx_lz = ctx(true);
    let home = write_scopes(&b.pools, &ctx_lz, CAP).unwrap()[0].1.clone();
    let body = text(RECORD as usize);
    let req = put_req(body.len() as u64, b"refused");
    let codec: Arc<dyn RecordCodec> = Arc::new(Cp010Codec);
    let mut s = PutSession::begin_compressed(
        &ctx_lz,
        &*b.set,
        home,
        &req,
        &limits(),
        StagingLeaseId::from_bytes([0x48; 16]).unwrap(),
        codec,
    )
    .unwrap();
    let e = match s.write(&body, &mut Ids(0xD1, 0)).await {
        Err(e) => e,
        Ok(()) => panic!("the lz4 record was written under a baseline registry"),
    };
    assert_eq!(e.code(), pf::PF_FORMAT_UNSUPPORTED);
    // PRESERVE: default off, a raw bucket's PUT on the same store is written raw
    let ctx_raw = ctx(false);
    assert!(
        crate::cp010::codec_for(&ctx_raw, false, false)
            .unwrap()
            .is_none()
    );
    let home = write_scopes(&b.pools, &ctx_raw, CAP).unwrap()[0].1.clone();
    let req = put_req(2 * RECORD + 1, b"raw");
    let mut s = PutSession::begin(
        &ctx_raw,
        &*b.set,
        home,
        &req,
        &limits(),
        StagingLeaseId::from_bytes([0x49; 16]).unwrap(),
    )
    .unwrap();
    s.write(&text(2 * RECORD as usize + 1), &mut Ids(0xD2, 0))
        .await
        .unwrap();
    let ready = s.finish().unwrap();
    assert_eq!(ready.receipts().len(), 3);
    assert!(ready.receipts().iter().all(|r| {
        r.representation == nv_stx_object_io::pipeline::put::RAW
            && r.stored_length == r.logical_length
    }));
}

/// What `md` published, for comparing a live publication with a replayed one (SEAM-05 INV-IO-09): each version's
/// generation, logical length, representation and whole digest, and each record's ID, representation, logical and
/// stored lengths and stored CRC-32C, in key order.
#[allow(
    clippy::type_complexity,
    reason = "the compared fields, one tuple each"
)]
fn published(
    md: &Mem,
) -> (
    Vec<(
        Vec<u8>,
        u64,
        Option<nv_stx_metadata::records::publication::Representation>,
        Vec<u8>,
    )>,
    Vec<(
        Vec<u8>,
        Option<nv_stx_metadata::records::record_directory::RecordRepresentation>,
        u64,
        u64,
        u32,
    )>,
) {
    use nv_stx_metadata::records::publication::ObjectVersion;
    use nv_stx_metadata::records::record_directory::RecordDirectoryEntry;
    let versions = md
        .rows_of::<ObjectVersion>()
        .into_iter()
        .map(|v| {
            (
                v.generation,
                v.logical_length,
                v.representation,
                v.payload_sha256,
            )
        })
        .collect();
    let records = md
        .rows_of::<RecordDirectoryEntry>()
        .into_iter()
        .map(|e| {
            (
                e.record_id,
                e.representation,
                e.logical_length,
                e.stored_length,
                e.payload_crc32c,
            )
        })
        .collect();
    (versions, records)
}

/// ALLOW and INV-IO-09 (S6.21 T1, the SEAM-05 owner's ruling of 22 November 2026; plan questions Q1 and Q3), over a
/// real CP-014 pool with the product registry and the real CP-010 codec. Three compressed one-sync PUTs each hold their
/// one record or their last, and write it through the session's codec with a v9 OBJECT_META carrier in its header:
/// - "one": one compressible record, its carrier LZ4;
/// - "three": two full compressible records and a short one, the carrier the short LZ4 record listing the other two;
/// - "tail": a compressible record then an incompressible one, the carrier stored `none` (stored == logical, INV-IO-11).
///
/// Each is published live and read back byte for byte. The process then "crashes": every store is dropped, and the pool
/// is reopened from disk. The scan finds the three carriers, each with the representation its header records and its
/// logical length; the replay's own reader (`serve::read_earlier`) checks each earlier record against its CRC entry;
/// and each body, rebuilt from those receipts alone (`PutReady::recovered_records`), is published under the same
/// identities into a fresh metadata store. That publication equals the live one: each version's generation, length,
/// representation and digest, and each record's ID, representation, logical and stored lengths and CRC. Each object
/// then reads back byte for byte from the reopened pool. The oracles are the bodies (the test's own bytes) and the record
/// headers read back from disk.
#[cfg(feature = "data-path")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cp010_e2e_s621_a_one_sync_compressed_put_replays_to_the_version_it_published_live() {
    use nv_stx_format::object_meta::{MetaAudit, ObjectMetaV1};
    use nv_stx_object_io::pipeline::put::{PutReady, RAW};
    let b = bed("s621", product_repr());
    let ctx = ctx(true);
    let lz4 = Representation {
        compression: BUILTIN_CP010_CODEC,
        ..RAW
    };
    let r = RECORD as usize;
    let mut tail = text(r);
    tail.extend(noise(9000, 5));
    let objects: [(&[u8], Vec<u8>, Representation); 3] = [
        (b"one", text(100_000), lz4),
        (b"three", text(2 * r + 70_001), lz4),
        (b"tail", tail, RAW),
    ];
    let req_of = |n: u8, key: &[u8], len: usize| {
        let mut req = put_req(len as u64, key);
        req.generation =
            nv_stx_types::id::InternalGenerationId::from_bytes([0x11 + n; 16]).unwrap();
        req
    };
    let live = Mem::default();
    for (n, (key, body, carrier)) in (0u8..).zip(&objects) {
        let home = write_scopes(&b.pools, &ctx, CAP).unwrap()[0].1.clone();
        let req = req_of(n, key, body.len());
        let codec = crate::cp010::codec_for(&ctx, false, false)
            .unwrap()
            .expect("a compressed bucket");
        let mut s = PutSession::begin_compressed(
            &ctx,
            &*b.set,
            home,
            &req,
            &limits(),
            StagingLeaseId::from_bytes([0x41 + n; 16]).unwrap(),
            codec,
        )
        .unwrap();
        let single = s.planned() == 1;
        let holds = if single {
            s.defer_single_record()
        } else {
            s.defer_last_record()
        };
        assert!(holds, "{n}: the compressed body is held one-sync");
        let mut rids = Ids(0xC5 + n, 0);
        for w in body.chunks(100_000) {
            s.write(w, &mut rids).await.unwrap();
        }
        let (mut ready, held) = s.finish_deferred().unwrap();
        let held = held.expect("the held record is handed over");
        let meta = ObjectMetaV1 {
            bucket: *req.bucket.as_bytes(),
            generation: *req.generation.as_bytes(),
            commit_id: *commit_of(n).as_bytes(),
            manifest_id: [0x71 + n; 16],
            policy_generation: 1,
            placement_generation: 1,
            committed_at_ns: 1,
            logical_length: ready.logical_length(),
            sha256: ready.sha256().copied(),
            etag: b"\"e\"".to_vec(),
            key: key.to_vec(),
            content_type: Vec::new(),
            principal: vec![0x16; 59],
            user_metadata: Vec::new(),
            tags: Vec::new(),
            records: Vec::new(),
            carrier_is_object: single,
            audit: Some(MetaAudit {
                request_id: [0x23 + n; 16],
                audit_event_id: [0xA3 + n; 16],
            }),
            part: None,
            complete: None,
            earlier: held.earlier().to_vec(),
            chain: None,
            condition: None,
            dedup_key_version: None,
        };
        let id = nv_stx_types::id::RecordId::from_bytes([0xE0 + n; 16]).unwrap();
        let rc = held.write(id, Some(meta.encode().unwrap())).await.unwrap();
        assert_eq!(
            rc.representation, *carrier,
            "{n}: the carrier's representation"
        );
        let h = header_of(&b, &ctx, &rc).await;
        assert_eq!(
            (h.compression_code, h.compression_version),
            (carrier.compression.code, carrier.compression.version),
            "{n}: the carrier's header on disk"
        );
        assert!(
            h.tlvs
                .iter()
                .any(|t| t.typ == nv_stx_format::object_meta::TLV_OBJECT_META),
            "{n}: the carrier's header holds the mark"
        );
        ready.push_deferred_receipt(rc).unwrap();
        let sha = *ready.sha256().expect("whole digest");
        let verdict = ready
            .verdict(commit_of(n), [0x5A; 16], body.len() as u64, &sha)
            .unwrap();
        publish_as(&live, &ctx, &req, &ready, &verdict, n).await;
    }
    let with = engine(copy_of(&live), &b);
    assert!(with.set_record_codec(decoder()));
    for (key, body, _) in &objects {
        let (bytes, failure, check) = get(&with, &b, &ctx, key, None).await;
        assert!(failure.is_none(), "live: {failure:?}");
        assert!(bytes == *body, "live: {} bytes back", bytes.len());
        assert_eq!(check, Some(PayloadCheck::DigestVerified));
    }
    // the crash: every store is closed
    drop(with);
    let Bed { root, set, pools } = b;
    let (pool_id, alloc) = (pools[0].id, pools[0].allocations[0].id);
    drop(set);
    // the restart: the carriers, from the pool's blocks alone
    let st = store_at(&root.0, pool_id, product_repr());
    let read = super::store_scope_only(&pools[0], &ctx);
    let found = st.scan_object_meta_blocking(&read).unwrap();
    assert_eq!(found.len(), objects.len(), "one carrier per object");
    let node: Vec<(&XfsStore, &[Allocation])> = vec![(&st, pools[0].allocations.as_slice())];
    let replayed = Mem::default();
    for (n, (key, body, carrier)) in (0u8..).zip(&objects) {
        let (m, rc) = found
            .iter()
            .find(|(m, _)| m.key == *key)
            .expect("the object's carrier");
        assert_eq!(m.logical_length, body.len() as u64, "{n}");
        assert_eq!(rc.representation, *carrier, "{n}: rebuilt from its header");
        // the replay's own reader checks each earlier record against its entry
        let mut receipts = if m.earlier.is_empty() {
            Vec::new()
        } else {
            crate::exec::serve::read_earlier(&node, CAP, &m.earlier, rc)
                .unwrap_or_else(|e| panic!("{n}: an earlier record refused: {}", e.code()))
        };
        receipts.push(rc.clone());
        let commit = CommitId::from_bytes(m.commit_id).unwrap();
        let (ready, verdict) =
            PutReady::recovered_records(commit, m.logical_length, m.sha256, receipts).unwrap();
        let req = req_of(n, key, body.len());
        publish_as(&replayed, &ctx, &req, &ready, &verdict, n).await;
    }
    // SEAM-05 INV-IO-09: the replayed publication is the live one
    let (lv, lr) = published(&live);
    assert_eq!(lv.len(), objects.len());
    assert_eq!(published(&replayed), (lv, lr), "replayed == live");
    drop(node);
    drop(st);
    let store = store_at(&root.0, pool_id, product_repr());
    let set = Arc::new(DriveSet::new(vec![store], DriveConfig::GENERIC).unwrap());
    set.bind_allocation(alloc, pool_id).unwrap();
    let b = Bed { root, set, pools };
    let after = engine(replayed, &b);
    assert!(after.set_record_codec(decoder()));
    for (key, body, _) in &objects {
        let (bytes, failure, check) = get(&after, &b, &ctx, key, None).await;
        assert!(failure.is_none(), "replayed: {failure:?}");
        assert!(bytes == *body, "replayed: {} bytes back", bytes.len());
        assert_eq!(check, Some(PayloadCheck::DigestVerified));
    }
}
