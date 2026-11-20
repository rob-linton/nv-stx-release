//! q150 P1 slice 2: crash-replay evidence for the one-sync CompleteMultipartUpload in a product build (no bed
//! feature). Every case runs the product pieces on one real CP-014 pool and the storage tests' in-memory metadata
//! double ([`Mem`], which survives every "kill" as TiKV would): the parts through `PutSession` and object-io
//! `commit_part`, the Complete through `bench_ack::BenchPut` (the place, the order stamp), a real
//! `CommitLane::for_record` and `complete_sync::complete_early` over `LivePorts` (the real `plan_complete`), and the
//! restart through `serve::scan_replay`, `serve::read_carriers` and `bench_replay::replay_namespace_quarantining`
//! over the start's own port (`MdReplay`). The oracle is the metadata rows, a GET of the object through the real
//! `GetEngine` on the reopened pool, and a Python `hashlib` digest of the body.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_cp_014_xfs_store::failpoints::{self, Failpoint};
use nv_stx_cp_014_xfs_store::store::XfsStore;
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{
    EncodedRecord, EncodedStore, PfError, ReadRequest, StoreScope, WriteBatch,
};
use nv_stx_errors::{NvStxError, err, s3};
use nv_stx_format::object_meta::{MetaAudit, MetaPart, ObjectMetaV1};
use nv_stx_format::segment::LaneClass;
use nv_stx_kernel::resources::metering::Metering;
use nv_stx_metadata::authority::{
    BucketRecordKey, MdError, MetadataAuthority, MetadataScope, MultipartPartKey,
    MultipartUploadKey, ObjectHeadKey, ObjectSelector, ReadSnapshot, ReadTs, Record, RecordKey,
    ScopePurpose, TxnOptions, VersionRecordView,
};
use nv_stx_metadata::records::multipart::{MultipartPart, MultipartUpload, UploadState};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState, Versioning};
use nv_stx_metadata::records::publication::ObjectHead;
use nv_stx_object_io::pipeline::engine::{EngineLimits, GetRequest, PutRequest, VersionSelector};
use nv_stx_object_io::pipeline::get::GetEngine;
use nv_stx_object_io::pipeline::multipart::{
    CompleteAudit, CompletePlan, CompleteRequest, ListedPart, PartCommitRequest, UploadRequest,
    commit_part, complete_upload, create_upload,
};
use nv_stx_object_io::pipeline::publication::PublishRequest;
use nv_stx_object_io::pipeline::put::{
    CommitLane, DeferredRecord, PutReady, PutSession, RecordIds,
};
use nv_stx_object_io::pipeline::read::ReadConfig;
use nv_stx_types::Cbe;
use nv_stx_types::id::BucketId;
use nv_stx_types::id::{
    AuditEventId, CommitId, InternalGenerationId, ManifestId, OutboxEventId, RecordId,
    StagingLeaseId, UploadId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::NamespaceScope;

use super::super::{Allocation, PoolData, read_scopes, write_scopes};
use super::{CAP, Root, SegIds, Snaps, allocation, open_store, publish_request_default, real_pool};
use crate::drives::{DriveConfig, DriveSet};
use crate::exec::audit_sealer::AuditSealer;
use crate::exec::audit_sealer::run_tests::{Mem, MemSnap, MemTxn, bucket, ctx};
use crate::exec::bench_ack::{BenchAck, BenchPut};
use crate::exec::bench_replay::{
    MdReplay, Quarantine, RecoveryLive, ReplayAuthority, Replayed, replay_namespace_quarantining,
};
use crate::exec::complete_sync::{
    CompletePorts, EarlyComplete, EarlyIds, LivePorts, complete_early,
};
use crate::exec::reclaim::Reclaimer;
use crate::exec::route_put::{BackgroundAuthority, MdBackground};

/// A part's size: S3's (and `plan_complete`'s C4) smallest non-final part, `multipart::MIN_PART_SIZE`.
const PART: usize = 5 << 20;

/// `hashlib.sha256(bytes(((i % 251) ^ (i >> 20)) & 0xff for i in range(10 << 20)))`: part 1 || part 2.
const SHA_WHOLE: &str = "f1c6bd58a853695b3fb01d78d6689bc7205f2e988028972f64e1dfbe4bd8e582";

/// The two parts' bodies joined (part 1 = the first [`PART`] bytes), checked against [`SHA_WHOLE`].
fn whole() -> Vec<u8> {
    let body: Vec<u8> = (0..2 * PART)
        .map(|i| ((i % 251) ^ (i >> 20)) as u8)
        .collect();
    assert_eq!(hex(&sha256(&body)), SHA_WHOLE, "harness: the body");
    body
}

fn sha256(b: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
        .as_ref()
        .to_vec()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A 16-byte ID `[fill, case (BE), n (BE), fill...]`: non-zero, distinct per fill, case and `n`.
fn id(fill: u8, case: u16, n: u16) -> [u8; 16] {
    let mut b = [fill; 16];
    b[1..3].copy_from_slice(&case.to_be_bytes());
    b[3..5].copy_from_slice(&n.to_be_bytes());
    b
}

/// The object key every case completes.
fn key() -> ObjectKey {
    ObjectKey::from_wire_bytes(b"q150-complete").unwrap()
}

/// Part `n`'s ETag (quoted, distinct per part).
fn etag(n: u16) -> Vec<u8> {
    format!("\"{n:04x}{}\"", "5e".repeat(14)).into_bytes()
}

/// The test's own WARN lines (and the product's, from this thread) on the test writer: shown with `--nocapture` or on a
/// failure.
fn log() -> tracing::subscriber::DefaultGuard {
    tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_test_writer()
            .finish(),
    )
}

// ---------------------------------------------------------------- the metadata double, as the start's replay reads it

/// The storage tests' [`Mem`] as a full metadata authority: `resolve` reads its rows through a snapshot
/// (`ReadSnapshot::resolve`: the head, then the version, as CP-019 resolves at one fresh timestamp). The bare double
/// answers `resolve` with `ERR_FEATURE_DISABLED`, which the start's replay port (`MdReplay::head`) would take as a
/// failed read. Everything else is the double's.
#[derive(Clone)]
struct MemAuth(Arc<Mem>);

impl MetadataAuthority for MemAuth {
    type Txn<'a> = MemTxn<'a>;
    type Snapshot<'a> = MemSnap;
    fn read_snapshot(
        &self,
        scope: &MetadataScope,
        at: Option<ReadTs>,
    ) -> impl Future<Output = Result<MemSnap, MdError>> + Send {
        self.0.read_snapshot(scope, at)
    }
    fn begin(
        &self,
        scope: &MetadataScope,
        opts: TxnOptions,
    ) -> impl Future<Output = Result<MemTxn<'_>, MdError>> + Send {
        self.0.begin(scope, opts)
    }
    async fn resolve(
        &self,
        scope: &MetadataScope,
        sel: &ObjectSelector,
    ) -> Result<VersionRecordView, MdError> {
        let mut snap = self.0.read_snapshot(scope, None).await?;
        snap.resolve(sel).await
    }
}

impl BackgroundAuthority for MemAuth {
    type Md = MemAuth;
    fn authority(&self) -> &MemAuth {
        self
    }
}

impl ReplayAuthority for MemAuth {
    /// The double keeps no locks across a restart: no settle (the port's `upto` is `None`, so this is never asked).
    fn sweep_lock_counts(
        &self,
        _rt: &tokio::runtime::Handle,
        _scope: &NamespaceScope,
        _upto: u64,
    ) -> Result<(usize, usize), NvStxError> {
        Err(NvStxError::builder(err::ERR_NOT_AVAILABLE).build())
    }
    /// No batched head read: every meta takes the replay's per-object step (`ReplayPort::current_generations`).
    fn head_generations(
        &self,
        _rt: &tokio::runtime::Handle,
        _scope: &NamespaceScope,
        _keys: &[(BucketId, ObjectKey)],
    ) -> Result<Vec<Option<[u8; 16]>>, NvStxError> {
        Err(NvStxError::builder(err::ERR_NOT_AVAILABLE).build())
    }
}

// ---------------------------------------------------------------- the store, counted

/// The Complete's carrier store: the node's drive set, every `write_records` call and every receipt it returned
/// noted. Each receipt names the lane fdatasync that made it durable (`sync_seq`, CP-014's per-segment counter of
/// successful syncs), so the distinct `(segment, sync_seq)` pairs are the fdatasyncs the Complete waited on.
struct Counted {
    inner: Arc<DriveSet<XfsStore>>,
    calls: AtomicUsize,
    receipts: Mutex<Vec<DurabilityReceipt>>,
    /// The lane class of each `write_records` batch, in call order.
    lanes: Mutex<Vec<LaneClass>>,
}

impl Counted {
    fn new(inner: &Arc<DriveSet<XfsStore>>) -> Self {
        Counted {
            inner: Arc::clone(inner),
            calls: AtomicUsize::new(0),
            receipts: Mutex::new(Vec::new()),
            lanes: Mutex::new(Vec::new()),
        }
    }

    /// `(write_records calls, receipts, distinct fdatasyncs)`.
    fn counts(&self) -> (usize, usize, usize) {
        let r = self.receipts.lock().unwrap();
        let syncs: BTreeSet<([u8; 16], u64)> = r
            .iter()
            .map(|r| (r.locator.segment_id, r.sync_seq))
            .collect();
        (self.calls.load(Ordering::SeqCst), r.len(), syncs.len())
    }
}

impl EncodedStore for Counted {
    async fn write_records(
        &self,
        scope: &StoreScope,
        batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.lanes.lock().unwrap().push(batch.lane);
        let out = self.inner.write_records(scope, batch).await;
        if let Ok(r) = &out {
            self.receipts.lock().unwrap().extend_from_slice(r);
        }
        out
    }

    async fn read_record<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        self.inner.read_record(scope, req, buf).await
    }

    async fn read_record_for_seal<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        self.inner.read_record_for_seal(scope, req, buf).await
    }
}

/// Record IDs `[0x7A, case, part, n...]`, distinct per case and part.
struct Rids(u16, u16, u32);

impl RecordIds for Rids {
    fn record_id(&mut self) -> Result<RecordId, NvStxError> {
        self.2 += 1;
        let mut b = id(0x7A, self.0, self.1);
        b[5..9].copy_from_slice(&self.2.to_be_bytes());
        Ok(RecordId::from_bytes(b).unwrap())
    }
}

/// A written part: its request, the session's result and, for a one-sync part, its held last record.
type WrittenPart<'s> = (
    PutRequest,
    PutReady,
    Option<DeferredRecord<'s, DriveSet<XfsStore>>>,
);

// ---------------------------------------------------------------- one node

/// One storage node: one real CP-014 pool of the context's namespace, the metadata double (it survives a kill), and
/// the process's reclaimer (C8a's pending-Complete hold).
struct Node {
    case: u16,
    root: Root,
    pools: Vec<PoolData>,
    md: Arc<Mem>,
    reclaim: Arc<Reclaimer>,
    rt: tokio::runtime::Runtime,
    /// Process starts so far (each opens its segments past the last one's).
    starts: u64,
}

impl Node {
    /// A fresh pool and metadata, with the context's bucket (unversioned, Active) and upload `case` Initiated.
    fn new(case: u16) -> (Node, Arc<DriveSet<XfsStore>>) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (pool, alloc) = (id(0xC5, case, 0), id(0xC6, case, 0));
        let ids = Arc::new(SegIds(AtomicU64::new(0)));
        let (root, store) =
            rt.block_on(async { real_pool(&format!("q150-{case}"), pool, alloc, &ids) });
        let pools = vec![PoolData {
            id: pool,
            allocations: vec![allocation(alloc)],
            placement: None,
        }];
        let node = Node {
            case,
            root,
            pools,
            md: Arc::new(Mem::default()),
            reclaim: Arc::new(Reclaimer::new(
                Duration::from_secs(3600),
                crate::stamp::tests::ANY,
            )),
            rt,
            starts: 1,
        };
        let set = node.set_of(store);
        node.seed_bucket();
        node.create_upload();
        (node, set)
    }

    fn pool(&self) -> [u8; 16] {
        self.pools[0].id
    }

    fn upload(&self) -> UploadId {
        UploadId::from_bytes(id(0xB1, self.case, 0)).unwrap()
    }

    fn set_of(&self, store: XfsStore) -> Arc<DriveSet<XfsStore>> {
        let set = Arc::new(DriveSet::new(vec![store], DriveConfig::GENERIC).unwrap());
        for p in &self.pools {
            for a in &p.allocations {
                set.bind_allocation(a.id, p.id).unwrap();
            }
        }
        set
    }

    /// The pool reopened from its root on disk, as a restart opens it (segment IDs past every earlier start's).
    fn reopen(&mut self) -> XfsStore {
        self.starts += 1;
        let ids = Arc::new(SegIds(AtomicU64::new(self.starts << 32)));
        let (root, pool) = (self.root.0.clone(), self.pool());
        self.rt
            .block_on(async move { open_store(&root, pool, &ids, 1 << 26) })
    }

    fn scope(&self) -> MetadataScope {
        MetadataScope::from_verified(&ctx(), ScopePurpose::ObjectIo).unwrap()
    }

    /// The context's bucket record, unversioned and Active (the one-sync Complete serves only an unversioned bucket).
    fn seed_bucket(&self) {
        let c = ctx();
        let b = c.bucket().unwrap();
        let rec = BucketRecord {
            bucket_id: b.bucket.as_bytes().to_vec(),
            name: b"q150".to_vec(),
            owner_principal: vec![6; 16],
            created_at_ns: 1,
            versioning: Versioning::Unversioned as i32,
            encryption_profile: b.encryption.id.as_bytes().to_vec(),
            pipeline_generation: b.pipeline_generation.get(),
            bucket_policy_generation: 1,
            state: BucketState::Active as i32,
            context: b.to_cbe_vec(),
            provider_attachment: Vec::new(),
            folders_ever: false,
            require_whole_sha256: false,
        };
        let k = BucketRecordKey { bucket: b.bucket }
            .encode(&self.scope())
            .unwrap();
        let mut body = Vec::new();
        rec.encode_body(&mut body).unwrap();
        self.md.rows.lock().unwrap().insert(k, (1, body));
    }

    fn create_upload(&self) {
        let c = ctx();
        let case = self.case;
        self.rt
            .block_on(create_upload(
                &*self.md,
                &UploadRequest {
                    ctx: &c,
                    bucket: bucket(),
                    key: &key(),
                    upload_id: self.upload(),
                    generation: InternalGenerationId::from_bytes(id(0x81, case, 0)).unwrap(),
                    commit_id: CommitId::from_bytes(id(0x82, case, 0)).unwrap(),
                    now_ns: 1,
                    placement_generation: 1,
                    checksum_alg: 0,
                    handoff_event_id: OutboxEventId::from_bytes(id(0x83, case, 0)).unwrap(),
                    versioning: None,
                    retention_time: None,
                },
            ))
            .expect("harness: the upload is Initiated");
    }

    /// Part `n`'s request (its own generation).
    fn part_req(&self, n: u16, len: usize) -> PutRequest {
        PutRequest {
            generation: InternalGenerationId::from_bytes(id(0x31, self.case, n)).unwrap(),
            ..super::put_req(len as u64, key().as_bytes())
        }
    }

    /// UploadPart `n` of `body` written through `PutSession` on the home pool (records of `record_size`), with
    /// `defer` holding its last record for a one-sync carrier. `Err`: a write failed (no receipt, nothing to commit).
    fn write_part<'s>(
        &self,
        set: &'s DriveSet<XfsStore>,
        n: u16,
        body: &[u8],
        record_size: u64,
        defer: bool,
    ) -> Result<WrittenPart<'s>, NvStxError> {
        let c = ctx();
        let req = self.part_req(n, body.len());
        let home = write_scopes(&self.pools, &c, CAP).unwrap()[0].1.clone();
        let limits = EngineLimits {
            record_size,
            ..EngineLimits::DEFAULT
        };
        self.rt.block_on(async {
            let mut s = PutSession::begin(
                &c,
                set,
                home,
                &req,
                &limits,
                StagingLeaseId::from_bytes(id(0x41, self.case, n)).unwrap(),
            )?;
            if defer {
                assert!(
                    s.defer_last_record(),
                    "harness: the part holds its last record"
                );
            }
            let mut rids = Rids(self.case, n, 0);
            for w in body.chunks(1 << 20) {
                s.write(w, &mut rids).await?;
            }
            if defer {
                let (ready, held) = s.finish_deferred()?;
                Ok((req, ready, held))
            } else {
                Ok((req, s.finish()?, None))
            }
        })
    }

    /// The two-sync part commit (object-io `commit_part`) of a written part `n`, as the part arm builds it.
    fn commit_part(&self, n: u16, req: &PutRequest, ready: &PutReady) {
        let c = ctx();
        let case = self.case;
        let sha = *ready.sha256().expect("whole digest");
        let commit = CommitId::from_bytes(id(0x61, case, n)).unwrap();
        let verdict = ready.verdict(commit, [0x5A; 16], req.len, &sha).unwrap();
        let staged = PublishRequest {
            commit_id: commit,
            manifest_id: ManifestId::from_bytes(id(0x71, case, n)).unwrap(),
            receipts: ready.receipts(),
            etag: etag(n),
            committed_at_ns: i64::from(n),
            audit_event_id: AuditEventId::from_bytes(id(0xA3, case, n)).unwrap(),
            outbox_event_id: OutboxEventId::from_bytes(id(0x22, case, n)).unwrap(),
            handoff_event_id: OutboxEventId::from_bytes(id(0x23, case, n)).unwrap(),
            staged_event_id: None,
            ..publish_request_default(&c, req, &verdict)
        };
        self.rt
            .block_on(commit_part(
                &*self.md,
                &PartCommitRequest {
                    staged: &staged,
                    upload_id: self.upload(),
                    part_number: n,
                    checksum_alg: 0,
                    checksum: None,
                    leaves: &[],
                },
            ))
            .expect("harness: the part commits");
    }

    /// The two parts of [`whole`], each written and committed (two-sync).
    fn two_parts(&self, set: &DriveSet<XfsStore>, body: &[u8]) {
        for n in 1..=2u16 {
            let at = usize::from(n - 1) * PART;
            let (req, ready, _) = self
                .write_part(set, n, &body[at..at + PART], 4 << 20, false)
                .expect("harness: the part is written");
            self.commit_part(n, &req, &ready);
        }
    }

    /// The background publisher and the start's replay publisher over the double, as the exec host builds them.
    fn background(&self) -> MdBackground<MemAuth> {
        MdBackground {
            meta: MemAuth(Arc::clone(&self.md)),
            reclaim: Arc::clone(&self.reclaim),
            cap: CAP,
            sealer: Arc::new(AuditSealer::new(
                [1; 16],
                None,
                None,
                crate::stamp::tests::ANY,
            )),
            feed: None,
            index: None,
            metering: Metering::Disabled,
        }
    }

    /// The live view a restarted node's replay mints under (its own admission, the context's namespace and bucket).
    fn live(&self) -> RecoveryLive {
        use nv_stx_kernel::authority::{LiveNamespace, LocalService};
        use nv_stx_types::context::AdmissionRef;
        use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
        let c = ctx();
        let issuer = ServiceInstanceRef {
            node: c.issuer().node,
            role: ServiceRole::Storage,
        };
        let b = c.bucket().cloned().unwrap();
        let local = LocalService {
            issuer,
            admission: AdmissionRef {
                service: issuer,
                ..*c.admission()
            },
        };
        RecoveryLive {
            local,
            admission: Some(local.admission),
            scope: *c.scope(),
            namespace: Some(LiveNamespace {
                profile: *c.profile(),
                policy_generation: c.policy_generation(),
                storage_format: c.storage_format(),
                namespace_epoch: c.fencing().namespace_epoch,
            }),
            buckets: std::collections::HashMap::from([(b.bucket, b)]),
            versioned: std::collections::HashSet::new(),
        }
    }

    /// The restart: the pool reopened from disk, the start's scan (`serve::scan_replay`), its Complete carriers read as
    /// the start reads them (`serve::read_carriers`), and the start's replay (`replay_namespace_quarantining` over
    /// `MdReplay`) on the surviving metadata. Returns the replay's counts and the metas the scan listed.
    fn restart(&mut self) -> (Replayed, Vec<ObjectMetaV1>) {
        let store = self.reopen();
        let a = &self.pools[0].allocations[0];
        let read = super::super::replay_read_scope(a, CAP).unwrap();
        let live = self.live();
        let quarantine = Quarantine::new();
        let scan = super::super::scan_replay(&store, &read, &live.scope, &quarantine).unwrap();
        let metas = scan.metas;
        let listed: Vec<ObjectMetaV1> = metas.iter().map(|(m, _)| m.clone()).collect();
        let carriers = super::super::read_carriers(self.rt.handle(), &store, &read, &metas);
        let node: Vec<(&XfsStore, &[Allocation])> =
            vec![(&store, self.pools[0].allocations.as_slice())];
        let port = MdReplay {
            meta: MemAuth(Arc::clone(&self.md)),
            publisher: self.background(),
            rt: self.rt.handle().clone(),
            upto: None,
            carriers,
            earlier: Box::new(|e, c| super::super::read_earlier(&node, CAP, e, c)),
            link: Box::new(|e, c| super::super::read_link(&node, CAP, e, c)),
            given_up: Arc::default(),
            left: Arc::default(),
            // a node never released (#2968's design B: no release-era carrier, the gate unread)
            reconcile: crate::exec::bench_replay::Reconcile::default(),
            held: crate::exec::bench_replay::HeldRecords::default(),
            // no per-key held markers on this port (S6.23, #2997): it keeps nothing
            keys: None,
        };
        let mut n = 0u16;
        let case = self.case;
        let replayed = replay_namespace_quarantining(
            &port,
            &live,
            metas,
            &crate::exec::bench_replay::deadline,
            &mut || {
                n += 1;
                Ok((
                    AuditEventId::from_bytes(id(0xE1, case, n)).unwrap(),
                    OutboxEventId::from_bytes(id(0xE2, case, n)).unwrap(),
                    OutboxEventId::from_bytes(id(0xE3, case, n)).unwrap(),
                ))
            },
            &mut |_| false,
            &quarantine,
            &[],
        )
        .unwrap_or_else(|e| panic!("case {case}: the start's replay failed: {e:?}"));
        (replayed, listed)
    }

    /// The current head's generation of the key, the upload's state, and which of parts `1..=parts` have a row.
    fn state(&self, parts: u16) -> (Option<[u8; 16]>, UploadState, Vec<bool>) {
        let s = self.scope();
        let head = self
            .md
            .get::<ObjectHead>(
                &s,
                &ObjectHeadKey {
                    bucket: bucket(),
                    key: key(),
                },
            )
            .map(|h| <[u8; 16]>::try_from(h.current.as_slice()).unwrap());
        let upload = self
            .md
            .get::<MultipartUpload>(
                &s,
                &MultipartUploadKey {
                    bucket: bucket(),
                    upload: self.upload(),
                },
            )
            .expect("the upload row stays")
            .upload_state()
            .unwrap();
        let rows = (1..=parts)
            .map(|part| {
                self.md
                    .get::<MultipartPart>(
                        &s,
                        &MultipartPartKey {
                            bucket: bucket(),
                            upload: self.upload(),
                            part,
                        },
                    )
                    .is_some()
            })
            .collect();
        (head, upload, rows)
    }

    /// The completions the upload row records (a Complete published twice would record two).
    fn completions(&self) -> usize {
        self.md
            .get::<MultipartUpload>(
                &self.scope(),
                &MultipartUploadKey {
                    bucket: bucket(),
                    upload: self.upload(),
                },
            )
            .expect("the upload row stays")
            .completions
            .len()
    }

    /// A GET of the key's current version through the real `GetEngine` over a fresh open of the pool and a copy of the
    /// metadata rows: the bytes handed out, or the error that ended it.
    fn get(&mut self) -> Result<Vec<u8>, String> {
        let store = self.reopen();
        let set = self.set_of(store);
        let rows = Mem::default();
        *rows.rows.lock().unwrap() = self.md.rows.lock().unwrap().clone();
        let c = ctx();
        let scopes = read_scopes(&self.pools, &c, CAP).unwrap();
        self.rt.block_on(async {
            let slots = nv_stx_kernel::resources::buffers::HostPool::new(
                nv_stx_kernel::resources::buffers::PoolConfig {
                    slots: 8,
                    slot_bytes: crate::pools::GET_SLOT_BYTES,
                    align: 64,
                },
            )
            .unwrap();
            let engine = GetEngine::start(
                Snaps(rows, None),
                set,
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
            let get = GetRequest {
                bucket: bucket(),
                key: key(),
                version: VersionSelector::Current,
                range: None.into(),
            };
            let exec = nv_stx_types::generation::ExecutionGeneration::new(1).unwrap();
            let mut g = engine
                .get(Arc::clone(&c), &get, scopes, exec)
                .await
                .map_err(|e| format!("{e:?}"))?;
            let mut got = Vec::new();
            while let Some(item) = g.next().await {
                got.extend_from_slice(item.map_err(|e| format!("{e:?}"))?.view());
            }
            Ok(got)
        })
    }
}

// ---------------------------------------------------------------- the Complete

/// Where a crash case strikes the one-sync Complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kill {
    /// No fault: the answered Complete is handed to its publication thread, which publishes it; then the restart.
    Clean,
    /// `pf.lane.fdatasync` armed on the pool for the carrier write's shared fdatasync.
    Sync,
    /// `pf.lane.torn_tail` armed on the pool: the carrier record is written half, with no trailer.
    Torn,
    /// Answered (the carrier durable), then killed before its publication: the job is dropped unsent.
    AfterAck,
    /// Killed after the plan, before the carrier write: nothing written.
    BeforeCarrier,
}

/// What one Complete case did before the kill.
#[derive(Debug)]
struct Ran {
    /// The client was answered 200 (`EarlyComplete::Acked`, or the two-sync commit returned).
    answered: bool,
    /// The armed point fired (it was spent).
    fired: bool,
    /// The carrier store's `(write_records calls, receipts, distinct fdatasyncs)` over the Complete.
    writes: (usize, usize, usize),
}

/// The Complete's identities in case `case`.
fn complete_ids(case: u16) -> (InternalGenerationId, EarlyIds, StagingLeaseId) {
    (
        InternalGenerationId::from_bytes(id(0x75, case, 0)).unwrap(),
        EarlyIds {
            record_id: RecordId::from_bytes(id(0x7C, case, 0)).unwrap(),
            audit_event_id: AuditEventId::from_bytes(id(0x79, case, 0)).unwrap(),
            outbox_event_id: OutboxEventId::from_bytes(id(0x7A, case, 0)).unwrap(),
        },
        StagingLeaseId::from_bytes(id(0x7D, case, 0)).unwrap(),
    )
}

/// The Complete request of parts `1..=parts` in case `case` (`T_c` = `committed_at_ns`).
fn complete_req<'a>(
    c: &'a nv_stx_types::context::RequestContext,
    case: u16,
    k: &'a ObjectKey,
    listed: &'a [ListedPart<'a>],
    committed_at_ns: i64,
) -> CompleteRequest<'a> {
    let (generation, ids, _) = complete_ids(case);
    CompleteRequest {
        expected_head: None,
        if_none_match_any: false,
        metered: false,
        ctx: c,
        bucket: bucket(),
        key: k,
        upload_id: UploadId::from_bytes(id(0xB1, case, 0)).unwrap(),
        generation,
        commit_id: CommitId::from_bytes(id(0x76, case, 0)).unwrap(),
        manifest_id: ManifestId::from_bytes(id(0x77, case, 0)).unwrap(),
        parts: listed,
        committed_at_ns,
        placement_generation: 1,
        handoff_event_id: OutboxEventId::from_bytes(id(0x78, case, 0)).unwrap(),
        committed_event_id: None,
        audit: CompleteAudit {
            audit_event_id: ids.audit_event_id,
            outbox_event_id: ids.outbox_event_id,
        },
        metadata: None,
        gated: None,
        gate: None,
        release: None,
        versioning: None,
        retention_time: None,
    }
}

/// The listed parts `1..=parts` (their ETags as the parts committed them).
fn listed(etags: &[Vec<u8>]) -> Vec<ListedPart<'_>> {
    etags
        .iter()
        .enumerate()
        .map(|(i, e)| ListedPart {
            part_number: u32::try_from(i + 1).unwrap(),
            etag: e,
            checksum_alg: 0,
            checksum: &[],
        })
        .collect()
}

/// One Complete of parts `1..=parts` on `node`, the arm's order (`SessionExec::complete_one_sync`): the key's place
/// (`BenchPut::start`; `two_sync_process` set: refused, and the Complete takes the two-sync commit,
/// `multipart::complete_upload`), the order stamp through the slot, the C8a hold, then `complete_early` over the live
/// ports with `kill` injected. Every store and the job are dropped at its end (the kill).
fn run_complete(
    node: &Node,
    set: Arc<DriveSet<XfsStore>>,
    parts: u16,
    kill: Kill,
    two_sync_process: bool,
) -> (Ran, Option<EarlyComplete>) {
    let c = ctx();
    let case = node.case;
    let k = key();
    let etags: Vec<Vec<u8>> = (1..=parts).map(etag).collect();
    let list = listed(&etags);
    let (_, ids, lease) = complete_ids(case);
    let armed = match kill {
        Kill::Sync => Some(Failpoint::Fdatasync),
        Kill::Torn => Some(Failpoint::TornTail),
        _ => None,
    };
    let ack = Arc::new(BenchAck::default());
    if two_sync_process {
        ack.two_sync_process("q150 P1 preserve: one-sync off for this process");
    }
    let bench = BenchPut {
        ack: Arc::clone(&ack),
        publisher: Arc::new(node.background()),
        live: Some(Arc::clone(&node.reclaim)),
        rt: node.rt.handle().clone(),
        #[cfg(feature = "dev-failpoints")]
        failpoints: Arc::default(),
    };
    let counted = Counted::new(&set);
    if let Some(f) = armed {
        failpoints::arm(node.pool(), f, 1);
    }
    let (answered, early) = match bench.start(c.scope(), bucket(), k.as_bytes(), lease) {
        None => {
            assert!(
                two_sync_process,
                "case {case}: no place for a Complete on a one-sync process"
            );
            // the two-sync path: the completion is committed before the answer, nothing is written to a pool
            let req = complete_req(&c, case, &k, &list, 3_000);
            let done = node.rt.block_on(complete_upload(&*node.md, &req));
            (done.is_ok(), None)
        }
        Some(slot) => {
            assert!(
                !two_sync_process,
                "case {case}: a place on a two-sync process"
            );
            // a TSO well past the parts' commit times
            let committed_at_ns = slot.issue(2_000_000u64 << 18);
            let req = complete_req(&c, case, &k, &list, committed_at_ns);
            let write = write_scopes(&node.pools, &c, CAP).unwrap()[0].1.clone();
            let lane = CommitLane::for_record(&counted, write, &c, lease).unwrap();
            let md = MemAuth(Arc::clone(&node.md));
            let ports = LivePorts {
                md: &md,
                lane: &lane,
                rt: node.rt.handle(),
            };
            let pending = Arc::new(node.reclaim.live().hold_complete(req.upload_id));
            if kill == Kill::BeforeCarrier {
                let plan = ports.plan(&req).unwrap();
                assert!(
                    matches!(plan, CompletePlan::Assembled { .. }),
                    "case {case}: {plan:?}"
                );
                drop(slot);
                (false, None)
            } else {
                match complete_early(&ports, &req, ids) {
                    EarlyComplete::Acked(outcome, mut job) => {
                        assert_eq!(outcome.generation, req.generation);
                        if let Some(c) = job.complete.as_mut() {
                            c.pending = Some(pending);
                        }
                        match kill {
                            Kill::AfterAck => {
                                // killed between the answer and the hand-off: nothing published
                                drop(job);
                                drop(slot);
                            }
                            _ => {
                                assert!(slot.send(job).is_ok(), "case {case}: the thread is alive");
                                assert!(
                                    ack.wait_key(bucket(), k.as_bytes(), Duration::from_secs(30)),
                                    "case {case}: the background publication ended"
                                );
                            }
                        }
                        (true, None)
                    }
                    other => {
                        drop(slot);
                        (false, Some(other))
                    }
                }
            }
        }
    };
    let fired = armed.is_some_and(|f| failpoints::remaining(node.pool(), f) == 0);
    failpoints::disarm(node.pool());
    let writes = counted.counts();
    drop(bench);
    drop(counted);
    drop(set);
    (
        Ran {
            answered,
            fired,
            writes,
        },
        early,
    )
}

/// What the pool and the metadata hold after the restart.
#[derive(Debug, PartialEq, Eq)]
enum Left {
    /// The key's head is the Complete's generation, the upload `Completed`, and a GET returns exactly part 1 || part 2.
    Completed,
    /// No head, the upload still `Initiated`, both part rows intact.
    Initiated,
}

/// The oracle: after the restart the node holds the Complete published whole, or not at all with its upload intact;
/// never a head over a short or missing part.
fn left(node: &mut Node, body: &[u8], at: &str) -> Left {
    let (generation, _, _) = complete_ids(node.case);
    let (head, upload, rows) = node.state(2);
    match head {
        Some(g) => {
            assert_eq!(
                &g,
                generation.as_bytes(),
                "{at}: the head names another generation"
            );
            assert_eq!(
                upload,
                UploadState::Completed,
                "{at}: a head over an open upload"
            );
            assert_eq!(node.completions(), 1, "{at}: completed exactly once");
            let got = node
                .get()
                .unwrap_or_else(|e| panic!("{at}: the completed object does not read: {e}"));
            assert!(
                got.len() == body.len() && got == body,
                "{at}: a head over a short or wrong body ({} of {} bytes)",
                got.len(),
                body.len()
            );
            assert_eq!(hex(&sha256(&got)), SHA_WHOLE, "{at}");
            Left::Completed
        }
        None => {
            assert_eq!(
                upload,
                UploadState::Initiated,
                "{at}: no head, the upload {upload:?}"
            );
            assert_eq!(rows, vec![true, true], "{at}: a part row is gone");
            Left::Initiated
        }
    }
}

/// q150 P1 (plan §2-§3, XO Q1 accepted): a one-sync CompleteMultipartUpload of two 5 MiB parts in a product build is
/// killed at each step after its plan, and the start's real replay runs over the reopened pool and the surviving
/// metadata. ALLOW: a Complete that was answered is always published whole after the restart (the clean case, whose
/// background publication ran, and the one killed after its ack and before its hand-off, which only the replay can
/// publish). DENY: one killed before its carrier (plan only), or whose carrier's fdatasync failed or whose carrier was
/// torn, was not answered, and the node holds it either whole or not at all, its upload `Initiated` with both part
/// rows; never a head over a short or missing part. The oracle is the metadata rows, a GET through the real `GetEngine`
/// and a Python `hashlib` digest of part 1 || part 2. PRESERVE: the same cases on a process with `two_sync_process` set
/// take no place, write nothing to the pool (no point fires, the scan lists no carrier) and complete through the
/// two-sync commit, read back whole.
#[test]
fn q150_p1_a_one_sync_complete_killed_at_every_step_is_whole_or_absent_after_the_replay() {
    let _log = log();
    let body = whole();
    let kills = [
        Kill::Clean,
        Kill::Sync,
        Kill::Torn,
        Kill::AfterAck,
        Kill::BeforeCarrier,
    ];
    for (i, kill) in kills.into_iter().enumerate() {
        let case = 1 + u16::try_from(i).unwrap();
        let at = format!("case {case} ({kill:?})");
        let (mut node, set) = Node::new(case);
        node.two_parts(&set, &body);
        let (ran, early) = run_complete(&node, set, 2, kill, false);
        let head_before = node.state(2).0;
        let (replayed, metas) = node.restart();
        let got = left(&mut node, &body, &at);
        let carriers = metas.iter().filter(|m| m.complete.is_some()).count();
        tracing::warn!(
            case,
            kill = ?kill,
            answered = ran.answered,
            fired = ran.fired,
            writes = ?ran.writes,
            carriers,
            replayed = ?replayed,
            left = ?got,
            "q150 P1 complete crash case"
        );
        match kill {
            Kill::Clean | Kill::AfterAck => {
                assert!(ran.answered, "{at}: the Complete was answered");
                assert_eq!(
                    got,
                    Left::Completed,
                    "{at}: an answered Complete is published"
                );
                assert_eq!(
                    ran.writes,
                    (1, 1, 1),
                    "{at}: one carrier record under one fdatasync"
                );
                assert_eq!(carriers, 1, "{at}: the scan lists its carrier");
                // before the restart: the clean case's background publication made it the head, the one killed after
                // its ack left no head
                let want_before = (kill == Kill::Clean).then_some(*complete_ids(case).0.as_bytes());
                assert_eq!(
                    head_before, want_before,
                    "{at}: the head before the restart"
                );
                // replayed once. The double keeps each commit's marker in `Mem::markers`, not as a row (run_tests.rs
                // `MemTxn::apply`), so the replay's marker read (`reconcile::marker_state`) answers Absent for the
                // clean case too and re-runs its ordered publication, which finds the upload Completed by the same
                // root (`CompleteFate::Repeated`: marker only, no second completion, checked by `left`); on TiKV the
                // marker row reads Committed (`settled`)
                assert_eq!(
                    replayed.published + replayed.settled,
                    1,
                    "{at}: the replay settles the answered Complete once"
                );
            }
            Kill::Sync | Kill::Torn => {
                assert!(ran.fired, "{at}: the point fired on the carrier write");
                assert!(
                    !ran.answered,
                    "{at}: a failed carrier write is never answered"
                );
                assert!(
                    matches!(early, Some(EarlyComplete::Answer(Err(_)))),
                    "{at}: the client sees the failure"
                );
                if kill == Kill::Torn {
                    assert_eq!(
                        got,
                        Left::Initiated,
                        "{at}: a torn carrier is never published"
                    );
                }
            }
            Kill::BeforeCarrier => {
                assert!(!ran.answered);
                assert_eq!(ran.writes, (0, 0, 0), "{at}: the plan writes nothing");
                assert_eq!(got, Left::Initiated, "{at}");
                assert_eq!(carriers, 0, "{at}");
            }
        }
    }
    // PRESERVE: the same cases with one-sync off for the process
    for (i, kill) in kills.into_iter().enumerate() {
        let case = 11 + u16::try_from(i).unwrap();
        let at = format!("case {case} ({kill:?}, two_sync_process)");
        let (mut node, set) = Node::new(case);
        node.two_parts(&set, &body);
        let (ran, early) = run_complete(&node, set, 2, kill, true);
        assert!(early.is_none(), "{at}: complete_early never ran");
        assert!(ran.answered, "{at}: the two-sync commit answers");
        assert!(!ran.fired, "{at}: no pool write, so no point fires");
        assert_eq!(ran.writes, (0, 0, 0), "{at}: no carrier is written");
        let (_, metas) = node.restart();
        assert!(
            metas.iter().all(|m| m.complete.is_none()),
            "{at}: the scan lists no Complete carrier"
        );
        assert_eq!(left(&mut node, &body, &at), Left::Completed, "{at}");
    }
}

// ---------------------------------------------------------------- XO Q1 (a): the part-side link

/// How part 2 is written, and where it is killed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PartKill {
    /// Two-sync part (`commit_part` after the session's receipts): `pf.lane.fdatasync` armed on its data batch.
    TwoSyncSync,
    /// Two-sync part: `pf.lane.torn_tail` armed on its data batch.
    TwoSyncTorn,
    /// Two-sync part, no fault: written and committed (ALLOW).
    TwoSyncClean,
    /// One-sync part (its last record held as the OBJECT_META carrier with the part section): fdatasync of its data.
    OneSyncDataSync,
    /// One-sync part: its first data batch torn.
    OneSyncDataTorn,
    /// One-sync part: the carrier's fdatasync fails.
    OneSyncCarrierSync,
    /// One-sync part: the carrier torn.
    OneSyncCarrierTorn,
    /// One-sync part: killed after its data, before its carrier write.
    OneSyncBeforeCarrier,
    /// One-sync part, no fault: answered (carrier durable), killed before its publication (ALLOW: the replay commits
    /// its row).
    OneSyncAnswered,
}

/// Part 2 of [`whole`] written as `kill` says, on `node` (part 1 committed). Returns whether the part was answered (its
/// last receipt returned) and whether the armed point fired.
fn write_part_2(
    node: &Node,
    set: &DriveSet<XfsStore>,
    body: &[u8],
    kill: PartKill,
) -> (bool, bool) {
    use PartKill as P;
    let c = ctx();
    let case = node.case;
    let part = &body[PART..];
    let point = |p: Failpoint| {
        failpoints::arm(node.pool(), p, 1);
        Some(p)
    };
    let mut armed;
    let answered = match kill {
        P::TwoSyncSync | P::TwoSyncTorn | P::TwoSyncClean => {
            armed = match kill {
                P::TwoSyncSync => point(Failpoint::Fdatasync),
                P::TwoSyncTorn => point(Failpoint::TornTail),
                _ => None,
            };
            match node.write_part(set, 2, part, 4 << 20, false) {
                // a part with every receipt is committed (the part arm's order: receipts, then the row)
                Ok((req, ready, _)) => {
                    node.commit_part(2, &req, &ready);
                    true
                }
                // no receipt: nothing names the part's records, so nothing can commit it
                Err(_) => false,
            }
        }
        _ => {
            armed = match kill {
                P::OneSyncDataSync => point(Failpoint::Fdatasync),
                P::OneSyncDataTorn => point(Failpoint::TornTail),
                _ => None,
            };
            match node.write_part(set, 2, part, 4 << 20, true) {
                Err(_) => false,
                Ok((req, ready, held)) => {
                    let held = held.expect("harness: a held last record");
                    armed = match kill {
                        P::OneSyncCarrierSync => point(Failpoint::Fdatasync),
                        P::OneSyncCarrierTorn => point(Failpoint::TornTail),
                        _ => armed,
                    };
                    if kill == P::OneSyncBeforeCarrier {
                        false
                    } else {
                        // the part's OBJECT_META carrier as the part arm writes it (`object_meta_value`): the part
                        // section, every earlier record named from its receipt
                        let meta = ObjectMetaV1 {
                            bucket: *req.bucket.as_bytes(),
                            generation: *req.generation.as_bytes(),
                            commit_id: id(0x61, case, 2),
                            manifest_id: id(0x71, case, 2),
                            policy_generation: c.policy_generation().get(),
                            placement_generation: 1,
                            committed_at_ns: 2,
                            logical_length: ready.logical_length(),
                            sha256: ready.sha256().copied(),
                            etag: etag(2),
                            key: req.key.as_bytes().to_vec(),
                            content_type: Vec::new(),
                            principal: Cbe::to_cbe_vec(c.principal()),
                            user_metadata: Vec::new(),
                            tags: Vec::new(),
                            records: Vec::new(),
                            carrier_is_object: false,
                            audit: Some(MetaAudit {
                                request_id: *c.request_id().as_bytes(),
                                audit_event_id: id(0xA3, case, 2),
                            }),
                            part: Some(MetaPart {
                                upload_id: *node.upload().as_bytes(),
                                part_number: 2,
                                checksum_alg: 0,
                                checksum: Vec::new(),
                            }),
                            complete: None,
                            earlier: held.earlier().to_vec(),
                            chain: None,
                        };
                        let carrier = RecordId::from_bytes(id(0x7B, case, 2)).unwrap();
                        node.rt
                            .block_on(held.write(carrier, Some(meta.encode().unwrap())))
                            .is_ok()
                    }
                }
            }
        }
    };
    let fired = armed.is_some_and(|p| failpoints::remaining(node.pool(), p) == 0);
    failpoints::disarm(node.pool());
    (answered, fired)
}

/// q150 P1, XO Q1 addition (a), the part-side link of the durability proof: a part killed after its data write and
/// before that data's fdatasync (the sync fails, or the write is torn, or the process stops before the carrier) leaves
/// NO MultipartPart row after the start's real replay, so a Complete can never reference a non-durable part: the
/// one-sync Complete over parts 1 and 2 is refused `InvalidPart` (`S3_PART_INVALID`) with nothing written to the pool.
/// Both part forms: two-sync (`commit_part` needs the session's receipts, which a failed sync never issues) and
/// one-sync (MP1: the replay commits a part only from a carrier the scan verified, whose earlier records the replay
/// reads back whole). A failed fdatasync leaves the written bytes in the page cache, which this harness's kill cannot
/// drop, so after a sync fault the part may also be found durable; then the Complete over it reads back exactly part 1
/// || part 2 (never short). ALLOW: a part answered (a two-sync part committed, a one-sync part whose carrier returned
/// its receipt and was killed before its publication) has its row after the replay, and the one-sync Complete over it
/// is answered and reads back whole.
#[test]
fn q150_p1_a_part_killed_before_its_fdatasync_has_no_row_and_no_complete_references_it() {
    let _log = log();
    use PartKill as P;
    let body = whole();
    let kills = [
        P::TwoSyncSync,
        P::TwoSyncTorn,
        P::TwoSyncClean,
        P::OneSyncDataSync,
        P::OneSyncDataTorn,
        P::OneSyncCarrierSync,
        P::OneSyncCarrierTorn,
        P::OneSyncBeforeCarrier,
        P::OneSyncAnswered,
    ];
    for (i, kill) in kills.into_iter().enumerate() {
        let case = 21 + u16::try_from(i).unwrap();
        let at = format!("case {case} ({kill:?})");
        let (mut node, set) = Node::new(case);
        let (req, ready, _) = node
            .write_part(&set, 1, &body[..PART], 4 << 20, false)
            .unwrap();
        node.commit_part(1, &req, &ready);
        let (answered, fired) = write_part_2(&node, &set, &body, kill);
        drop(set);
        // the kill, the restart and the start's replay
        let (replayed, _) = node.restart();
        let (_, upload, rows) = node.state(2);
        assert_eq!(upload, UploadState::Initiated, "{at}");
        assert!(rows[0], "{at}: part 1 stays");
        let strict = matches!(
            kill,
            P::TwoSyncSync
                | P::TwoSyncTorn
                | P::OneSyncDataTorn
                | P::OneSyncCarrierTorn
                | P::OneSyncBeforeCarrier
        );
        if matches!(
            kill,
            P::TwoSyncSync
                | P::TwoSyncTorn
                | P::OneSyncDataSync
                | P::OneSyncDataTorn
                | P::OneSyncCarrierSync
                | P::OneSyncCarrierTorn
        ) {
            assert!(fired, "{at}: the point fired");
            assert!(
                !answered,
                "{at}: a part whose sync failed is never answered"
            );
        }
        if answered {
            assert!(
                rows[1],
                "{at}: an answered part has its row after the replay"
            );
        }
        if strict {
            assert!(
                !rows[1],
                "{at}: a part killed before its fdatasync has NO MultipartPart row"
            );
        }
        tracing::warn!(
            case,
            kill = ?kill,
            answered,
            fired,
            part_2_row = rows[1],
            replayed = ?replayed,
            "q150 P1 part-side crash case"
        );
        // the one-sync Complete over parts 1 and 2 on the restarted node
        let store = node.reopen();
        let set = node.set_of(store);
        let (ran, early) = run_complete(&node, set, 2, Kill::AfterAck, false);
        if rows[1] {
            assert!(
                ran.answered,
                "{at}: the Complete over a durable part is answered"
            );
            node.restart();
            assert_eq!(left(&mut node, &body, &at), Left::Completed, "{at}");
        } else {
            match early {
                Some(EarlyComplete::Answer(Err(e))) => {
                    assert_eq!(e.code(), s3::S3_PART_INVALID, "{at}: InvalidPart");
                }
                _ => panic!("{at}: a Complete over a part with no row was not refused InvalidPart"),
            }
            assert!(!ran.answered, "{at}");
            assert_eq!(
                ran.writes,
                (0, 0, 0),
                "{at}: nothing is written for a refused Complete"
            );
            let (head, _, _) = node.state(2);
            assert!(head.is_none(), "{at}: no head");
        }
    }
}

// ---------------------------------------------------------------- XO Q1 (b): the one-page boundary

/// q150 P1, XO Q1 addition (b), the boundary: the largest part count one ASSEMBLY root page holds
/// (`nv_stx_format::manifest::MAX_PAGE_ENTRIES`, also checked against the literal 509) takes ONE fdatasync on the
/// one-sync Complete, and one part more takes the two-sync path (`CompletePlan::TooManyParts`) with nothing written.
/// Counted at the store: every `write_records` call the Complete's carrier lane makes and the distinct lane fdatasyncs
/// (`(segment, sync_seq)`) its receipts name. `plan_complete` enforces S3's 5 MiB minimum on every non-final part (C4,
/// `S3_PART_TOO_SMALL`), so parts 1..=509 are the smallest legal parts (5 MiB, one record each) and part 510 is 4 KiB.
/// Each part is committed two-sync (`commit_part`). The 510-part list is planned first (the upload stays `Initiated`),
/// then the 509-part one, then the 510-part list's two-sync commit (`complete_upload`) completes the upload with
/// nothing written to the pool.
#[test]
fn q150_p1_the_largest_one_page_complete_takes_one_fdatasync_and_one_part_more_takes_two_sync() {
    let _log = log();
    const PAGE: usize = nv_stx_format::manifest::MAX_PAGE_ENTRIES;
    assert_eq!(PAGE, 509, "the format constant is the plan's 509");
    let parts = u16::try_from(PAGE + 1).unwrap();
    let case = 31;
    let (node, set) = Node::new(case);
    let five: Vec<u8> = (0..PART).map(|i| (i % 253) as u8).collect();
    for n in 1..=parts {
        let body = if n == parts { &five[..4096] } else { &five[..] };
        let (req, ready, _) = node
            .write_part(&set, n, body, 8 << 20, false)
            .unwrap_or_else(|e| panic!("harness: part {n}: {e:?}"));
        assert_eq!(ready.receipts().len(), 1, "harness: part {n} is one record");
        node.commit_part(n, &req, &ready);
    }
    let c = ctx();
    let k = key();
    let etags: Vec<Vec<u8>> = (1..=parts).map(etag).collect();
    let all = listed(&etags);
    let (_, ids, lease) = complete_ids(case);
    let write = write_scopes(&node.pools, &c, CAP).unwrap()[0].1.clone();
    let md = MemAuth(Arc::clone(&node.md));
    // one part more than a page: two-sync, nothing written
    {
        let counted = Counted::new(&set);
        let lane = CommitLane::for_record(&counted, write.clone(), &c, lease).unwrap();
        let ports = LivePorts {
            md: &md,
            lane: &lane,
            rt: node.rt.handle(),
        };
        let req = complete_req(&c, case, &k, &all, 4_000);
        let out = complete_early(&ports, &req, ids);
        assert!(
            matches!(out, EarlyComplete::TwoSync),
            "510 parts take the two-sync path"
        );
        let counts = counted.counts();
        tracing::warn!(parts = PAGE + 1, writes = ?counts, "q150 P1 boundary: one part more than a page");
        assert_eq!(counts, (0, 0, 0), "510 parts: no carrier, no fdatasync");
    }
    // a full page: one record under one fdatasync
    let job = {
        let counted = Counted::new(&set);
        let lane = CommitLane::for_record(&counted, write, &c, lease).unwrap();
        let ports = LivePorts {
            md: &md,
            lane: &lane,
            rt: node.rt.handle(),
        };
        let req = complete_req(&c, case, &k, &all[..PAGE], 5_000);
        let out = complete_early(&ports, &req, ids);
        let EarlyComplete::Acked(_, job) = out else {
            panic!("509 parts take the one-sync path");
        };
        let counts = counted.counts();
        let seqs: Vec<u64> = counted
            .receipts
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.sync_seq)
            .collect();
        tracing::warn!(parts = PAGE, writes = ?counts, sync_seq = ?seqs, "q150 P1 boundary: a full page");
        assert_eq!(
            counts,
            (1, 1, 1),
            "509 parts: one carrier record under ONE fdatasync"
        );
        assert!(seqs[0] >= 1, "the receipt names a successful lane sync");
        job
    };
    // the carrier's payload is one level-0 root page of exactly 509 part entries
    let root = &job.complete.as_ref().unwrap().root_page;
    let page = nv_stx_format::manifest::decode_manifest_page(
        root,
        nv_stx_format::manifest::AuthTagPolicy::Absent,
    )
    .unwrap();
    assert!(page.root && page.assembly && page.page_level == 0);
    match &page.entries {
        nv_stx_format::manifest::Entries::Part(e) => assert_eq!(e.len(), PAGE),
        other => panic!("not a part page: {other:?}"),
    }
    drop(job);
    // the 510-part list's two-sync commit: the completion recorded in metadata, nothing written to the pool
    let counted = Counted::new(&set);
    let done = node.rt.block_on(complete_upload(
        &*node.md,
        &complete_req(&c, case, &k, &all, 6_000),
    ));
    assert!(
        done.is_ok(),
        "the two-sync Complete of 510 parts commits: {done:?}"
    );
    assert_eq!(counted.counts(), (0, 0, 0));
    let (head, upload, _) = node.state(0);
    assert_eq!(upload, UploadState::Completed);
    assert!(head.is_some());
    drop(counted);
    drop(set);
}

// ---------------------------------------------------------------- the carrier's own lane (A/B regression)

/// q150 P1 A/B regression (18 November 2026): the carrier shared the large-sequential lane of the part records, so its
/// small batch's zero-ahead step (4 MiB) was overwritten by the next parts, about 4 MiB of extra device writes per
/// object. The carrier now goes on its own lane class, 3 (SEAM-04 §3.7 manifest/descriptor records): its one batch
/// names `CARRIER_LANE`, and its receipt's segment is none of the parts' segments. PRESERVE: still one record under one
/// fdatasync, and the Complete is acked.
#[test]
fn q150_p1_the_carrier_is_written_on_its_own_lane_class_never_a_part_segment() {
    let _log = log();
    let parts: u16 = 3;
    let case = 32;
    let (node, set) = Node::new(case);
    let five: Vec<u8> = (0..PART).map(|i| (i % 251) as u8).collect();
    let mut part_segments = BTreeSet::new();
    for n in 1..=parts {
        let body = if n == parts { &five[..4096] } else { &five[..] };
        let (req, ready, _) = node
            .write_part(&set, n, body, 8 << 20, false)
            .unwrap_or_else(|e| panic!("harness: part {n}: {e:?}"));
        part_segments.extend(ready.receipts().iter().map(|r| r.locator.segment_id));
        node.commit_part(n, &req, &ready);
    }
    assert!(
        !part_segments.is_empty(),
        "harness: the parts have segments"
    );
    let c = ctx();
    let k = key();
    let etags: Vec<Vec<u8>> = (1..=parts).map(etag).collect();
    let all = listed(&etags);
    let (_, ids, lease) = complete_ids(case);
    let write = write_scopes(&node.pools, &c, CAP).unwrap()[0].1.clone();
    let md = MemAuth(Arc::clone(&node.md));
    let counted = Counted::new(&set);
    let lane = CommitLane::for_record(&counted, write, &c, lease).unwrap();
    let ports = LivePorts {
        md: &md,
        lane: &lane,
        rt: node.rt.handle(),
    };
    let req = complete_req(&c, case, &k, &all, 5_000);
    let EarlyComplete::Acked(_, job) = complete_early(&ports, &req, ids) else {
        panic!("3 parts take the one-sync path");
    };
    drop(job);
    let lanes = counted.lanes.lock().unwrap().clone();
    let carrier: Vec<[u8; 16]> = counted
        .receipts
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.locator.segment_id)
        .collect();
    tracing::warn!(
        ?lanes,
        carrier_segments = carrier.len(),
        part_segments = part_segments.len(),
        "q150 P1 carrier lane"
    );
    assert_eq!(
        counted.counts(),
        (1, 1, 1),
        "one carrier record under one fdatasync"
    );
    assert_eq!(lanes, vec![nv_stx_object_io::pipeline::put::CARRIER_LANE]);
    assert_eq!(lanes[0], LaneClass::ManifestDescriptor);
    assert_eq!(lanes[0].code(), 3, "SEAM-04 §3.7 class 3");
    assert!(
        carrier.iter().all(|s| !part_segments.contains(s)),
        "the carrier's segment is never a part segment"
    );
    drop(lane);
    drop(counted);
    drop(set);
}
