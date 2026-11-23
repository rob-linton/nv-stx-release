//! The sealer's run loop over an in-memory metadata double (D37, the XO's L1 check): no periodic sweep queues a
//! partition that no `committed` call named, so a publish whose commit may have landed (an error naming a reconcile)
//! queues its namespace through `publish_failed`, and its audit event is sealed on the next tick even when no reconcile
//! settles it. The double applies a transaction's reads and revisions at commit (a conflict otherwise), as
//! `authority_tests`' `Mem` does, and keeps the outbox as typed events, since `outbox_after` is a range read. It is
//! test-only, never integration evidence: the real-TiKV half is the bed (`tikv-pd-fit` S15).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use nv_stx_kernel::authority::{
    AuthenticatedNamespaceAuthority, LocalService, OwnedBucket, RequestParts, mint_request_context,
};
use nv_stx_metadata::authority::{
    CommitOutcome, Guard, MdError, ObjectSelector, OutboxEventKey, ReadSnapshot, ReadTs, Record,
    RecordKey, ScanKey, ScanRows, ScopedRange, SnapshotRecord, VersionRecordView, Versioned,
    ambiguous_commit, check_scan_limit, conflict,
};
use nv_stx_metadata::records::outbox::{OutboxEvent, event_type};
use nv_stx_metadata::scope_gate::ScopeGate;
use nv_stx_telemetry::audit::batch::source_range::Range;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BucketContext, BucketEncryptionSummary, EncryptionSummary,
    EndpointBinding, ObjectTarget, OperationCode, StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, BucketGeneration, CredentialGeneration, EndpointGeneration,
    NamespaceEpoch, PipelineGeneration, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{IdKind, OutboxEventId, TypedId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
use nv_stx_types::version::PublicVersionSelector;

use super::*;

const P: u16 = 5;
const BUCKET: u8 = 0x14;

// the double and its context builder are shared with the object.committed feed's run tests (`committed_feed/tests.rs`)
pub(crate) fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

pub(crate) fn tid<K: IdKind>(n: u8) -> TypedId<K> {
    let mut b = [0u8; 16];
    b[15] = n;
    TypedId::from_bytes(b).unwrap()
}

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: tid(0x01),
        namespace: tid(0x02),
    }
}

/// A kernel-minted PUT context (the `windows` tests' builder), whose scope the sealer's maintenance scope copies.
pub(crate) fn ctx() -> Arc<RequestContext> {
    ctx_for(
        ns(),
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::None,
            security_domain: tid(0x0F),
        },
    )
}

/// [`ctx`] in namespace `scope`, its bucket's encryption summary `encryption` (WP-M0-20 4c slice 2b: an encrypted
/// bucket of a KMS fixture's namespace).
pub(crate) fn ctx_for(
    scope: NamespaceScope,
    encryption: BucketEncryptionSummary,
) -> Arc<RequestContext> {
    ctx_for_format(scope, encryption, 1)
}

/// [`ctx_for`] for a namespace pinned at `storage_format` (S4.12b C1: a sealed stripe needs StorageFormatVersion 2).
pub(crate) fn ctx_for_format(
    scope: NamespaceScope,
    encryption: BucketEncryptionSummary,
    storage_format: u16,
) -> Arc<RequestContext> {
    ctx_for_transforms(scope, encryption, storage_format, Selection::None)
}

/// (S4.8 task 3) [`ctx_for_format`] for a bucket whose compression selection is `compression`.
pub(crate) fn ctx_for_transforms(
    scope: NamespaceScope,
    encryption: BucketEncryptionSummary,
    storage_format: u16,
    compression: Selection<nv_stx_types::profile::CodecSelection>,
) -> Arc<RequestContext> {
    ctx_full(
        scope,
        encryption,
        storage_format,
        compression,
        AccessClass::Read,
    )
}

/// (S4.32 S2) [`ctx`] as a write context (`AccessClass::Write`): the coordinator's admitted write a `ReplicaWrite`
/// token is issued under.
pub(crate) fn write_ctx() -> Arc<RequestContext> {
    ctx_full(
        ns(),
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::None,
            security_domain: tid(0x0F),
        },
        1,
        Selection::None,
        AccessClass::Write,
    )
}

fn ctx_full(
    scope: NamespaceScope,
    encryption: BucketEncryptionSummary,
    storage_format: u16,
    compression: Selection<nv_stx_types::profile::CodecSelection>,
    access: AccessClass,
) -> Arc<RequestContext> {
    ctx_bucket(
        scope,
        tid(BUCKET),
        encryption,
        storage_format,
        compression,
        Selection::None,
        access,
    )
}

/// (S4.9 slice 1) A write context of `bucket` in `scope` selecting `dedup` (with `compression` and `encryption`): the
/// dedup e2e tests' PUTs and GETs, one bucket or two.
pub(crate) fn ctx_for_dedup(
    scope: NamespaceScope,
    bucket: BucketId,
    encryption: BucketEncryptionSummary,
    compression: Selection<nv_stx_types::profile::CodecSelection>,
    dedup: Selection<nv_stx_types::profile::DedupSelection>,
) -> Arc<RequestContext> {
    ctx_bucket(
        scope,
        bucket,
        encryption,
        1,
        compression,
        dedup,
        AccessClass::Write,
    )
}

#[allow(clippy::too_many_arguments, reason = "the context's inputs, one each")]
fn ctx_bucket(
    scope: NamespaceScope,
    bucket: BucketId,
    encryption: BucketEncryptionSummary,
    storage_format: u16,
    compression: Selection<nv_stx_types::profile::CodecSelection>,
    deduplication: Selection<nv_stx_types::profile::DedupSelection>,
    access: AccessClass,
) -> Arc<RequestContext> {
    let ns = || scope;
    let issuer = ServiceInstanceRef {
        node: tid(0x1E),
        role: ServiceRole::Storage,
    };
    let service = LocalService {
        issuer,
        admission: AdmissionRef {
            admission: tid(0x1F),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    };
    let authority = AuthenticatedNamespaceAuthority::for_test(
        ns(),
        Some(EndpointBinding {
            endpoint: tid(0x0C),
            generation: EndpointGeneration::new(1).unwrap(),
        }),
        PrincipalContext {
            principal: tid(0x08),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(tid(0x01)),
            credential: CredentialRef {
                id: tid(0x07),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            authority: AuthorityScope::Cluster(tid(0x12)),
        },
        NamespaceProfileRef {
            profile_id: tid(0x09),
            profile_version: ProfileVersion::new(3).unwrap(),
            trust_class: TrustClass::TrustedInfrastructure,
        },
        PolicyGeneration::new(4).unwrap(),
        StorageFormatVersion(storage_format),
        NamespaceEpoch::new(1).unwrap(),
    );
    let parts = RequestParts {
        request_id: tid(0x0B),
        target_scope: ns(),
        operation: OperationCode(21),
        access,
        bucket: Some(OwnedBucket {
            scope: BucketScope { ns: ns(), bucket },
            context: BucketContext {
                bucket,
                bucket_generation: BucketGeneration::new(1).unwrap(),
                pipeline_generation: PipelineGeneration::new(1).unwrap(),
                deduplication,
                compression,
                encryption,
            },
        }),
        object: Some(ObjectTarget::Unresolved {
            key: ObjectKey::from_wire_bytes(b"k").unwrap(),
            selector: PublicVersionSelector::Current,
        }),
        authorized_range: ByteRange::new(0, 1 << 30),
        writer: None,
        placement: None,
        deadline: Deadline::after(Instant::now(), Duration::from_secs(30)),
    };
    mint_request_context(&authority, &service, parts).unwrap()
}

pub(crate) fn bucket() -> BucketId {
    tid(BUCKET)
}

/// (S4.12b part (b)) A live view of `base`'s storage instance (admitted now), with namespace `scope` Active at `base`'s
/// values and `buckets` in it: the view the kernel's scrub mints read in these tests.
pub(crate) fn scrub_live(
    base: &RequestContext,
    scope: NamespaceScope,
    buckets: &[BucketContext],
) -> (LocalService, crate::exec::bench_replay::RecoveryLive) {
    let local = LocalService {
        issuer: base.issuer(),
        admission: *base.admission(),
    };
    let live = crate::exec::bench_replay::RecoveryLive {
        local,
        admission: Some(local.admission),
        scope,
        namespace: Some(nv_stx_kernel::authority::LiveNamespace {
            profile: *base.profile(),
            policy_generation: base.policy_generation(),
            storage_format: base.storage_format(),
            namespace_epoch: base.fencing().namespace_epoch,
        }),
        buckets: buckets.iter().map(|b| (b.bucket, b.clone())).collect(),
        versioned: Default::default(),
    };
    (local, live)
}

/// (S4.12b part (b)) The kernel's scrub-open context (`mint_scrub_open_context`, operation SCRUB_OPEN) for `bucket` in
/// namespace `scope`, from [`scrub_live`] over `base`'s storage instance.
pub(crate) fn scrub_open_ctx_of(
    base: &RequestContext,
    scope: NamespaceScope,
    bucket: &BucketContext,
) -> Arc<RequestContext> {
    let (local, live) = scrub_live(base, scope, core::slice::from_ref(bucket));
    nv_stx_kernel::authority::mint_scrub_open_context(
        &live,
        &local,
        scope,
        tid(0x12),
        bucket.bucket,
        tid(0x5D),
        Deadline::after(Instant::now(), Duration::from_secs(30)),
    )
    .expect("the kernel mints the scrub-open context")
}

/// (S4.18 T5-1b) The kernel's export-read context (`mint_export_read_context`, operation EXPORT_READ) for `bucket` in
/// namespace `scope`, from [`scrub_live`] over `base`'s storage instance.
pub(crate) fn export_read_ctx_of(
    base: &RequestContext,
    scope: NamespaceScope,
    bucket: &BucketContext,
) -> Arc<RequestContext> {
    let (local, live) = scrub_live(base, scope, core::slice::from_ref(bucket));
    nv_stx_kernel::authority::mint_export_read_context(
        &live,
        &local,
        scope,
        tid(0x12),
        bucket.bucket,
        tid(0x5E),
        Deadline::after(Instant::now(), Duration::from_secs(30)),
    )
    .expect("the kernel mints the export-read context")
}

/// (S4.12b part (b)) The kernel's plain scrub context (`mint_scrub_context`, operation PARITY_SCRUB, no bucket) for
/// `base`'s namespace.
pub(crate) fn parity_scrub_ctx_of(base: &RequestContext) -> Arc<RequestContext> {
    let (local, live) = scrub_live(base, *base.scope(), &[]);
    nv_stx_kernel::authority::mint_scrub_context(
        &live,
        &local,
        *base.scope(),
        tid(0x12),
        tid(0x5C),
        Deadline::after(Instant::now(), Duration::from_secs(30)),
    )
    .expect("the kernel mints the scrub context")
}

/// The audit event at `order` of partition `p`, as `emit_all` would have written it.
fn event(p: u16, order: u64) -> (OutboxEventKey, OutboxEvent) {
    let id = OutboxEventId::from_bytes([u8::try_from(order % 250).unwrap() + 1; 16]).unwrap();
    (
        OutboxEventKey {
            partition: p,
            commit_order: order,
            event: id,
        },
        OutboxEvent {
            bytes_through: None,
            id: id.as_bytes().to_vec(),
            r#type: event_type(EventClass::AuditRequired),
            time_ns: 1,
            partition: u32::from(p),
            commit_order: order,
            commit_id: Vec::new(),
            policy_generation: 1,
            trace_id: Vec::new(),
            data: vec![u8::try_from(order % 251).unwrap(); 40],
        },
    )
}

/// key bytes -> (revision, body)
type Rows = BTreeMap<Vec<u8>, (u64, Vec<u8>)>;
/// `(partition, order)` -> the event
type Outbox = BTreeMap<(u16, u64), (OutboxEventKey, OutboxEvent)>;

/// key bytes -> (revision, body); the outbox by `(partition, order)`; transaction counters. Since S6.20 E3 also the
/// markers its commits wrote and the record type of each row a transaction put (E3's crash test runs the real
/// publication over it and counts what that committed).
#[derive(Default)]
pub(crate) struct Mem {
    pub(crate) rows: Mutex<Rows>,
    pub(crate) outbox: Mutex<Outbox>,
    /// Each committed transaction's marker, in commit order.
    pub(crate) markers: Mutex<Vec<MarkerPut>>,
    /// key bytes -> the record type a committed `put` wrote there (`core::any::type_name`).
    types: Mutex<BTreeMap<Vec<u8>, &'static str>>,
    begins: AtomicUsize,
    commits: AtomicUsize,
    rollbacks: AtomicUsize,
    /// Rollbacks of a transaction that took a locking read (on TiKV each is a `PessimisticRollback`, a raft write).
    locked_rollbacks: AtomicUsize,
    /// How the double's transactions pace themselves ([`Pace`]; default: never pending, as before).
    pace: Mutex<Pace>,
    /// The pessimistic locks live transactions hold: key bytes -> the holding transaction (released when it ends,
    /// also when it is dropped uncommitted).
    locks: Mutex<std::collections::HashMap<Vec<u8>, u64>>,
    /// Locking reads of a key another live transaction held: on TiKV the second would have waited; here it is counted,
    /// the oracle that two seals of one partition overlapped.
    clashes: AtomicUsize,
    next_txn: std::sync::atomic::AtomicU64,
    /// S6.23 M6b-2: the last committed transaction's write set as CP-019 buffers it: (key, put body or `None` for a
    /// delete, expected absent), its own marker included (the outbox partition head is not modelled).
    pub(crate) last_writes: Mutex<Vec<BufferedWrite>>,
    /// S6.29-P4b: the ClusterMembership `0x22` record `cluster_membership_for_update` answers (`None`: no record).
    pub(crate) membership:
        Mutex<Option<nv_stx_metadata::records::cluster_membership::ClusterMembership>>,
    /// S6.29-P4b: `cluster_membership_for_update` calls through a transaction.
    pub(crate) membership_reads: AtomicUsize,
    /// S6.29-P4b: point reads of a NodeWindow `0x1B` row through a transaction.
    pub(crate) window_reads: AtomicUsize,
    /// S6.23 (XO design B): CP-019's membership fence of a released process, at commit as CP-019 checks it (after
    /// every read and guard of the transaction, so G3 is decided first): a commit whose write set is not withdraw-only
    /// (`fence_exemption::withdraw_only`) answers `MD_INSTANCE_FENCED` with nothing written. `false`: no fence.
    pub(crate) fenced: std::sync::atomic::AtomicBool,
    /// S6.23 MAJOR-B: the process's verified `(node, instance)` as CP-019 knows them (its membership fence's node, the
    /// instance `bind_member_instance` bound): a `HeldKeyMarker` scope's commit is checked by CP-019's own
    /// `held_marker::marker_only` against them (refused `MD_SCOPE_VIOLATION` otherwise, fenced or not), and such a set
    /// alone passes the fence. `None`: nothing bound, every marker write refused.
    pub(crate) marker_holder: Mutex<Option<([u8; 16], [u8; 16])>>,
    /// S6.23 MAJOR-B (pilot review HIGH-2): `true`: `begin` refuses a scope whose deadline has run out with
    /// `MD_DEADLINE`, as CP-019's `begin` does. `false` (the default): deadlines are not checked.
    pub(crate) refuse_expired: std::sync::atomic::AtomicBool,
    /// S6.23 (XO ruling on Q4): every transaction's start timestamp (a DELETE's order stamp); 0 answers 1, as before.
    pub(crate) start_ts: std::sync::atomic::AtomicU64,
    /// S6.23 (the md.cleared_at gate, C1): the ClusterMembership record revision a transaction reads
    /// (`GuardedTxn::cluster_membership_revision`); 0 answers no record.
    pub(crate) membership_revision: std::sync::atomic::AtomicU64,
    /// S1.16 (G4 PR-1): `true`: a commit's marker is also a row, written expected absent as CP-019 writes it (a marker
    /// already there is the commit's `MD_CONFLICT`), so a later transaction reads it back (`reconcile_commit`,
    /// `marker_resolution`). `false` (the default): markers are kept in [`Mem::markers`] only, as before.
    pub(crate) markers_as_rows: std::sync::atomic::AtomicBool,
    /// S6.28 C′: the metadata-store requests the transactions made, as CP-019 makes them ([`Rpcs`]).
    pub(crate) rpcs: Mutex<Rpcs>,
    /// S6.28 C′: `Some(applied)`: the next commit answers `MD_AMBIGUOUS_COMMIT` (an outcome nobody knows), after
    /// applying its writes when `applied` (it landed) or with nothing written; then cleared.
    pub(crate) ambiguous_next: Mutex<Option<bool>>,
    /// S6.28 C′: each applied commit's put record types (`core::any::type_name`), in commit order.
    pub(crate) commit_types: Mutex<Vec<Vec<&'static str>>>,
}

/// S6.28 C′: the requests a transaction makes of the metadata store, counted as CP-019 sends them: a point read or a
/// `get_many` without lock is one read (`kv_get` / `kv_batch_get`), a locking point read or a locking `get_many` is
/// one lock request (`kv_pessimistic_lock`), an outbox read is one scan, a newest-batch read is one reverse scan; a
/// begin is one TSO and a commit one prewrite ([`Mem::counts`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Rpcs {
    pub(crate) get: usize,
    pub(crate) lock: usize,
    pub(crate) scan: usize,
    pub(crate) prev: usize,
}

/// One buffered write of [`Mem::last_writes`]: (key, put body or `None` for a delete, expected absent).
pub(crate) type BufferedWrite = (Vec<u8>, Option<Vec<u8>>, bool);

/// The double's pacing (concurrency tests only). `yields`: a locking read and a commit are each pending once before
/// they finish, and a commit once more after it applied (so a dropped future can stop between the store's commit and
/// its caller seeing it). `commit_delay`: a commit waits this long on tokio's clock before it applies (the metadata
/// store's commit latency, under a paused clock in a test).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Pace {
    pub(crate) yields: bool,
    pub(crate) commit_delay: Option<Duration>,
}

/// Pending once (waking itself), then ready.
#[derive(Default)]
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: core::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

/// The locks a transaction took, released when it ends (committed, rolled back or dropped).
struct Hold<'a> {
    mem: &'a Mem,
    keys: Vec<Vec<u8>>,
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        if let Ok(mut l) = self.mem.locks.lock() {
            for k in &self.keys {
                l.remove(k);
            }
        }
    }
}

impl Mem {
    /// Every stored row of record type `R`, decoded, in key order.
    pub(crate) fn rows_of<R: Record>(&self) -> Vec<R> {
        let want = core::any::type_name::<R>();
        let types = self.types.lock().unwrap();
        self.rows
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, _)| types.get(*k) == Some(&want))
            .map(|(_, (_, b))| R::decode_body(b, R::SCHEMA_VERSION).unwrap())
            .collect()
    }
    /// (S4.18 T2-1e-1b) [`Mem::rows_of`] with each row's stored key.
    pub(crate) fn keyed_rows_of<R: Record>(&self) -> Vec<(Vec<u8>, R)> {
        let want = core::any::type_name::<R>();
        let types = self.types.lock().unwrap();
        self.rows
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, _)| types.get(*k) == Some(&want))
            .map(|(k, (_, b))| (k.clone(), R::decode_body(b, R::SCHEMA_VERSION).unwrap()))
            .collect()
    }
    /// Rewrites every stored row of record type `R` with `f` (a test's "the row was tampered with"); answers how many.
    pub(crate) fn replace_all<R: Record>(&self, f: impl Fn(R) -> R) -> usize {
        let want = core::any::type_name::<R>();
        let types = self.types.lock().unwrap();
        let mut rows = self.rows.lock().unwrap();
        let mut n = 0;
        for (k, (_, b)) in rows.iter_mut() {
            if types.get(k) == Some(&want) {
                let mut body = Vec::new();
                f(R::decode_body(b, R::SCHEMA_VERSION).unwrap())
                    .encode_body(&mut body)
                    .unwrap();
                *b = body;
                n += 1;
            }
        }
        n
    }
    /// Removes every stored row of record type `R` (a test's "the row is gone"); answers how many went.
    pub(crate) fn remove_all<R: Record>(&self) -> usize {
        let want = core::any::type_name::<R>();
        let types = self.types.lock().unwrap();
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|k, _| types.get(k) != Some(&want));
        before - rows.len()
    }
    /// A publication's committed outbox event (its commit is the PUT's, not this test's).
    pub(crate) fn publish(&self, p: u16, order: u64) {
        let (k, e) = event(p, order);
        self.outbox.lock().unwrap().insert((p, order), (k, e));
    }
    pub(crate) fn counts(&self) -> (usize, usize, usize) {
        (
            self.begins.swap(0, Ordering::SeqCst),
            self.commits.swap(0, Ordering::SeqCst),
            self.rollbacks.swap(0, Ordering::SeqCst),
        )
    }
    /// The requests made since the last call ([`Rpcs`]).
    pub(crate) fn rpcs(&self) -> Rpcs {
        std::mem::take(&mut *self.rpcs.lock().unwrap())
    }
    fn count(&self, f: impl FnOnce(&mut Rpcs)) {
        f(&mut self.rpcs.lock().unwrap());
    }
    /// Rollbacks that released a lock since the last call.
    pub(crate) fn locked_rollbacks(&self) -> usize {
        self.locked_rollbacks.swap(0, Ordering::SeqCst)
    }
    /// Sets the transactions' pacing.
    pub(crate) fn set_pace(&self, pace: Pace) {
        *self.pace.lock().unwrap() = pace;
    }
    fn pace(&self) -> Pace {
        *self.pace.lock().unwrap()
    }
    /// Locking reads that met another live transaction's lock, since the last call.
    pub(crate) fn clashes(&self) -> usize {
        self.clashes.swap(0, Ordering::SeqCst)
    }
    /// Locks held now (0 once every transaction ended, committed, rolled back or dropped).
    pub(crate) fn locks_held(&self) -> usize {
        self.locks.lock().unwrap().len()
    }
    /// A publication's committed audit event at `order` of partition `p` and the partition's head row at `order + 1`,
    /// as CP-019's commit writes both (the reserve's load reads the head).
    pub(crate) fn publish_with_head(&self, s: &MetadataScope, p: u16, order: u64) {
        use nv_stx_metadata::authority::OutboxPartitionHeadKey;
        use nv_stx_metadata::records::outbox::OutboxPartitionHead;
        self.publish(p, order);
        let mut body = Vec::new();
        OutboxPartitionHead {
            next_order: order + 1,
            last_event_id: vec![7; 16],
            bytes_emitted: None,
        }
        .encode_body(&mut body)
        .unwrap();
        let key = OutboxPartitionHeadKey { partition: p }.encode(s).unwrap();
        let mut rows = self.rows.lock().unwrap();
        let rev = rows.get(&key).map_or(1, |(r, _)| r + 1);
        rows.insert(key, (rev, body));
    }
    pub(crate) fn get<R: Record>(&self, s: &MetadataScope, k: &R::Key) -> Option<R> {
        let key = k.encode(s).unwrap();
        self.rows
            .lock()
            .unwrap()
            .get(&key)
            .map(|(_, b)| R::decode_body(b, R::SCHEMA_VERSION).unwrap())
    }
}

/// A read snapshot of the double (the sealer reads only in its transaction; S4.12b R1e: the reclaimer's parity scrub
/// reads its stripe in one): the committed rows copied at open, read through the SEAM-03 §3.7b key builder, which
/// refuses a key outside the snapshot's scope, as CP-019's `read_snapshot` does.
pub(crate) struct MemSnap {
    scope: MetadataScope,
    rows: Rows,
}

impl ReadSnapshot for MemSnap {
    fn scope(&self) -> &MetadataScope {
        &self.scope
    }
    fn snapshot_version(&self) -> core::num::NonZeroU64 {
        core::num::NonZeroU64::MIN
    }
    async fn get<R: SnapshotRecord>(
        &mut self,
        k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        let key = nv_stx_metadata::authority::snapshot_key::<R>(
            &self.scope,
            k,
            std::time::Instant::now(),
        )?;
        self.rows
            .get(&key)
            .map(|(revision, body)| {
                R::decode_body(body, R::SCHEMA_VERSION).map(|record| Versioned {
                    record,
                    revision: *revision,
                })
            })
            .transpose()
    }
}

pub(crate) struct MemTxn<'a> {
    mem: &'a Mem,
    scope: MetadataScope,
    reads: Vec<(Vec<u8>, Option<u64>)>,
    writes: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    /// A locking read was taken.
    locked: bool,
    /// The record type of each `put`, applied to [`Mem`]'s type map at commit.
    typed: Vec<(Vec<u8>, &'static str)>,
    /// Events this transaction emitted, typed (the sealer's `outbox_after` reads this map), added to it at commit.
    emitted: Vec<(OutboxEventKey, OutboxEvent)>,
    /// S6.25 (F) D3 (SEAM-03 INV-MD-02): the scope purpose's family gate, asked as CP-019 asks it. Boxed so the test
    /// futures that hold a double's transaction do not grow with the gate (clippy large_futures in the drive tests).
    gate: Box<ScopeGate>,
    id: u64,
    hold: Hold<'a>,
    /// Inside a `get_many`: its per-key reads are not counted as requests of their own ([`Rpcs`]).
    batching: bool,
}

impl MetadataAuthority for Mem {
    type Txn<'a> = MemTxn<'a>;
    type Snapshot<'a> = MemSnap;
    async fn read_snapshot(
        &self,
        scope: &MetadataScope,
        _at: Option<ReadTs>,
    ) -> Result<MemSnap, MdError> {
        let scope =
            nv_stx_metadata::authority::snapshot_scope(scope, None, std::time::Instant::now())?;
        Ok(MemSnap {
            scope,
            rows: self.rows.lock().unwrap().clone(),
        })
    }
    fn begin(
        &self,
        scope: &MetadataScope,
        _opts: TxnOptions,
    ) -> impl Future<Output = Result<MemTxn<'_>, MdError>> + Send {
        self.begins.fetch_add(1, Ordering::SeqCst);
        let id = self.next_txn.fetch_add(1, Ordering::SeqCst);
        let expired = self.refuse_expired.load(Ordering::SeqCst)
            && scope.deadline().expired(std::time::Instant::now());
        let t = if expired {
            Err(NvStxError::builder(nv_stx_errors::md::MD_DEADLINE).build())
        } else {
            Ok(())
        };
        let t = t.and_then(|()| ScopeGate::new(scope)).map(|gate| MemTxn {
            mem: self,
            scope: scope.clone(),
            reads: vec![],
            writes: vec![],
            locked: false,
            typed: vec![],
            gate: Box::new(gate),
            emitted: vec![],
            id,
            hold: Hold {
                mem: self,
                keys: vec![],
            },
            batching: false,
        });
        async move { t }
    }
    async fn resolve(
        &self,
        _scope: &MetadataScope,
        _sel: &ObjectSelector,
    ) -> Result<VersionRecordView, MdError> {
        Err(NvStxError::builder(err::ERR_FEATURE_DISABLED).build())
    }
}

impl MemTxn<'_> {
    fn read<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        let key = k.encode(&self.scope)?;
        // S6.25 (F) D3: the purpose's family gate, before the rows are asked
        self.gate.get::<R>(&key)?;
        let found = self.mem.rows.lock().unwrap().get(&key).cloned();
        if R::FAMILY == nv_stx_metadata::authority::FAMILY_NODE_WINDOW {
            self.mem.window_reads.fetch_add(1, Ordering::SeqCst);
        }
        self.reads
            .push((key.clone(), found.as_ref().map(|(r, _)| *r)));
        let got = found
            .map(|(revision, body)| {
                Ok::<_, MdError>(Versioned {
                    record: R::decode_body(&body, R::SCHEMA_VERSION)?,
                    revision,
                })
            })
            .transpose()?;
        self.gate.read::<R>(&key, got.as_ref());
        Ok(got)
    }

    fn write<R: Record>(&mut self, key: Vec<u8>, v: &R) -> Result<(), MdError> {
        let mut body = Vec::new();
        v.encode_body(&mut body)?;
        self.typed.push((key.clone(), core::any::type_name::<R>()));
        self.writes.push((key, Some(body)));
        Ok(())
    }
}

impl GuardedTxn for MemTxn<'_> {
    fn start_ts(&self) -> u64 {
        self.mem.start_ts.load(Ordering::SeqCst).max(1)
    }
    fn cluster_membership_revision(
        &mut self,
    ) -> impl Future<Output = Result<Option<u64>, MdError>> + Send {
        let r = self.mem.membership_revision.load(Ordering::SeqCst);
        async move { Ok((r != 0).then_some(r)) }
    }
    fn get<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        if !self.batching {
            self.mem.count(|c| c.get += 1);
        }
        let r = self.read(k);
        async move { r }
    }
    /// The trait's per-key reads, in `ks` order (each locking read pending once under [`Pace::yields`], as before),
    /// counted as ONE request (S6.28 C′: CP-019 sends one `batch_get` or `batch_get_for_update`).
    fn get_many<R: Record>(
        &mut self,
        ks: &[R::Key],
        lock: bool,
    ) -> impl Future<Output = Result<Vec<Option<Versioned<R>>>, MdError>> + Send {
        self.mem.count(|c| {
            if lock {
                c.lock += 1;
            } else {
                c.get += 1;
            }
        });
        async move {
            self.batching = true;
            let mut out = Vec::with_capacity(ks.len());
            let mut failed = None;
            for k in ks {
                let r = if lock {
                    self.get_for_update::<R>(k).await
                } else {
                    self.get::<R>(k).await
                };
                match r {
                    Ok(v) => out.push(v),
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                }
            }
            self.batching = false;
            match failed {
                Some(e) => Err(e),
                None => Ok(out),
            }
        }
    }
    fn get_for_update<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        if !self.batching {
            self.mem.count(|c| c.lock += 1);
        }
        self.locked = true;
        if let Ok(key) = k.encode(&self.scope) {
            let mut locks = self.mem.locks.lock().unwrap();
            match locks.get(&key) {
                Some(owner) if *owner != self.id => {
                    self.mem.clashes.fetch_add(1, Ordering::SeqCst);
                }
                Some(_) => {}
                None => {
                    locks.insert(key.clone(), self.id);
                    self.hold.keys.push(key);
                }
            }
        }
        let r = self.read(k);
        let yields = self.mem.pace().yields;
        async move {
            if yields {
                YieldOnce::default().await;
            }
            r
        }
    }
    /// §3.7 `scan` over the committed rows, with the trait's bounds and limit rule (the double for storage callers'
    /// unit tests; the real-TiKV half is `tikv-pd-fit` S31).
    fn scan<R: Record>(
        &mut self,
        r: &ScopedRange<R>,
        limit: u32,
    ) -> impl Future<Output = Result<ScanRows<R>, MdError>> + Send
    where
        R::Key: ScanKey,
    {
        let got = (|| {
            check_scan_limit(limit)?;
            // S6.25 (F) D3: the purpose's family gate, as CP-019 asks it; (S4.20 P1b-3c2) in TikvTxn::scan's order, the
            // bounds under this scope first and the gate with them (`scan_range`), so a purpose whose range reads are
            // bounded (ProviderOwnedRead, BindingAdmin) is judged on its bounds, as on TiKV
            let b = r.bounds(&self.scope)?;
            self.gate.scan_range::<R>(&b)?;
            let rows = self.mem.rows.lock().unwrap();
            rows.range(b.start..b.end)
                .take(usize::try_from(limit).unwrap())
                .map(|(k, (revision, body))| {
                    Ok((
                        R::Key::decode_under(&self.scope, k)?,
                        Versioned {
                            record: R::decode_body(body, R::SCHEMA_VERSION)?,
                            revision: *revision,
                        },
                    ))
                })
                .collect::<Result<Vec<_>, MdError>>()
        })();
        async move { got }
    }
    /// (S4.9 slice 1) As CP-019: the record's own RecordPin `0x23` prefix, read from the committed rows (the latest
    /// state this double has, so at or above any lock), bounded by the trait's limit rule.
    fn record_pins_locked(
        &mut self,
        record: nv_stx_types::id::RecordId,
        limit: u32,
    ) -> impl Future<
        Output = Result<ScanRows<nv_stx_metadata::records::record_directory::RecordPin>, MdError>,
    > + Send {
        use nv_stx_metadata::records::record_directory::RecordPin;
        let got = (|| {
            nv_stx_metadata::authority::check_record_pin_limit(limit)?;
            let r = nv_stx_metadata::authority::record_pin_range(&self.scope, record)?;
            self.gate.scan_range::<RecordPin>(&r)?;
            let rows = self.mem.rows.lock().unwrap();
            rows.range(r.start..r.end)
                .take(usize::try_from(limit).unwrap())
                .map(|(k, (revision, body))| {
                    Ok((
                        nv_stx_metadata::authority::RecordPinKey::decode_under(&self.scope, k)?,
                        Versioned {
                            record: RecordPin::decode_body(body, RecordPin::SCHEMA_VERSION)?,
                            revision: *revision,
                        },
                    ))
                })
                .collect::<Result<Vec<_>, MdError>>()
        })();
        async move { got }
    }
    fn put<R: Record>(&mut self, k: &R::Key, v: &R) -> Result<(), MdError> {
        let key = k.encode(&self.scope)?;
        self.gate.put(&key, v, None)?;
        self.write(key, v)
    }
    fn put_if_revision<R: Record>(
        &mut self,
        k: &R::Key,
        v: &R,
        expected: Option<u64>,
    ) -> Result<(), MdError> {
        let key = k.encode(&self.scope)?;
        self.gate.put(&key, v, Some(expected))?;
        self.reads.push((key.clone(), expected));
        self.write(key, v)
    }
    /// As CP-019 (S6.23 D2-1): another commit's `Abandoned` marker, through the purpose's gate, expected absent, in
    /// this transaction's write set (the blind DELETE's withdrawal, E3b-3 residual test).
    // S6.29-P4b: as CP-019's locked point read of the 0x22 record (counted)
    fn cluster_membership_for_update(
        &mut self,
    ) -> impl Future<
        Output = Result<
            Option<nv_stx_metadata::records::cluster_membership::ClusterMembership>,
            MdError,
        >,
    > + Send {
        self.mem.membership_reads.fetch_add(1, Ordering::SeqCst);
        let got = self.mem.membership.lock().unwrap().clone();
        async move { Ok(got) }
    }
    fn withdraw(&mut self, m: MarkerPut) -> Result<(), MdError> {
        nv_stx_metadata::authority::check_withdrawal(&m)?;
        self.gate.marker(&m)?;
        let key = m.key().encode(&self.scope)?;
        let mut body = Vec::new();
        m.body().encode_body(&mut body)?;
        self.reads.push((key.clone(), None));
        self.writes.push((key, Some(body)));
        Ok(())
    }
    /// The typed outbox's `emit_all`: each event at the partition's next order (the head row is not modelled), kept in
    /// the typed map the sealer reads and also stored as its `OutboxEvent` row, as CP-019 stores it (a publication test
    /// reads the committed `audit.required` rows with [`Mem::rows_of`]).
    fn emit_all(
        &mut self,
        evs: Vec<nv_stx_metadata::authority::OutboxEventDraft>,
    ) -> impl Future<Output = Result<Vec<nv_stx_metadata::authority::OutboxPosition>, MdError>> + Send
    {
        use nv_stx_metadata::authority::OutboxPartitionHeadKey;
        use nv_stx_metadata::records::outbox::OutboxPartitionHead;
        let mut out = Vec::new();
        let mut failed = None;
        // (S3.7 task 4a) the partition head as CP-019's emit_all reads it and moves it by compare-and-set, asked of the
        // purpose's gate only: the double keeps no head row, but a gated scope judges the head as it would there.
        // (S4.32 S5, #3770 MED-1) Read FIRST, as CP-019 does, so the gate judges each event against the order the read
        // gives: absent while the partition holds no event, else naming the order after its last event, at that order
        // as its revision.
        let mut head = None;
        if let Some(p) = evs.first().map(|e| e.partition) {
            let last = {
                let outbox = self.mem.outbox.lock().unwrap();
                let stored = outbox
                    .range((p, 0)..=(p, u64::MAX))
                    .next_back()
                    .map(|(k, (_, e))| (k.1, e.id.clone()));
                let pending = self
                    .emitted
                    .iter()
                    .filter(|(k, _)| k.partition == p)
                    .max_by_key(|(k, _)| k.commit_order)
                    .map(|(k, e)| (k.commit_order, e.id.clone()));
                stored.into_iter().chain(pending).max_by_key(|s| s.0)
            };
            let read = last.map(|(order, id)| Versioned {
                record: OutboxPartitionHead {
                    next_order: order + 1,
                    last_event_id: id,
                    bytes_emitted: None,
                },
                revision: order,
            });
            let key = (OutboxPartitionHeadKey { partition: p })
                .encode(&self.scope)
                .and_then(|k| {
                    self.gate.get::<OutboxPartitionHead>(&k)?;
                    self.gate.read::<OutboxPartitionHead>(&k, read.as_ref());
                    Ok(k)
                });
            match key {
                Ok(k) => head = Some((k, read)),
                Err(e) => failed = Some(e),
            }
        }
        for ev in evs {
            if failed.is_some() {
                break;
            }
            let p = ev.partition;
            let next = {
                let outbox = self.mem.outbox.lock().unwrap();
                let stored = outbox
                    .range((p, 0)..=(p, u64::MAX))
                    .next_back()
                    .map_or(0, |(k, _)| k.1);
                let pending = self
                    .emitted
                    .iter()
                    .filter(|(k, _)| k.partition == p)
                    .map(|(k, _)| k.commit_order)
                    .max()
                    .unwrap_or(0);
                stored.max(pending) + 1
            };
            let key = OutboxEventKey {
                partition: p,
                commit_order: next,
                event: ev.event_id,
            };
            let event = OutboxEvent {
                id: ev.event_id.as_bytes().to_vec(),
                r#type: event_type(ev.class),
                time_ns: ev.time_ns,
                partition: u32::from(p),
                commit_order: next,
                commit_id: ev
                    .commit_id
                    .map(|c| c.as_bytes().to_vec())
                    .unwrap_or_default(),
                policy_generation: ev.policy_generation,
                trace_id: ev.trace_id.map(|t| t.to_vec()).unwrap_or_default(),
                data: ev.data,
                bytes_through: None,
            };
            // insert-if-absent, as CP-019's emit_all writes each event (S4.20: the LbAdapter gate refuses a blind put)
            if let Err(e) = self.put_if_revision(&key, &event, None) {
                failed = Some(e);
                break;
            }
            self.emitted.push((key, event));
            out.push(nv_stx_metadata::authority::OutboxPosition {
                partition: p,
                commit_order: next,
            });
        }
        // (S4.32 S6r PR C L1) the head moved as CP-019 moves it, from the order read, past each event, at the revision
        // read (insert-if-absent for an absent head)
        if failed.is_none()
            && !out.is_empty()
            && let Some((k, read)) = head
        {
            let moved = OutboxPartitionHead {
                next_order: read.as_ref().map_or(1, |v| v.record.next_order) + out.len() as u64,
                last_event_id: self
                    .emitted
                    .last()
                    .map(|(_, e)| e.id.clone())
                    .unwrap_or_default(),
                bytes_emitted: None,
            };
            failed = self
                .gate
                .put(&k, &moved, Some(read.map(|v| v.revision)))
                .err();
        }
        async move { failed.map_or(Ok(out), Err) }
    }
    fn delete<R: Record>(&mut self, k: &R::Key) -> Result<(), MdError> {
        let key = k.encode(&self.scope)?;
        self.gate.delete::<R>(&key)?;
        self.writes.push((key, None));
        Ok(())
    }
    async fn guard(&mut self, _g: Guard) -> Result<(), MdError> {
        self.gate.unchecked()
    }
    fn get_fenced<R: Record>(
        &mut self,
        k: &R::Key,
        _expected: NamespaceEpoch,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        let r = self.gate.unchecked().and_then(|()| self.read(k));
        async move { r }
    }
    fn outbox_after(
        &mut self,
        partition: u16,
        after: u64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<(OutboxEventKey, OutboxEvent)>, MdError>> + Send {
        self.mem.count(|c| c.scan += 1);
        // S6.25 (F) D3: the range read through the purpose's family gate (OutboxEvent 0x70); B5-18 M1: and its bounds,
        // as CP-019 asks them
        let gate = self
            .gate
            .scan(nv_stx_metadata::authority::FAMILY_OUTBOX_EVENT)
            .and_then(|()| {
                nv_stx_metadata::authority::outbox_after_range(&self.scope, partition, after)
            })
            .and_then(|r| self.gate.scan_range::<OutboxEvent>(&r));
        let outbox = self.mem.outbox.lock().unwrap();
        let page: Vec<_> = outbox
            .range((partition, after + 1)..=(partition, u64::MAX))
            .take(usize::try_from(limit).unwrap())
            .map(|(_, v)| v.clone())
            .collect();
        // as CP-019: a run past `after + 1` with nothing retained at or below `after` is a trimmed prefix
        let gap = nv_stx_metadata::authority::outbox_leading_gap(after, &page)
            && outbox
                .range((partition, 0)..=(partition, after))
                .next()
                .is_none();
        drop(outbox);
        async move {
            gate?;
            if gap {
                Err(nv_stx_metadata::authority::feed_gap())
            } else {
                Ok(page)
            }
        }
    }
    fn outbox_from(
        &mut self,
        partition: u16,
        from: u64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<(OutboxEventKey, OutboxEvent)>, MdError>> + Send {
        let gate = self
            .gate
            .scan(nv_stx_metadata::authority::FAMILY_OUTBOX_EVENT);
        let page: Vec<_> = self
            .mem
            .outbox
            .lock()
            .unwrap()
            .range((partition, from)..=(partition, u64::MAX))
            .take(usize::try_from(limit).unwrap())
            .map(|(_, v)| v.clone())
            .collect();
        async move { gate.map(|()| page) }
    }
    fn heads_after(
        &mut self,
        bucket: nv_stx_types::id::BucketId,
        after: Option<Vec<u8>>,
        limit: u32,
    ) -> impl Future<
        Output = Result<
            Vec<(
                nv_stx_metadata::authority::ObjectHeadKey,
                nv_stx_metadata::records::publication::ObjectHead,
            )>,
            MdError,
        >,
    > + Send {
        // S6.25 (F) D3: the range read through the purpose's family gate (ObjectHead 0x10)
        let gate = self
            .gate
            .scan(nv_stx_metadata::authority::FAMILY_OBJECT_HEAD);
        let r =
            nv_stx_metadata::authority::heads_after_range(&self.scope, &bucket, after.as_deref())
                .unwrap();
        let rows: Vec<_> = self
            .mem
            .rows
            .lock()
            .unwrap()
            .range(r.start..r.end)
            .take(usize::try_from(limit).unwrap())
            .map(|(k, (_, b))| {
                (
                    nv_stx_metadata::authority::ObjectHeadKey::decode_under(&self.scope, k).unwrap(),
                    <nv_stx_metadata::records::publication::ObjectHead as Record>::decode_body(
                        b,
                        <nv_stx_metadata::records::publication::ObjectHead as Record>::SCHEMA_VERSION,
                    )
                    .unwrap(),
                )
            })
            .collect();
        async move { gate.map(|()| rows) }
    }
    fn index_definitions_after(
        &mut self,
        after: Option<nv_stx_metadata::authority::IndexDefinitionKey>,
        limit: u32,
    ) -> impl Future<
        Output = Result<
            Vec<(
                nv_stx_metadata::authority::IndexDefinitionKey,
                nv_stx_metadata::records::index::IndexDefinition,
            )>,
            MdError,
        >,
    > + Send {
        type Def = nv_stx_metadata::records::index::IndexDefinition;
        // S6.25 (F) D3: the range read through the purpose's family gate (IndexDefinition 0x51)
        let gate = self
            .gate
            .scan(nv_stx_metadata::authority::FAMILY_INDEX_DEFINITION);
        let r =
            nv_stx_metadata::authority::index_definitions_after_range(&self.scope, after.as_ref())
                .unwrap();
        let rows: Vec<_> = self
            .mem
            .rows
            .lock()
            .unwrap()
            .range(r.start..r.end)
            .take(usize::try_from(limit).unwrap())
            .map(|(k, (_, b))| {
                (
                    nv_stx_metadata::authority::IndexDefinitionKey::decode_under(&self.scope, k)
                        .unwrap(),
                    <Def as Record>::decode_body(b, <Def as Record>::SCHEMA_VERSION).unwrap(),
                )
            })
            .collect();
        async move { gate.map(|()| rows) }
    }
    fn job_queue_after(
        &mut self,
        state: u8,
        after: Option<nv_stx_metadata::authority::JobQueueIndexKey>,
        limit: u32,
    ) -> impl Future<
        Output = Result<
            Vec<(
                nv_stx_metadata::authority::JobQueueIndexKey,
                nv_stx_metadata::records::job::JobQueueEntry,
            )>,
            MdError,
        >,
    > + Send {
        // the committed rows of the one state's range, in key order (WP-D2-04 task 2, slice 2); S6.25 (F) D3: through
        // the purpose's family gate (JobQueueIndex 0x83)
        let page = self
            .gate
            .scan(nv_stx_metadata::authority::FAMILY_JOB_QUEUE_INDEX)
            .and_then(|()| {
                nv_stx_metadata::authority::job_queue_range(&self.scope, state, after.as_ref())
            })
            .map(|r| {
                self.mem
                    .rows
                    .lock()
                    .unwrap()
                    .range(r.start..r.end)
                    .take(usize::try_from(limit).unwrap())
                    .map(|(k, (_, b))| {
                        (
                            nv_stx_metadata::authority::JobQueueIndexKey::decode_under(
                                &self.scope,
                                k,
                            )
                            .unwrap(),
                            <nv_stx_metadata::records::job::JobQueueEntry as Record>::decode_body(
                                b, 1,
                            )
                            .unwrap(),
                        )
                    })
                    .collect()
            });
        async move { page }
    }
    fn last_audit_batch(
        &mut self,
        stream_kind: u8,
        partition: u16,
    ) -> impl Future<Output = Result<Option<(AuditBatchKey, AuditBatchBody)>, MdError>> + Send {
        self.mem.count(|c| c.prev += 1);
        // the test chains stay short: the newest of the first 64 sequence numbers; S6.25 (F) D3: through the purpose's
        // family gate (AuditBatch 0x90)
        let gate = self
            .gate
            .scan(nv_stx_metadata::authority::FAMILY_AUDIT_BATCH)
            .and_then(|()| {
                nv_stx_metadata::authority::audit_batch_range(&self.scope, stream_kind, partition)
            })
            .and_then(|r| self.gate.scan_range::<AuditBatchBody>(&r));
        let rows = self.mem.rows.lock().unwrap();
        let r = (1..=64u64)
            .rev()
            .map(|batch_seq| AuditBatchKey {
                stream_kind,
                partition,
                batch_seq,
            })
            .find_map(|k| {
                let key = k.encode(&self.scope).unwrap();
                rows.get(&key).map(|(_, b)| {
                    (
                        k,
                        AuditBatchBody::decode_body(b, AuditBatchBody::SCHEMA_VERSION).unwrap(),
                    )
                })
            });
        async move { gate.map(|()| r) }
    }
    fn commit(
        self,
        marker: Option<MarkerPut>,
    ) -> impl Future<Output = Result<CommitOutcome, MdError>> + Send {
        // applied when the future runs (after the pacing's wait), so a commit future dropped before then committed
        // nothing, as a process that died with its commit in flight
        let pace = self.mem.pace();
        async move {
            if let Some(d) = pace.commit_delay {
                tokio::time::sleep(d).await;
            }
            if pace.yields {
                YieldOnce::default().await;
            }
            // S6.28 C′: an armed outcome nobody knows, after the writes landed or with nothing written
            let ambiguous = self.mem.ambiguous_next.lock().unwrap().take();
            let r = match ambiguous {
                Some(applied) => {
                    if applied {
                        self.apply(marker)?;
                    } else {
                        // nothing landed: the transaction ends here, its locks released
                        drop(self);
                    }
                    Err(ambiguous_commit(
                        &nv_stx_types::id::CommitId::from_bytes([0xA5; 16]).unwrap(),
                    ))
                }
                None => self.apply(marker),
            };
            if pace.yields {
                YieldOnce::default().await;
            }
            r
        }
    }
    async fn rollback(self) -> Result<(), MdError> {
        self.mem.rollbacks.fetch_add(1, Ordering::SeqCst);
        if self.locked {
            self.mem.locked_rollbacks.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

impl MemTxn<'_> {
    /// The commit: the reads' revisions checked, then every write, the marker and the emitted events applied at once.
    fn apply(self, marker: Option<MarkerPut>) -> Result<CommitOutcome, MdError> {
        {
            // S6.25 (F) D3: the marker (0x16) through the purpose's gate
            if let Some(m) = &marker {
                self.gate.marker(m)?;
            }
            // as CP-019's commit: the purpose's commit-time check, marker or not (S4.32 S6r PR C L1)
            self.gate.at_commit()?;
            let mut rows = self.mem.rows.lock().unwrap();
            for (k, rev) in &self.reads {
                if rows.get(k).map(|(r, _)| *r) != *rev {
                    return Err(conflict());
                }
            }
            // S1.16: the marker as a row, expected absent (INV-MD-60), when the test asks for it
            let marker_row = match &marker {
                Some(m) if self.mem.markers_as_rows.load(Ordering::SeqCst) => {
                    let k = m.key().encode(&self.scope)?;
                    if rows.contains_key(&k) {
                        return Err(conflict());
                    }
                    let mut b = Vec::new();
                    m.body().encode_body(&mut b)?;
                    Some((k, b))
                }
                _ => None,
            };
            // as CP-019's commit: a marker is required unless the scope is self-marked (the first-tenant latch, P6)
            assert!(
                marker.is_some() || self.scope.self_marked_commit().is_some(),
                "a sealing commit carries its marker"
            );
            {
                let absent = |k: &[u8]| self.reads.iter().any(|(r, rev)| r == k && rev.is_none());
                let mut set: Vec<_> = self
                    .writes
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone(), absent(k)))
                    .collect();
                if let Some(m) = &marker {
                    let mut body = Vec::new();
                    m.body().encode_body(&mut body)?;
                    set.push((m.key().encode(&self.scope)?, Some(body), true));
                }
                // S6.23 MAJOR-B: a HeldKeyMarker scope commits only this process's markers, as CP-019 checks them
                let markers_only = if self.scope.purpose()
                    == nv_stx_metadata::authority::ScopePurpose::HeldKeyMarker
                {
                    use nv_stx_cp_019_tikv_metadata::held_marker::{MarkerWrite, marker_only};
                    let holder = *self.mem.marker_holder.lock().unwrap();
                    let ns = (
                        self.scope
                            .tenant_id()
                            .map(|t| *t.as_bytes())
                            .unwrap_or_default(),
                        self.scope
                            .namespace_id()
                            .map(|n| *n.as_bytes())
                            .unwrap_or_default(),
                    );
                    if marker_only(
                        set.iter().map(|(k, v, _)| MarkerWrite {
                            key: k,
                            put: v.as_deref(),
                        }),
                        ns,
                        holder.map(|h| h.0),
                        holder.map(|h| h.1),
                    )
                    .is_err()
                    {
                        return Err(nv_stx_errors::NvStxError::builder(
                            nv_stx_errors::md::MD_SCOPE_VIOLATION,
                        )
                        .build());
                    }
                    true
                } else {
                    false
                };
                // S6.23 (XO design B): the membership fence, as CP-019's commit checks it, with its one exemption (and
                // S6.23 MAJOR-B's: the process's own markers)
                if self.mem.fenced.load(Ordering::SeqCst) && !markers_only {
                    use nv_stx_cp_019_tikv_metadata::fence_exemption::{
                        FencedWrite, withdraw_only,
                    };
                    let ns = (
                        self.scope
                            .tenant_id()
                            .map(|t| *t.as_bytes())
                            .unwrap_or_default(),
                        self.scope
                            .namespace_id()
                            .map(|n| *n.as_bytes())
                            .unwrap_or_default(),
                    );
                    let exempt = withdraw_only(
                        set.iter().map(|(k, v, a)| FencedWrite {
                            key: k,
                            put: v.as_deref(),
                            absent: *a,
                        }),
                        ns,
                    );
                    if exempt.is_err() {
                        return Err(nv_stx_errors::NvStxError::builder(
                            nv_stx_errors::md::MD_INSTANCE_FENCED,
                        )
                        .build());
                    }
                }
                *self.mem.last_writes.lock().unwrap() = set;
            }
            self.mem.markers.lock().unwrap().extend(marker);
            self.mem
                .commit_types
                .lock()
                .unwrap()
                .push(self.typed.iter().map(|(_, t)| *t).collect());
            self.mem.types.lock().unwrap().extend(self.typed);
            let mut outbox = self.mem.outbox.lock().unwrap();
            for (k, e) in self.emitted {
                outbox.insert((k.partition, k.commit_order), (k, e));
            }
            for (k, v) in self.writes {
                match v {
                    Some(b) => {
                        // as CP-019's commit does: every written key is of a registered family (slice 5 review H1)
                        if let Err(e) = nv_stx_metadata::families::validate_key(&k) {
                            panic!("the double refuses an unregistered key ({e:?}): {k:02x?}");
                        }
                        let rev = rows.get(&k).map_or(1, |(r, _)| r + 1);
                        rows.insert(k, (rev, b));
                    }
                    None => {
                        // the retention trim deletes 0x70 rows, which this double keeps in its typed outbox
                        if let Ok(ok) = OutboxEventKey::decode_under(&self.scope, &k) {
                            // through the guard this commit already holds (a second lock() would self-deadlock)
                            outbox.remove(&(ok.partition, ok.commit_order));
                        }
                        rows.remove(&k);
                    }
                }
            }
            if let Some((k, b)) = marker_row {
                rows.insert(k, (1, b));
            }
            self.mem.commits.fetch_add(1, Ordering::SeqCst);
            Ok(CommitOutcome::Committed { commit_ts: 1 })
        }
    }
}

pub(crate) fn scope(c: &RequestContext) -> MetadataScope {
    MetadataScope::for_maintenance(c, Deadline::after(Instant::now(), STEP_DEADLINE))
}

/// The cursor's acked order and the batches of partition `p`, as `(batch_seq, first_order, last_order, events)`.
fn chain(mem: &Mem, c: &RequestContext, p: u16) -> (u64, Vec<(u64, u64, u64, usize)>) {
    let s = scope(c);
    let acked = mem
        .get::<OutboxConsumer>(
            &s,
            &OutboxConsumerKey {
                consumer_id: CONSUMER.into(),
                partition: p,
            },
        )
        .map_or(0, |c| c.acked_order);
    let batches = (1..=64u64)
        .filter_map(|batch_seq| {
            mem.get::<AuditBatchBody>(
                &s,
                &AuditBatchKey {
                    stream_kind: STREAM_T1,
                    partition: p,
                    batch_seq,
                },
            )
        })
        .map(|body| {
            let b = decode_batch(body.as_bytes()).unwrap();
            let Some(Range::Outbox(o)) = b.source_range.as_ref().and_then(|r| r.range.as_ref())
            else {
                panic!("a T1 batch ranges over the outbox");
            };
            (b.batch_seq, o.first_order, o.last_order, b.events.len())
        })
        .collect();
    (acked, batches)
}

/// The sealer with every partition of the test namespace already seen once (its first `committed` queues all of them,
/// the restart resume), and the counters zeroed.
fn primed(mem: &Mem, c: &RequestContext) -> AuditSealer {
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    sealer.committed(c, bucket(), P);
    let run = block_on(sealer.run_once(mem));
    assert_eq!((run.batches, run.failed), (0, 0));
    let _ = mem.counts();
    sealer
}

#[test]
fn a_publish_that_may_have_committed_queues_its_namespace_and_one_that_did_not_queues_nothing() {
    let (mem, c) = (Mem::default(), ctx());
    let sealer = primed(&mem, &c);
    // a PUT's commit landed but its answer was lost (MD_AMBIGUOUS_COMMIT names its reconcile), and no reconcile
    // settles it: no `committed` call names the event's partition
    mem.publish(P, 1);
    let commit = nv_stx_types::id::CommitId::from_bytes([9; 16]).unwrap();
    sealer.publish_failed(&c, bucket(), &ambiguous_commit(&commit));
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (1, 1, 0));
    assert_eq!(chain(&mem, &c, P), (1, vec![(1, 1, 1, 1)]));
    let _ = mem.counts();
    // a refused publication committed nothing: nothing is queued, nothing begun
    sealer.publish_failed(&c, bucket(), &conflict());
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.failed), (0, 0));
    assert_eq!(mem.counts(), (0, 0, 0));
}

/// Outbox byte budget (PR-1): the sealer's cursor copies the partition's running byte count from the last event it
/// passed, whatever its class (here a gc.handoff before the audit event), and stays unknown after a pre-PR event.
#[test]
fn the_sealers_cursor_copies_the_bytes_through_of_the_last_event_it_passed() {
    let (mem, c) = (Mem::default(), ctx());
    let sealer = primed(&mem, &c);
    let bytes_acked = || {
        mem.get::<OutboxConsumer>(
            &scope(&c),
            &OutboxConsumerKey {
                consumer_id: CONSUMER.into(),
                partition: P,
            },
        )
        .and_then(|r| r.bytes_acked)
    };
    // a pre-PR event (no count): the cursor moves, its byte count stays unknown
    mem.publish(P, 1);
    sealer.committed(&c, bucket(), P);
    assert_eq!(block_on(sealer.run_once(&mem)).batches, 1);
    assert_eq!(bytes_acked(), None);
    // counted events: a gc.handoff, then the audit event the batch ends at
    let (k2, mut e2) = event(P, 2);
    e2.r#type = event_type(EventClass::GcHandoff);
    e2.bytes_through = Some(500);
    let (k3, mut e3) = event(P, 3);
    e3.bytes_through = Some(900);
    mem.outbox.lock().unwrap().insert((P, 2), (k2, e2));
    mem.outbox.lock().unwrap().insert((P, 3), (k3, e3));
    sealer.committed(&c, bucket(), P);
    assert_eq!(block_on(sealer.run_once(&mem)).batches, 1);
    assert_eq!(chain(&mem, &c, P).0, 3);
    assert_eq!(bytes_acked(), Some(900));
}

/// One seal of partition `P` with phases `ph`, and its wall time from an `Instant` of its own (independent of `ph`).
fn timed_seal(
    sealer: &AuditSealer,
    mem: &Mem,
    c: &RequestContext,
    ph: &mut super::super::reserve_prof::Phases,
) -> (Result<Sealed, NvStxError>, u64) {
    let s = scope(c);
    let ns = super::super::audit_reserve::ns_key(c);
    let t0 = Instant::now();
    let r = block_on(sealer.seal_partition(mem, &s, ns, Some(bucket()), P, None, ph));
    (r, u64::try_from(t0.elapsed().as_nanos()).unwrap())
}

/// S6.20 follow-up (measurement-only, `reserve_prof`'s seal-phase line): with the profile recording, a seal that
/// commits a batch stamps ONE sample in each of its phases (begin, the unlocked cursor read, the outbox read, the
/// cursor lock, the newest batch read, the writes, the commit) and none in rollback; the next seal, with nothing left,
/// stamps begin, the cursor read, the outbox read and its rollback. Every phase's sum, and all of them together, stay
/// within the seal's wall time as an independent `Instant` around the call measured it.
#[test]
fn with_the_profile_on_a_seal_stamps_one_sample_per_phase_within_its_wall_time() {
    use super::super::reserve_prof::{Phase, Phases};
    let (mem, c) = (Mem::default(), ctx());
    let sealer = primed(&mem, &c);
    mem.publish(P, 1);
    let within = |ph: &Phases, wall: u64| {
        let mut sum = 0u64;
        for p in Phase::ALL {
            let s = ph.get(p);
            assert!(s.ns <= wall, "{p:?}: {s:?} above the seal's {wall} ns");
            assert!(s.max <= s.ns, "{p:?}: {s:?}");
            sum += s.ns;
        }
        assert!(sum <= wall, "phases {sum} ns above the seal's {wall} ns");
    };
    // a seal that commits a batch
    let mut ph = Phases::new(Some(Instant::now()));
    let (r, wall) = timed_seal(&sealer, &mem, &c, &mut ph);
    assert!(matches!(r, Ok(Sealed::Batch(1, 1))), "one event sealed");
    assert_eq!(chain(&mem, &c, P).0, 1, "the batch committed");
    let committed = [
        Phase::Begin,
        Phase::Get,
        Phase::Scan,
        Phase::Lock,
        Phase::Prev,
        Phase::Insert,
        Phase::Commit,
    ];
    for p in Phase::ALL {
        let want = u64::from(committed.contains(&p));
        assert_eq!(ph.get(p).n, want, "{p:?}");
    }
    within(&ph, wall);
    // the next seal finds nothing and rolls back
    let mut ph = Phases::new(Some(Instant::now()));
    let (r, wall) = timed_seal(&sealer, &mem, &c, &mut ph);
    assert!(matches!(r, Ok(Sealed::Nothing)), "nothing left to seal");
    let empty = [Phase::Begin, Phase::Get, Phase::Scan, Phase::Rollback];
    for p in Phase::ALL {
        let want = u64::from(empty.contains(&p));
        assert_eq!(ph.get(p).n, want, "{p:?}");
    }
    within(&ph, wall);
    // the behaviour is the off path's: one commit, one rollback, the counts the sealer's other tests expect
    let (begins, commits, rollbacks) = mem.counts();
    assert_eq!((begins, commits, rollbacks), (2, 1, 1));
}

/// With the profile off (the process default: no test switches it on) a seal's phases are built from the real stamp,
/// which is `None`: the seal commits its batch as ever and records nothing in any phase.
#[test]
fn with_the_profile_off_a_seal_records_no_phase() {
    use super::super::reserve_prof::{Phase, Phases, Sample, stamp};
    let (mem, c) = (Mem::default(), ctx());
    let sealer = primed(&mem, &c);
    mem.publish(P, 1);
    let t = stamp();
    assert!(t.is_none(), "the knob is off in tests");
    let mut ph = Phases::new(t);
    let (r, _) = timed_seal(&sealer, &mem, &c, &mut ph);
    assert!(matches!(r, Ok(Sealed::Batch(1, 1))), "one event sealed");
    assert_eq!(chain(&mem, &c, P).0, 1, "the batch committed");
    for p in Phase::ALL {
        assert_eq!(ph.get(p), Sample::default(), "{p:?}");
    }
}

/// XO HIGH on #1667: a start replay's quarantine, with no PUT after it, is sealed on the sealer's next tick and
/// readable in its batch: the audit commit queues its outbox partition (0) itself.
#[test]
fn a_quarantine_audit_with_no_later_put_is_sealed_and_readable() {
    use super::super::bench_replay::{QuarantineAudit, commit_quarantine_audit, quarantine_draft};
    use nv_stx_telemetry::audit::kinds::IO_REPLAY_RECORD_QUARANTINED;
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let (mem, c) = (Mem::default(), ctx());
    // a fresh sealer (a restart): nothing has queued any partition, and no PUT follows
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events), (0, 0));
    let q = QuarantineAudit {
        at: ([0x5A; 16], 8192),
        len: 4096,
        reason: nv_stx_errors::pf::PF_FORMAT_UNSUPPORTED,
        named: None,
    };
    let draft = quarantine_draft(&c, &q, (tid(7), tid(8)), 1_000).unwrap();
    block_on(commit_quarantine_audit(&mem, &sealer, &c, draft)).unwrap();
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (1, 1, 0));
    assert_eq!(chain(&mem, &c, 0), (1, vec![(1, 1, 1, 1)]));
    // readable: the sealed batch carries the event's exact bytes
    let body = mem
        .get::<AuditBatchBody>(
            &scope(&c),
            &AuditBatchKey {
                stream_kind: STREAM_T1,
                partition: 0,
                batch_seq: 1,
            },
        )
        .unwrap();
    let batch = decode_batch(body.as_bytes()).unwrap();
    let ev = nv_stx_telemetry::audit::decode(&batch.events[0]).unwrap();
    assert_eq!(ev.event().kind_code, IO_REPLAY_RECORD_QUARANTINED);
    match ev.event().details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(Details::IoReplayRecordQuarantined(d)) => {
            assert_eq!((d.segment_id.clone(), d.offset), (vec![0x5A; 16], 8192));
        }
        other => panic!("not a quarantine event: {other:?}"),
    }
}

/// B5-18 (S1.19 run 3, SEAM-18 MAJOR): a restarted sealer seals the `audit.required` events its crashed predecessor
/// committed and never sealed, with no later PUT, once the start replay hands it the namespace ([`AuditSealer::resume`],
/// from `ReplayPort::seen`). DENY: a fresh sealer that was handed nothing seals nothing and begins no transaction (the
/// defect: the events waited for the namespace's next PUT). ALLOW: after `resume` and ONE pass every event is sealed:
/// each partition's cursor sits at its last event and its chain is whole, the partly sealed one resumed from its old
/// cursor; the reserve counted nothing (no event was committed by the hand-off).
#[test]
fn a_restarted_sealer_seals_unsealed_events_once_the_replay_hands_it_the_namespace() {
    const Q: u16 = 9;
    let (mem, c) = (Mem::default(), ctx());
    let ns = super::super::audit_reserve::ns_key(&c);
    // the crashed process: partition P sealed through order 2, then 3-4 committed in P and 1-3 in Q, never sealed
    {
        let crashed = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
        mem.publish(P, 1);
        mem.publish(P, 2);
        crashed.committed(&c, bucket(), P);
        let run = block_on(crashed.run_once(&mem));
        assert_eq!((run.batches, run.events, run.failed), (1, 2, 0));
    }
    for order in 3..=4 {
        mem.publish(P, order);
    }
    for order in 1..=3 {
        mem.publish(Q, order);
    }
    assert_eq!(chain(&mem, &c, P), (2, vec![(1, 1, 2, 2)]));
    assert_eq!(chain(&mem, &c, Q), (0, vec![]));
    // the restarted process: a fresh sealer, and no PUT, so no `committed` call ever names the namespace
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    let _ = mem.counts();
    // DENY: nothing handed over, nothing sealed (the residual before B5-18)
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (0, 0, 0));
    assert_eq!(
        mem.counts(),
        (0, 0, 0),
        "an idle sealer began a transaction"
    );
    assert!(sealer.queued(ns).is_empty());
    // the start replay minted a context for one of the namespace's carriers and hands it over
    sealer.resume(&c, bucket());
    assert_eq!(sealer.queued(ns), (0..PARTITIONS).collect::<Vec<_>>());
    // ALLOW: one pass (the first tick) seals every committed event
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (2, 5, 0));
    assert_eq!(chain(&mem, &c, P), (4, vec![(1, 1, 2, 2), (2, 3, 4, 2)]));
    assert_eq!(chain(&mem, &c, Q), (3, vec![(1, 1, 3, 3)]));
    assert_eq!(assert_whole(&mem, &c, P), 4);
    assert_eq!(assert_whole(&mem, &c, Q), 3);
    assert!(
        sealer.queued(ns).is_empty(),
        "a sealed partition stayed queued"
    );
    // the hand-off counted no event in the namespace's T1 reserve
    assert_eq!(sealer.reserve().backlog(ns), None);
}

/// B5-18 M1: the storage instance the test contexts name (`ctx_for_format`'s), as the live view admits it.
fn storage_service() -> LocalService {
    let issuer = ServiceInstanceRef {
        node: tid(0x1E),
        role: ServiceRole::Storage,
    };
    LocalService {
        issuer,
        admission: AdmissionRef {
            admission: tid(0x1F),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    }
}

/// B5-18 M1: a live view that admits [`storage_service`] and answers `c`'s namespace values for `served` only. While
/// `inactive` is above 0, each namespace read answers none (the namespace is not `Active` yet) and counts it down.
struct SealLive {
    c: Arc<RequestContext>,
    served: Vec<NamespaceScope>,
    inactive: AtomicUsize,
}

impl nv_stx_kernel::authority::LiveAuthority for SealLive {
    fn admission(&self, s: &ServiceInstanceRef) -> Option<AdmissionRef> {
        (*s == storage_service().issuer).then(|| storage_service().admission)
    }
    fn namespace(&self, s: &NamespaceScope) -> Option<nv_stx_kernel::authority::LiveNamespace> {
        if self
            .inactive
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return None;
        }
        (*s == *self.c.scope()).then(|| nv_stx_kernel::authority::LiveNamespace {
            profile: *self.c.profile(),
            policy_generation: self.c.policy_generation(),
            storage_format: self.c.storage_format(),
            namespace_epoch: self.c.fencing().namespace_epoch,
        })
    }
    fn endpoint(
        &self,
        _: &NamespaceScope,
        _: nv_stx_types::id::EndpointId,
    ) -> Option<EndpointGeneration> {
        None
    }
    fn bucket(&self, _: &NamespaceScope, _: BucketId) -> Option<BucketContext> {
        None
    }
    fn serves(&self, s: &NamespaceScope) -> bool {
        self.served.contains(s)
    }
}

/// B5-18 M1: the sealer's mint port over [`SealLive`], as the host's: a namespace not in its served list is answered
/// [`Minted::NotServed`] before the kernel is asked; otherwise it mints through the real kernel
/// `mint_audit_seal_context` with a fresh request ID per mint, and any kernel refusal is [`Minted::Refused`]. `mints`
/// counts every mint asked.
struct TestSealMint {
    live: SealLive,
    mints: Arc<AtomicUsize>,
}

impl SealMint for TestSealMint {
    fn mint(&self, scope: NamespaceScope) -> SealMinted<'_> {
        let n = self.mints.fetch_add(1, Ordering::SeqCst);
        if !self.live.served.contains(&scope) {
            return Box::pin(async { Minted::NotServed });
        }
        let r = nv_stx_kernel::authority::mint_audit_seal_context(
            &self.live,
            &storage_service(),
            scope,
            tid(0x12),
            tid(u8::try_from(0x60 + n).unwrap()),
            Deadline::after(Instant::now(), Duration::from_secs(60)),
        );
        Box::pin(async move {
            match r {
                Ok(ctx) => Minted::Context(ctx),
                Err(e) => {
                    tracing::warn!(namespace = %scope.namespace, reason = ?e, "test: the kernel refused the seal context");
                    Minted::Refused
                }
            }
        })
    }
}

fn seal_mint(
    c: &Arc<RequestContext>,
    served: Vec<NamespaceScope>,
) -> (Box<TestSealMint>, Arc<AtomicUsize>) {
    seal_mint_inactive(c, served, 0)
}

/// [`seal_mint`] over a live view whose first `inactive` namespace reads answer the namespace not `Active`.
fn seal_mint_inactive(
    c: &Arc<RequestContext>,
    served: Vec<NamespaceScope>,
    inactive: usize,
) -> (Box<TestSealMint>, Arc<AtomicUsize>) {
    let mints = Arc::new(AtomicUsize::new(0));
    (
        Box::new(TestSealMint {
            live: SealLive {
                c: Arc::clone(c),
                served,
                inactive: AtomicUsize::new(inactive),
            },
            mints: Arc::clone(&mints),
        }),
        mints,
    )
}

/// B5-18 M1 ALLOW (design S1; the brief's restart case): a restarted versioned-only namespace (no carrier, committed
/// unsealed events, no later write) is sealed after the start's hand-over plus one sealer tick, with every chain whole
/// and nothing queued. The hand-over holds no context (nothing is minted by it); the tick mints exactly one context
/// for its pass, and its seals are self-marked (no PublicationMarker, so no bucket is named). A pass with nothing
/// queued mints nothing; a later hand-over re-mints for its own pass (SEAM-14 owner nv-stx7's condition 5).
#[test]
fn b518_a_restarted_versioned_only_namespace_is_sealed_after_start_plus_one_tick() {
    const Q: u16 = 9;
    let (mem, c) = (Mem::default(), ctx());
    let ns = super::super::audit_reserve::ns_key(&c);
    // the crashed process: partition P sealed through order 2 under a PUT context, then 3-4 committed in P and 1-3 in
    // Q, never sealed; it held no carrier (a versioned-only namespace writes none)
    {
        let crashed = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
        mem.publish(P, 1);
        mem.publish(P, 2);
        crashed.committed(&c, bucket(), P);
        let run = block_on(crashed.run_once(&mem));
        assert_eq!((run.batches, run.events, run.failed), (1, 2, 0));
    }
    for order in 3..=4 {
        mem.publish(P, order);
    }
    for order in 1..=3 {
        mem.publish(Q, order);
    }
    let markers = mem.markers.lock().unwrap().len();
    // the restarted process: no carrier, no PUT; the start hands over the namespace it serves, with no context
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    let (port, mints) = seal_mint(&c, vec![ns_scope()]);
    assert!(sealer.set_mint(port));
    let _ = mem.counts();
    sealer.resume_namespace(ns_scope());
    assert_eq!(sealer.queued(ns), (0..PARTITIONS).collect::<Vec<_>>());
    assert_eq!(
        mints.load(Ordering::SeqCst),
        0,
        "the hand-over minted (held) a context"
    );
    // ALLOW: one tick seals every committed event
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (2, 5, 0));
    assert_eq!(chain(&mem, &c, P), (4, vec![(1, 1, 2, 2), (2, 3, 4, 2)]));
    assert_eq!(chain(&mem, &c, Q), (3, vec![(1, 1, 3, 3)]));
    assert_eq!(assert_whole(&mem, &c, P), 4);
    assert_eq!(assert_whole(&mem, &c, Q), 3);
    assert!(
        sealer.queued(ns).is_empty(),
        "a sealed partition stayed queued"
    );
    assert_eq!(mints.load(Ordering::SeqCst), 1, "one mint for the pass");
    assert_eq!(
        mem.markers.lock().unwrap().len(),
        markers,
        "a minted seal wrote a PublicationMarker (it is self-marked)"
    );
    // the hand-over counted no event in the namespace's T1 reserve
    assert_eq!(sealer.reserve().backlog(ns), None);
    // nothing queued: the next tick mints nothing and begins nothing (no context held for the process lifetime)
    let _ = mem.counts();
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (0, 0, 0));
    assert_eq!(mem.counts(), (0, 0, 0));
    assert_eq!(mints.load(Ordering::SeqCst), 1);
    // a later hand-over re-mints for its own pass, and seals from the cursor
    mem.publish(Q, 4);
    sealer.resume_namespace(ns_scope());
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (1, 1, 0));
    assert_eq!(assert_whole(&mem, &c, Q), 4);
    assert_eq!(
        mints.load(Ordering::SeqCst),
        2,
        "a fresh mint for the second pass"
    );
    // PRESERVE: a PUT's later `committed` puts the namespace back on the PUT-context path (its marker names the bucket)
    mem.publish(P, 5);
    sealer.committed(&c, bucket(), P);
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (1, 1, 0));
    assert_eq!(mints.load(Ordering::SeqCst), 2, "a PUT-context pass minted");
    assert_eq!(mem.markers.lock().unwrap().len(), markers + 1);
}

/// B5-18 M1 DENY: a namespace this node does not serve is answered `NotServed` by the port from its own served list
/// (warned with the namespace), so nothing is sealed, no transaction begins and the namespace leaves the queue (a later
/// tick mints nothing for it); a sealer with no mint port queues nothing for a hand-over. PRESERVE on the same fixture:
/// the served namespace is sealed.
#[test]
fn b518_a_not_served_namespace_seals_nothing_and_leaves_the_queue() {
    let (mem, c) = (Mem::default(), ctx());
    let ns = super::super::audit_reserve::ns_key(&c);
    mem.publish(P, 1);
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    let (port, mints) = seal_mint(&c, Vec::new());
    assert!(sealer.set_mint(port));
    sealer.resume_namespace(ns_scope());
    let _ = mem.counts();
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (0, 0, 0));
    assert_eq!(
        mem.counts(),
        (0, 0, 0),
        "a not-served namespace began a transaction"
    );
    assert!(
        sealer.queued(ns).is_empty(),
        "a not-served namespace stayed queued"
    );
    assert_eq!(mints.load(Ordering::SeqCst), 1);
    assert_eq!(chain(&mem, &c, P), (0, vec![]));
    // final: the next tick asks no mint for it and seals nothing
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (0, 0, 0));
    assert_eq!(
        mints.load(Ordering::SeqCst),
        1,
        "a dropped namespace was minted for again"
    );
    assert_eq!(chain(&mem, &c, P), (0, vec![]));
    // no mint port: the hand-over queues nothing
    let bare = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    bare.resume_namespace(ns_scope());
    assert!(bare.queued(ns).is_empty());
    // PRESERVE: the same namespace, served, is sealed
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    let (port, _) = seal_mint(&c, vec![ns_scope()]);
    assert!(sealer.set_mint(port));
    sealer.resume_namespace(ns_scope());
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (1, 1, 0));
    assert_eq!(assert_whole(&mem, &c, P), 1);
}

/// B5-18 M1 (pilot review M1 of #2873) ALLOW: a served namespace whose first seal mint the kernel refuses (the live
/// view answers it not `Active` yet: the kernel's concealed `ScopeMismatch`) is not sealed on that tick and begins no
/// transaction, but stays queued with a pending retry whose wait doubled; with NO PUT, the tick after the wait mints a
/// context and seals every committed event (chains whole, nothing queued), and the backoff is back at its base.
#[test]
fn b518_a_refused_mint_keeps_the_namespace_queued_and_a_later_tick_seals_it_with_no_put() {
    const Q: u16 = 9;
    const BASE: Duration = Duration::from_millis(50);
    let (mem, c) = (Mem::default(), ctx());
    let ns = super::super::audit_reserve::ns_key(&c);
    mem.publish(P, 1);
    mem.publish(P, 2);
    mem.publish(Q, 1);
    let sealer =
        AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY).with_retry_base(BASE);
    let (port, mints) = seal_mint_inactive(&c, vec![ns_scope()], 1);
    assert!(sealer.set_mint(port));
    sealer.resume_namespace(ns_scope());
    let _ = mem.counts();
    // the refused tick: nothing sealed, nothing begun, every partition still queued, a retry pending
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (0, 0, 0));
    assert_eq!(
        mem.counts(),
        (0, 0, 0),
        "a refused namespace began a transaction"
    );
    assert_eq!(mints.load(Ordering::SeqCst), 1);
    assert_eq!(
        sealer.queued(ns),
        (0..PARTITIONS).collect::<Vec<_>>(),
        "a refused namespace left the queue"
    );
    assert_eq!(sealer.retry_state(ns), Some((BASE * 2, true)));
    assert_eq!(chain(&mem, &c, P), (0, vec![]));
    // the wait passes (no PUT, no kick, no resume): the next tick mints and seals everything
    std::thread::sleep(BASE + Duration::from_millis(20));
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (2, 3, 0));
    assert_eq!(mints.load(Ordering::SeqCst), 2);
    assert_eq!(assert_whole(&mem, &c, P), 2);
    assert_eq!(assert_whole(&mem, &c, Q), 1);
    assert!(
        sealer.queued(ns).is_empty(),
        "a sealed partition stayed queued"
    );
    assert_eq!(
        sealer.retry_state(ns),
        Some((BASE, false)),
        "a minted context did not reset the backoff"
    );
}

/// B5-18 M1 (pilot review M1 of #2873) DENY: a refused namespace is not minted for again before its `retry_at` (a tick
/// inside the wait asks no mint and begins nothing, the namespace still queued); the wait starts at [`SEAL_TICK`] in a
/// product sealer, doubles on each refusal and is capped at [`RETRY_CAP`].
#[test]
fn b518_a_refused_namespace_waits_out_its_backoff_doubling_to_the_cap() {
    let (mem, c) = (Mem::default(), ctx());
    let ns = super::super::audit_reserve::ns_key(&c);
    mem.publish(P, 1);
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY)
        .with_retry_base(Duration::from_secs(40));
    let (port, mints) = seal_mint_inactive(&c, vec![ns_scope()], 1);
    assert!(sealer.set_mint(port));
    sealer.resume_namespace(ns_scope());
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (0, 0, 0));
    assert_eq!(mints.load(Ordering::SeqCst), 1);
    // 40 s doubled is capped at 60 s
    assert_eq!(sealer.retry_state(ns), Some((RETRY_CAP, true)));
    // inside the wait: no mint, no transaction, still queued
    let _ = mem.counts();
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (0, 0, 0));
    assert_eq!(
        mints.load(Ordering::SeqCst),
        1,
        "minted inside the retry wait"
    );
    assert_eq!(mem.counts(), (0, 0, 0));
    assert_eq!(sealer.queued(ns), (0..PARTITIONS).collect::<Vec<_>>());
    // the product schedule: 1 s, 2, 4, 8, 16, 32, then 60 s for every later refusal
    let product = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    let (port, _) = seal_mint_inactive(&c, vec![ns_scope()], 1);
    assert!(product.set_mint(port));
    product.resume_namespace(ns_scope());
    assert_eq!(product.retry_state(ns), Some((SEAL_TICK, false)));
    let mut waits = vec![SEAL_TICK];
    for _ in 0..7 {
        waits.push(next_backoff(*waits.last().unwrap()));
    }
    let secs: Vec<u64> = waits.iter().map(Duration::as_secs).collect();
    assert_eq!(secs, vec![1, 2, 4, 8, 16, 32, 60, 60]);
}

/// The test namespace's scope.
fn ns_scope() -> NamespaceScope {
    ns()
}

/// D36 (XO finding 1): DENY: a seal with nothing to seal takes no lock, so it rolls none back (on TiKV each was one
/// PessimisticRollback, a raft write and its sync, 0.73 per PUT at 64 KiB c1). ALLOW: a partition with an audit event
/// is still locked, sealed and its cursor advanced, and a moved cursor is planned from its locked value.
#[test]
fn a_seal_with_nothing_to_seal_locks_nothing_and_one_with_work_still_seals() {
    let (mem, c) = (Mem::default(), ctx());
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    // the first `committed` queues every partition of the namespace (the restart resume); none has an event
    sealer.committed(&c, bucket(), P);
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.failed), (0, 0));
    let (begins, commits, rollbacks) = mem.counts();
    assert!(
        begins > 1 && commits == 0 && rollbacks == begins,
        "{begins} {commits} {rollbacks}"
    );
    assert_eq!(
        mem.locked_rollbacks(),
        0,
        "an idle seal locked the cursor and rolled the lock back"
    );
    // a queued partition whose events are already sealed: nothing locked either
    mem.publish(P, 1);
    sealer.committed(&c, bucket(), P);
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (1, 1, 0));
    assert_eq!(chain(&mem, &c, P), (1, vec![(1, 1, 1, 1)]));
    let _ = mem.counts();
    sealer.committed(&c, bucket(), P);
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.failed), (0, 0));
    assert_eq!(mem.locked_rollbacks(), 0);
    // work again: sealed from the cursor, the chain whole
    mem.publish(P, 2);
    sealer.committed(&c, bucket(), P);
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (1, 1, 0));
    assert_eq!(chain(&mem, &c, P), (2, vec![(1, 1, 1, 1), (2, 2, 2, 1)]));
    assert_eq!(mem.locked_rollbacks(), 0);
}

/// Partition `p`'s durable state is whole: its batches are numbered 1.. with no gap, each ranges on from the last
/// (`first_order` = the previous `last_order` + 1, from 1), the cursor sits at the newest batch's end (0 with none),
/// and every event the cursor passed is in exactly one batch (these partitions hold audit events only). Answers the
/// cursor.
fn assert_whole(mem: &Mem, c: &RequestContext, p: u16) -> u64 {
    let (acked, batches) = chain(mem, c, p);
    let mut next = 1u64;
    for (i, (seq, first, last, n)) in batches.iter().enumerate() {
        assert_eq!(
            *seq,
            i as u64 + 1,
            "partition {p}: batch_seq gap or duplicate: {batches:?}"
        );
        assert_eq!(
            *first, next,
            "partition {p}: range gap or overlap: {batches:?}"
        );
        assert_eq!(
            *n as u64,
            last - first + 1,
            "partition {p}: events missing: {batches:?}"
        );
        next = last + 1;
    }
    assert_eq!(
        acked,
        next - 1,
        "partition {p}: the cursor is not at the chain's end: {batches:?}"
    );
    acked
}

/// Polls `f` until it is ready (the double's yields wake themselves).
fn finish<F: Future>(mut f: core::pin::Pin<&mut F>) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// SEAM-03 condition (ii), the in-process half (the drain fix): while one pass's seal loops hold partitions 0-7, mid
/// transaction (each pending at its locking read), a second pass finds them queued again and seals none of them (it
/// queues them for later) but seals partition 9, which no loop holds. The double's lock table, an oracle the sealer
/// does not read, sees no locking read of a cursor row another live transaction held, and every chain is whole with no
/// duplicate batch. The positive control (`two_sealers_..._clash`) shows the same oracle does see an overlap.
#[test]
fn concurrent_passes_never_seal_one_partition_twice_at_once_and_every_chain_stays_whole() {
    let (mem, c) = (Mem::default(), ctx());
    let ns = super::super::audit_reserve::ns_key(&c);
    let sealer = primed(&mem, &c);
    mem.set_pace(Pace {
        yields: true,
        commit_delay: None,
    });
    for p in 0..8u16 {
        for order in 1..=3 {
            mem.publish(p, order);
        }
        sealer.committed(&c, bucket(), p);
    }
    let mut cx = Context::from_waker(Waker::noop());
    let mut a = pin!(sealer.run_once(&mem));
    // S6.28 C′: the eight partitions are one group, whose locking read takes the cursor rows one key per poll in the
    // double (CP-019 sends them in one request); A is polled until it holds all eight, still mid transaction
    for _ in 0..8 {
        assert!(
            a.as_mut().poll(&mut cx).is_pending(),
            "pass A is mid transaction"
        );
        if mem.locks_held() == 8 {
            break;
        }
    }
    assert_eq!(
        mem.locks_held(),
        8,
        "pass A holds the eight cursor rows at once"
    );
    // more events arrive in the partitions A holds, and one in a partition no loop holds
    for p in (0..8u16).chain([9]) {
        mem.publish(p, if p == 9 { 1 } else { 4 });
        sealer.committed(&c, bucket(), p);
    }
    let mut b = pin!(sealer.run_once(&mem));
    let (mut ra, mut rb) = (None, None);
    while ra.is_none() || rb.is_none() {
        if rb.is_none()
            && let Poll::Ready(r) = b.as_mut().poll(&mut cx)
        {
            rb = Some(r);
        }
        if ra.is_none()
            && let Poll::Ready(r) = a.as_mut().poll(&mut cx)
        {
            ra = Some(r);
        }
    }
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    assert_eq!(
        mem.clashes(),
        0,
        "a cursor row was locked by two live seals"
    );
    assert_eq!(
        (rb.batches, rb.events, rb.failed),
        (1, 1, 0),
        "B sealed partition 9 only"
    );
    assert_eq!(
        (ra.events, ra.failed),
        (32, 0),
        "A sealed all 32 events of its partitions"
    );
    assert_eq!(
        sealer.queued(ns),
        (0..8).collect::<Vec<_>>(),
        "B queued A's partitions again"
    );
    // the re-queued partitions find nothing left: no duplicate batch
    let rc = finish(pin!(sealer.run_once(&mem)).as_mut());
    assert_eq!((rc.batches, rc.failed), (0, 0));
    for p in 0..8u16 {
        assert_eq!(assert_whole(&mem, &c, p), 4);
    }
    assert_eq!(assert_whole(&mem, &c, 9), 1);
    assert_eq!(mem.locks_held(), 0);
}

/// The positive control of the exclusion oracle, and condition (ii)'s cross-process half: two sealers (two processes)
/// seal partition P at once. The double's lock table sees the second locking read of the cursor row while the first
/// transaction holds it (on TiKV the second waits). The first commits; the second, whose locking read the double
/// answered from before that commit, is refused as a whole (its plan meets a chain newer than its cursor, or its
/// commit conflicts): nothing of it lands, and queued again it finds nothing. One batch, no duplicate.
#[test]
fn two_sealers_on_one_partition_clash_on_its_cursor_row_and_only_one_batch_lands() {
    let (mem, c) = (Mem::default(), ctx());
    let x = primed(&mem, &c);
    let y = primed(&mem, &c);
    mem.set_pace(Pace {
        yields: true,
        commit_delay: None,
    });
    for order in 1..=5 {
        mem.publish(P, order);
    }
    x.committed(&c, bucket(), P);
    y.committed(&c, bucket(), P);
    let mut cx = Context::from_waker(Waker::noop());
    let mut fx = pin!(x.run_once(&mem));
    let mut fy = pin!(y.run_once(&mem));
    assert!(fx.as_mut().poll(&mut cx).is_pending());
    assert!(fy.as_mut().poll(&mut cx).is_pending());
    assert_eq!(mem.clashes(), 1, "the oracle sees the overlap");
    let rx = finish(fx);
    let ry = finish(fy);
    assert_eq!((rx.batches, rx.events, rx.failed), (1, 5, 0));
    assert_eq!(
        (ry.batches, ry.failed),
        (0, 1),
        "the second seal was refused as a whole"
    );
    assert_eq!(chain(&mem, &c, P), (5, vec![(1, 1, 5, 5)]));
    let ry = finish(pin!(y.run_once(&mem)).as_mut());
    assert_eq!((ry.batches, ry.failed), (0, 0));
    assert_eq!(assert_whole(&mem, &c, P), 5);
}

/// The kill test's fixture: a sealer running 4 seal transactions at once, each sealing up to `group` partitions
/// (S6.28 C′: [`GROUP_MAX`], all 8 partitions in one transaction; 1, one partition per transaction as before),
/// partitions 0-6 holding 2..=8 audit events and partition 7 holding 300 (two batches: the 256-event close), each
/// with its head row, each event noted by the sealer's `committed` hook (an acked one-sync write is accounted in the
/// reserve, known from its first sight).
fn kill_fixture(group: usize) -> (Mem, Arc<RequestContext>, AuditSealer, Vec<u64>) {
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY)
        .with_inflight(4)
        .with_group(group);
    sealer.reserve().preload(0);
    let counts: Vec<u64> = (0..8u64)
        .map(|p| if p == 7 { 300 } else { p + 2 })
        .collect();
    // S6.28 C′: the namespace seen once with nothing to seal (the restart resume looks at every partition), so the pass
    // under test holds only the 8 partitions with work: with 248 idle partitions beside them, their groups ended
    // inside one poll of the pass and the work group crossed several yields per poll, leaving few crash points
    sealer.resume(&c, bucket());
    assert_eq!(block_on(sealer.run_once(&mem)).batches, 0);
    for (p, n) in (0u16..).zip(&counts) {
        for order in 1..=*n {
            mem.publish_with_head(&s, p, order);
            sealer.committed(&c, bucket(), p);
        }
    }
    mem.set_pace(Pace {
        yields: true,
        commit_delay: None,
    });
    (mem, c, sealer, counts)
}

/// Kill test (the "no ack before the commit, never a loss window" rule; SEAM-03 conditions (i) and (iv)). The sealer
/// seals four partitions at once, each seal pending at its lock, before its commit applies and after it applied, and
/// the process dies (its pass dropped, every in-flight transaction abandoned) after each possible number of polls:
/// between commits, with commits in flight, and with a commit applied but not yet seen by its seal. At every crash
/// point the durable state is whole (no cursor past an unsealed event, no gap, no duplicate batch: the batch and its
/// cursor landed together or not at all), no lock is left, and the crashed reserve acked no partition past its durable
/// cursor. A restarted sealer, from the durable rows alone, then seals the rest: every acked event has its audit row,
/// exactly once, every commit wrote its own marker (distinct commit IDs and generations), and its reserve reads 0.
/// S6.28 C′: run grouped (all 8 partitions in one transaction, k > 1) and alone (k = 1, the shape before C′). Grouped,
/// every crash point leaves the group's 8 partitions all sealed or none (the commit is one), and every commit carries
/// as many cursor advances as batches (no cursor moves without its batch), with one marker per commit.
#[test]
fn a_crash_mid_concurrent_seal_loses_no_event_duplicates_no_batch_and_acks_nothing_uncommitted() {
    for group in [GROUP_MAX, 1] {
        crash_mid_concurrent_seal(group);
    }
}

fn crash_mid_concurrent_seal(group: usize) {
    // the polls a whole pass takes
    let total = {
        let (mem, _c, sealer, _) = kill_fixture(group);
        let mut cx = Context::from_waker(Waker::noop());
        let mut f = pin!(sealer.run_once(&mem));
        let mut n = 0usize;
        while f.as_mut().poll(&mut cx).is_pending() {
            n += 1;
        }
        n
    };
    // alone: two waves of four seal loops, each pending at its lock, before its commit applies and after it applied,
    // and partition 7's second batch; grouped: one transaction pending at each of its 8 locks and around its commit,
    // then partition 7's second batch: at least six pending polls either way
    assert!(total >= 6, "the fixture's pass yields ({total} polls)");
    let mut landed_partly = 0;
    #[cfg(feature = "bed-config-source")]
    let mut applied_unseen = 0;
    // every crash point, and (total + 1) the pass completed
    for polls in 0..=total + 1 {
        let (mem, c, sealer, counts) = kill_fixture(group);
        {
            let mut cx = Context::from_waker(Waker::noop());
            let mut f = pin!(sealer.run_once(&mem));
            for _ in 0..polls {
                if f.as_mut().poll(&mut cx).is_ready() {
                    break;
                }
            }
            // the crash: the pass and every transaction in it are dropped here
        }
        assert_eq!(mem.locks_held(), 0, "crash after {polls} polls left a lock");
        let durable: Vec<u64> = (0..8u16).map(|p| assert_whole(&mem, &c, p)).collect();
        if durable.iter().zip(&counts).any(|(d, n)| d > &0 && d < n) {
            landed_partly += 1;
        }
        // S6.28 C′ (k > 1): the group's first commit is one: all 8 partitions sealed or none
        if group > 1 {
            let sealed = durable.iter().filter(|d| **d > 0).count();
            assert!(
                sealed == 0 || sealed == 8,
                "crash after {polls} polls: {sealed} of the group's 8 partitions sealed: {durable:?}"
            );
        }
        // no ack before the commit: the crashed process's reserve never acked past a durable cursor
        #[cfg(feature = "bed-config-source")]
        {
            let ns = super::super::audit_reserve::ns_key(&c);
            for (p, d) in (0u16..).zip(&durable) {
                let part = sealer.reserve().part(ns, p).unwrap();
                assert!(
                    part.acked <= *d,
                    "crash after {polls} polls: partition {p} acked {} > durable {d}",
                    part.acked
                );
                // a commit applied that its seal never saw (the after-commit window)
                if part.acked < *d {
                    applied_unseen += 1;
                }
            }
        }
        drop(sealer);
        // the restart: a new process, its reserve loaded from the rows, every partition queued at its first sight
        mem.set_pace(Pace::default());
        let restarted =
            AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY).with_group(group);
        // the restarted reserve notes the namespace (Unknown, loaded on the first pass) and every partition is queued
        restarted.reserve().note(&c, bucket());
        restarted.kick(&c, bucket());
        for _ in 0..4 {
            if block_on(restarted.run_once(&mem)).batches == 0 {
                break;
            }
        }
        for (p, n) in (0u16..).zip(&counts) {
            assert_eq!(
                assert_whole(&mem, &c, p),
                *n,
                "crash after {polls} polls: partition {p}"
            );
            // every acked event's exact bytes, once, in order
            let s = scope(&c);
            let sealed: Vec<Vec<u8>> = (1..=64u64)
                .filter_map(|batch_seq| {
                    mem.get::<AuditBatchBody>(
                        &s,
                        &AuditBatchKey {
                            stream_kind: STREAM_T1,
                            partition: p,
                            batch_seq,
                        },
                    )
                })
                .flat_map(|b| decode_batch(b.as_bytes()).unwrap().events)
                .collect();
            let want: Vec<Vec<u8>> = (1..=*n).map(|o| event(p, o).1.data).collect();
            assert_eq!(
                sealed, want,
                "crash after {polls} polls: partition {p}'s audit rows"
            );
        }
        // (iv): one marker per commit, each with its own commit ID and generation; every commit carries at least one
        // batch row and exactly as many cursor advances as batch rows (C′ condition 5: no cursor moves in a commit
        // without its batch); alone (k = 1) that is one marker per batch row, as before
        let batches: usize = (0..8u16).map(|p| chain(&mem, &c, p).1.len()).sum();
        let commits = mem.commit_types.lock().unwrap().clone();
        let of = |types: &[&str], t: &str| types.iter().filter(|x| **x == t).count();
        let (batch_t, cursor_t) = (
            core::any::type_name::<AuditBatchBody>(),
            core::any::type_name::<OutboxConsumer>(),
        );
        for types in &commits {
            assert!(
                of(types, batch_t) >= 1 && of(types, batch_t) == of(types, cursor_t),
                "crash after {polls} polls: a commit without its batch, or the reverse: {types:?}"
            );
            assert!(of(types, batch_t) <= group);
        }
        assert_eq!(
            commits.iter().map(|t| of(t, batch_t)).sum::<usize>(),
            batches,
            "crash after {polls} polls: a batch row no commit wrote"
        );
        let markers = mem.markers.lock().unwrap();
        assert_eq!(
            markers.len(),
            commits.len(),
            "crash after {polls} polls: a commit without its one marker"
        );
        if group == 1 {
            assert_eq!(markers.len(), batches);
        }
        let ids: std::collections::BTreeSet<_> =
            markers.iter().map(|m| m.body().commit_id.clone()).collect();
        let gens: std::collections::BTreeSet<_> = markers
            .iter()
            .map(|m| m.body().generation.clone())
            .collect();
        assert_eq!((ids.len(), gens.len()), (markers.len(), markers.len()));
        drop(markers);
        #[cfg(feature = "bed-config-source")]
        assert_eq!(
            restarted
                .reserve()
                .unsealed(super::super::audit_reserve::ns_key(&c)),
            Some(0)
        );
    }
    assert!(
        landed_partly > 0,
        "no crash point fell between one partition's two commits"
    );
    #[cfg(feature = "bed-config-source")]
    assert!(
        applied_unseen > 0,
        "no crash point fell after a commit applied and before its seal saw it"
    );
}

/// The drain fix (b): a refusal's kick queues only the partitions the reserve reads unsealed events in. Partitions 3
/// and 9 hold events nothing queued (the reserve learnt them from a reload); DENY: the kick queues those two, not all
/// 256 (each other one was an empty seal), and the pass after it seals them in two transactions (S6.28 C′: one group;
/// four, one per partition and look, before it). ALLOW (fail-safe):
/// with no reading (Unknown) a kick, and a commit at an unknown position, still queue every partition.
#[cfg(feature = "bed-config-source")]
#[test]
fn a_refusal_kicks_only_the_partitions_with_unsealed_events() {
    let (mem, c) = (Mem::default(), ctx());
    let (s, ns) = (scope(&c), super::super::audit_reserve::ns_key(&c));
    let sealer = primed(&mem, &c);
    assert!(sealer.queued(ns).is_empty());
    for order in 1..=2 {
        mem.publish_with_head(&s, 3, order);
    }
    mem.publish_with_head(&s, 9, 1);
    // the reserve learns them from a reload; nothing queues them
    sealer.reserve().ambiguous(&c, bucket());
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.failed), (0, 0));
    assert_eq!(sealer.reserve().unsealed(ns), Some(3));
    assert!(sealer.queued(ns).is_empty());
    assert_eq!(sealer.reserve().backlog(ns), Some(vec![3, 9]));
    sealer.kick(&c, bucket());
    assert_eq!(
        sealer.queued(ns),
        vec![3, 9],
        "the kick queued only the backlog"
    );
    let _ = mem.counts();
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (2, 3, 0));
    assert_eq!(
        mem.counts().0,
        2,
        "two partitions in one group (S6.28 C′): one transaction sealing both, one empty look at both"
    );
    assert_eq!(sealer.reserve().unsealed(ns), Some(0));
    // nothing unsealed: a kick queues nothing
    sealer.kick(&c, bucket());
    assert!(sealer.queued(ns).is_empty());
    // ALLOW: Unknown queues every partition, and so does a commit at an unknown position
    sealer.reserve().ambiguous(&c, bucket());
    sealer.kick(&c, bucket());
    assert_eq!(sealer.queued(ns).len(), usize::from(PARTITIONS));
    let _ = block_on(sealer.run_once(&mem));
    assert!(sealer.queued(ns).is_empty());
    sealer.committed_somewhere(&c, bucket());
    assert_eq!(sealer.queued(ns).len(), usize::from(PARTITIONS));
}

// ---------------------------------------------------------------------------------------------------------------------
// S6.28 C′: several partitions per seal transaction, chain tail cached (SEAM-18 owner nv-stx3's conditions 1-5, (b),
// (c))
// ---------------------------------------------------------------------------------------------------------------------

/// CT-TEL-10's reader rule (`verify_chain`) over partition `p`'s whole chain with the outbox as its source, AND over
/// each batch ALONE from the state its predecessor left (C′ condition 1: a batch of a grouped commit verifies on its
/// own); a signed batch's signature verifies under the leaf its own `sealer_cert_chain` carries, over its own
/// `seal_input`. Answers the batches.
fn verify_partition(mem: &Mem, c: &RequestContext, p: u16) -> Vec<AuditBatch> {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
    use nv_stx_identity::peer_binding::leaf_spki;
    use nv_stx_telemetry::audit::batch::{ChainStart, SourceEvent, verify_chain};
    let s = scope(c);
    let batches: Vec<AuditBatch> = (1..=64u64)
        .filter_map(|batch_seq| {
            mem.get::<AuditBatchBody>(
                &s,
                &AuditBatchKey {
                    stream_kind: STREAM_T1,
                    partition: p,
                    batch_seq,
                },
            )
        })
        .map(|b| decode_batch(b.as_bytes()).unwrap())
        .collect();
    let src: Vec<(u64, Vec<u8>)> = mem
        .outbox
        .lock()
        .unwrap()
        .range((p, 0)..=(p, u64::MAX))
        .filter(|(_, (_, e))| e.r#type == event_type(EventClass::AuditRequired))
        .map(|(_, (k, e))| (k.commit_order, e.data.clone()))
        .collect();
    let src: Vec<SourceEvent<'_>> = src
        .iter()
        .map(|(o, d)| SourceEvent {
            commit_order: *o,
            data: d,
        })
        .collect();
    let whole = verify_chain(&batches, ChainStart::GENESIS, Some(&src), sha).unwrap();
    assert_eq!(whole.batches, batches.len() as u64);
    let mut next = ChainStart::GENESIS;
    for b in &batches {
        let v = verify_chain(std::slice::from_ref(b), next, Some(&src), sha)
            .unwrap_or_else(|e| panic!("partition {p} batch {} alone: {e:?}", b.batch_seq));
        assert_eq!(v.batches, 1);
        next = v.next;
        if !b.signature.is_empty() {
            let leaf = b
                .sealer_cert_chain
                .first()
                .expect("a signed batch carries its leaf");
            assert_eq!(
                b.sealed_by.as_ref().unwrap().sealer_cert_sha256,
                sha(leaf).to_vec()
            );
            let spki = leaf_spki(leaf).unwrap();
            let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &spki[spki.len() - 65..]);
            assert!(
                key.verify(&seal_input(b), &b.signature).is_ok(),
                "partition {p} batch {}: its own signature",
                b.batch_seq
            );
        }
    }
    assert_eq!(next, whole.next);
    batches
}

/// The record types `t` of one commit's puts counted.
fn of(types: &[&str], t: &str) -> usize {
    types.iter().filter(|x| **x == t).count()
}

/// S6.28 C′ ALLOW, and CT-TEL-10 over grouped output: eight queued partitions with work seal in ONE transaction (one
/// begin, i.e. one TSO; one cursor read; one locking read; one commit, i.e. one 1PC prewrite, with one marker),
/// against eight of each when every partition seals alone (k = 1, the shape before C′); the outbox scans are one per
/// partition either way. Each partition's chain continues (prev digest, contiguous audit_seq: the reader rule over the
/// whole chain AND over every batch alone, each signature checked under the leaf its own batch carries), each cursor
/// sits at its batch's last order, and the reserve acks every partition. With the tails cached (each cursor at the
/// revision this process's commit wrote) the second round reads no newest batch: no reverse scan.
#[test]
fn c_prime_queued_partitions_seal_in_one_commit_and_every_batch_verifies_alone() {
    for group in [GROUP_MAX, 1] {
        let (mem, c) = (Mem::default(), ctx());
        let (s, ns) = (scope(&c), super::super::audit_reserve::ns_key(&c));
        let sealer = AuditSealer::new(
            [1; 16],
            Some(super::tests::signer()),
            None,
            crate::stamp::tests::ANY,
        )
        .with_group(group);
        #[cfg(feature = "bed-config-source")]
        sealer.reserve().preload(0);
        // the namespace seen once, nothing to seal (the restart resume queues every partition)
        sealer.resume(&c, bucket());
        assert_eq!(block_on(sealer.run_once(&mem)).batches, 0);
        for round in 0..2u64 {
            for p in 0..8u16 {
                for order in 1..=2 {
                    mem.publish_with_head(&s, p, round * 2 + order);
                    sealer.committed(&c, bucket(), p);
                }
            }
            let _ = (mem.counts(), mem.rpcs());
            mem.commit_types.lock().unwrap().clear();
            let run = block_on(sealer.run_once(&mem));
            assert_eq!(
                (run.batches, run.events, run.failed),
                (8, 16, 0),
                "k = {group}, round {round}"
            );
            let (counts, rpcs) = (mem.counts(), mem.rpcs());
            // each partition: a sealing transaction and an empty look after it (as before C′); grouped, both are one
            let txns = if group == 1 { 8 } else { 1 };
            assert_eq!(
                counts,
                (2 * txns, txns, txns),
                "k = {group}, round {round}: begins, commits, rollbacks"
            );
            assert_eq!(
                rpcs,
                Rpcs {
                    get: 2 * txns,
                    lock: txns,
                    scan: 16,
                    // the first round reads each newest batch; the second continues from the cached tails
                    prev: if round == 0 { 8 } else { 0 },
                },
                "k = {group}, round {round}: requests"
            );
            let commits = mem.commit_types.lock().unwrap().clone();
            assert_eq!(commits.len(), txns);
            for types in &commits {
                let batches = of(types, core::any::type_name::<AuditBatchBody>());
                assert_eq!(batches, 8 / txns);
                assert_eq!(of(types, core::any::type_name::<OutboxConsumer>()), batches);
            }
        }
        for p in 0..8u16 {
            assert_eq!(
                chain(&mem, &c, p),
                (4, vec![(1, 1, 2, 2), (2, 3, 4, 2)]),
                "k = {group}"
            );
            let batches = verify_partition(&mem, &c, p);
            assert!(batches.iter().all(|b| !b.signature.is_empty()));
            #[cfg(feature = "bed-config-source")]
            assert_eq!(sealer.reserve().part(ns, p).unwrap().acked, 4);
        }
        // one marker per commit (INV-ERR-13), never one per partition of a group
        assert_eq!(
            mem.markers.lock().unwrap().len(),
            2 * if group == 1 { 8 } else { 1 }
        );
        #[cfg(feature = "bed-config-source")]
        assert_eq!(sealer.reserve().unsealed(ns), Some(0));
        let _ = ns;
    }
}

/// S6.28 C′ DENY (condition 4; the protected case: a chain fork or a double seal). Sealer X seals partitions 0 and 1
/// and caches both tails; another process (sealer Y) then seals partition 1, moving its cursor past the revision X
/// wrote. X's next group seal discards its stale tail of partition 1 (the locked cursor's revision is not its own),
/// reads the newest batch (Y's) and continues the chain from it: batch 3, never a second batch 2 (on the stale tail X
/// would have planned batch_seq 2 from the wrong digest). Partition 0's tail, still X's own, is used as cached.
#[test]
fn c_prime_a_second_sealer_moving_a_cursor_discards_the_cached_tail_and_no_batch_is_sealed_twice() {
    let (mem, c) = (Mem::default(), ctx());
    let ns = super::super::audit_reserve::ns_key(&c);
    let x = primed(&mem, &c);
    for p in 0..2u16 {
        mem.publish(p, 1);
        x.committed(&c, bucket(), p);
    }
    assert_eq!(block_on(x.run_once(&mem)).batches, 2);
    assert!(x.tail_cached(ns, 0) && x.tail_cached(ns, 1));
    // another process seals partition 1
    let y = primed(&mem, &c);
    mem.publish(1, 2);
    y.committed(&c, bucket(), 1);
    let ry = block_on(y.run_once(&mem));
    assert_eq!((ry.batches, ry.events, ry.failed), (1, 1, 0));
    assert!(x.tail_cached(ns, 1), "X still holds its (now stale) tail");
    mem.publish(0, 2);
    mem.publish(1, 3);
    x.committed(&c, bucket(), 0);
    x.committed(&c, bucket(), 1);
    let _ = mem.rpcs();
    let rx = block_on(x.run_once(&mem));
    assert_eq!((rx.batches, rx.events, rx.failed), (2, 2, 0));
    assert_eq!(
        mem.rpcs().prev,
        1,
        "only the partition another sealer moved read its newest batch"
    );
    assert_eq!(
        chain(&mem, &c, 1),
        (3, vec![(1, 1, 1, 1), (2, 2, 2, 1), (3, 3, 3, 1)])
    );
    assert_eq!(chain(&mem, &c, 0), (2, vec![(1, 1, 1, 1), (2, 2, 2, 1)]));
    for p in 0..2u16 {
        assert_whole(&mem, &c, p);
        verify_partition(&mem, &c, p);
    }
}

/// S6.28 C′ condition 5 and (b): a group transaction that fails costs no tick. X's group (partitions 0-2) is mid
/// transaction, holding partition 0's cursor, when another sealer seals partition 1; X's group commit then conflicts
/// (its read of partition 1's cursor is stale). In the SAME pass X seals each partition alone: 0 and 2 sealed, 1 found
/// sealed already. The group's commit never landed (every commit carries one batch), no batch_seq is duplicated and
/// no audit_seq or outbox range has a gap.
#[test]
fn c_prime_a_group_conflict_falls_back_to_singles_in_the_same_pass() {
    let (mem, c) = (Mem::default(), ctx());
    let x = primed(&mem, &c);
    let y = primed(&mem, &c);
    for p in 0..3u16 {
        for order in 1..=3 {
            mem.publish(p, order);
        }
        x.committed(&c, bucket(), p);
    }
    y.committed(&c, bucket(), 1);
    mem.set_pace(Pace {
        yields: true,
        commit_delay: None,
    });
    let _ = mem.counts();
    mem.commit_types.lock().unwrap().clear();
    let mut cx = Context::from_waker(Waker::noop());
    let mut fx = pin!(x.run_once(&mem));
    let fy = pin!(y.run_once(&mem));
    assert!(
        fx.as_mut().poll(&mut cx).is_pending(),
        "X's group is mid transaction"
    );
    let ry = finish(fy);
    assert_eq!((ry.batches, ry.events, ry.failed), (1, 3, 0));
    let rx = finish(fx);
    assert_eq!(
        (rx.batches, rx.events, rx.failed),
        (2, 6, 0),
        "partitions 0 and 2 sealed alone, in the same pass"
    );
    // the injection fired: the group's commit (two batches) never landed; Y's and X's two singles did
    let commits = mem.commit_types.lock().unwrap().clone();
    assert_eq!(commits.len(), 3, "{commits:?}");
    for types in &commits {
        assert_eq!(of(types, core::any::type_name::<AuditBatchBody>()), 1);
    }
    for p in 0..3u16 {
        assert_eq!(chain(&mem, &c, p), (3, vec![(1, 1, 3, 3)]));
        assert_eq!(assert_whole(&mem, &c, p), 3);
        verify_partition(&mem, &c, p);
    }
    assert_eq!(mem.locks_held(), 0);
}

/// S6.28 C′ condition 4: a commit whose outcome is unknown (`MD_AMBIGUOUS_COMMIT`) drops the cached tail of EVERY
/// partition of its group, and the next seal of each reads its newest batch. (a) The commit landed: the same pass's
/// singles find nothing left, and the next seals continue the chain from the rows. (b) It did not land: the same
/// pass seals each partition alone from the rows. No duplicate, no gap.
#[test]
fn c_prime_an_unknown_commit_outcome_drops_the_groups_tails_and_the_next_seal_reads_them() {
    let (mem, c) = (Mem::default(), ctx());
    let ns = super::super::audit_reserve::ns_key(&c);
    let sealer = primed(&mem, &c);
    let publish = |order: u64| {
        for p in 0..2u16 {
            mem.publish(p, order);
            sealer.committed(&c, bucket(), p);
        }
    };
    publish(1);
    assert_eq!(block_on(sealer.run_once(&mem)).batches, 2);
    assert!(sealer.tail_cached(ns, 0) && sealer.tail_cached(ns, 1));
    // (a) the group's commit landed, its answer lost
    publish(2);
    *mem.ambiguous_next.lock().unwrap() = Some(true);
    let run = block_on(sealer.run_once(&mem));
    assert!(
        mem.ambiguous_next.lock().unwrap().is_none(),
        "the injection fired"
    );
    assert_eq!(
        (run.batches, run.failed),
        (0, 0),
        "the landed batches are not counted as sealed; the singles found nothing left"
    );
    for p in 0..2u16 {
        assert!(!sealer.tail_cached(ns, p), "partition {p}'s tail survived");
        assert_eq!(chain(&mem, &c, p).0, 2);
    }
    publish(3);
    let _ = mem.rpcs();
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (2, 2, 0));
    assert_eq!(
        mem.rpcs().prev,
        2,
        "each partition read its newest batch, not a dropped tail"
    );
    // (b) the group's commit did not land, its answer lost: the same pass seals each partition alone, from the rows
    publish(4);
    *mem.ambiguous_next.lock().unwrap() = Some(false);
    let _ = mem.rpcs();
    let run = block_on(sealer.run_once(&mem));
    assert!(
        mem.ambiguous_next.lock().unwrap().is_none(),
        "the injection fired"
    );
    assert_eq!((run.batches, run.events, run.failed), (2, 2, 0));
    assert_eq!(mem.rpcs().prev, 2);
    for p in 0..2u16 {
        assert_eq!(assert_whole(&mem, &c, p), 4);
        assert_eq!(verify_partition(&mem, &c, p).len(), 4);
    }
}

/// S6.28 C′ condition 2 (feeds CT-TEL-58): the "certificate chain carried since this process started" flag is per
/// partition and survives a dropped tail cache; a restarted process (a new leaf) starts with no flag and its first batch
/// of each partition carries its chain, which verifies that batch alone.
#[test]
fn c_prime_after_a_restart_each_partitions_first_batch_carries_the_certificate_chain() {
    let (mem, c) = (Mem::default(), ctx());
    let ns = super::super::audit_reserve::ns_key(&c);
    let signed = || {
        AuditSealer::new(
            [1; 16],
            Some(super::tests::signer()),
            None,
            crate::stamp::tests::ANY,
        )
    };
    let first = signed();
    first.resume(&c, bucket());
    assert_eq!(block_on(first.run_once(&mem)).batches, 0);
    for p in 0..2u16 {
        mem.publish(p, 1);
        first.committed(&c, bucket(), p);
    }
    assert_eq!(block_on(first.run_once(&mem)).batches, 2);
    for p in 0..2u16 {
        assert!(first.chain_carried_since_start(ns, p));
    }
    assert!(
        !first.chain_carried_since_start(ns, 2),
        "a partition this process never sealed"
    );
    // an unknown outcome drops the tails, never the flags
    for p in 0..2u16 {
        mem.publish(p, 2);
        first.committed(&c, bucket(), p);
    }
    *mem.ambiguous_next.lock().unwrap() = Some(true);
    let _ = block_on(first.run_once(&mem));
    for p in 0..2u16 {
        assert!(!first.tail_cached(ns, p));
        assert!(first.chain_carried_since_start(ns, p));
    }
    drop(first);
    // the restart: a new process with a new leaf; nothing carried, nothing cached
    let restarted = signed();
    restarted.resume(&c, bucket());
    for p in 0..2u16 {
        assert!(!restarted.chain_carried_since_start(ns, p));
        assert!(!restarted.tail_cached(ns, p));
        mem.publish(p, 3);
    }
    let run = block_on(restarted.run_once(&mem));
    assert_eq!((run.batches, run.failed), (2, 0));
    for p in 0..2u16 {
        assert!(restarted.chain_carried_since_start(ns, p));
        let batches = verify_partition(&mem, &c, p);
        let after = batches.last().unwrap();
        assert_eq!(after.batch_seq, 3);
        assert_eq!(
            after.sealer_cert_chain.len(),
            1,
            "the first batch after the restart carries the chain"
        );
        // the new leaf, not the old one
        assert_ne!(
            after.sealer_cert_chain, batches[0].sealer_cert_chain,
            "partition {p}"
        );
    }
}

/// S6.28 C′ condition 5 and (c): a partition with a corrupt tail (a foreign row: another partition's batch under its
/// key, whose range does not end at its cursor) fails ALONE; the group's healthy partitions commit together in the
/// same transaction, and on the next pass it fails alone again while a healthy partition beside it seals.
#[test]
fn c_prime_a_corrupt_tail_fails_only_its_partition_and_the_group_seals_the_others() {
    let (mem, c) = (Mem::default(), ctx());
    let (s, ns) = (scope(&c), super::super::audit_reserve::ns_key(&c));
    let x = primed(&mem, &c);
    mem.publish(0, 1);
    mem.publish(1, 1);
    for order in 1..=3 {
        mem.publish(2, order);
    }
    for p in 0..3u16 {
        x.committed(&c, bucket(), p);
    }
    assert_eq!(block_on(x.run_once(&mem)).batches, 3);
    drop(x);
    // the foreign row: partition 2's first batch stored as partition 1's (its range ends at 3, the cursor at 1)
    let key = |p: u16| {
        AuditBatchKey {
            stream_kind: STREAM_T1,
            partition: p,
            batch_seq: 1,
        }
        .encode(&s)
        .unwrap()
    };
    {
        let mut rows = mem.rows.lock().unwrap();
        let foreign = rows.get(&key(2)).unwrap().clone();
        rows.insert(key(1), foreign);
    }
    // a restarted process: no cached tail hides the row
    let z = primed(&mem, &c);
    mem.publish(0, 2);
    mem.publish(1, 2);
    mem.publish(2, 4);
    for p in 0..3u16 {
        z.committed(&c, bucket(), p);
    }
    mem.commit_types.lock().unwrap().clear();
    let run = block_on(z.run_once(&mem));
    assert_eq!(
        (run.batches, run.events, run.failed),
        (2, 2, 1),
        "the corrupt partition failed alone"
    );
    let commits = mem.commit_types.lock().unwrap().clone();
    assert_eq!(
        commits
            .first()
            .map(|t| of(t, core::any::type_name::<AuditBatchBody>())),
        Some(2),
        "the healthy partitions committed together: {commits:?}"
    );
    assert_eq!(
        chain(&mem, &c, 1).0,
        1,
        "the corrupt partition's cursor did not move"
    );
    assert_eq!(z.queued(ns), vec![1], "queued again for the next pass");
    // the next pass: it fails alone again; the healthy partition beside it is not held back
    mem.publish(0, 3);
    z.committed(&c, bucket(), 0);
    let run = block_on(z.run_once(&mem));
    assert_eq!((run.batches, run.failed), (1, 1));
    assert_eq!(assert_whole(&mem, &c, 0), 3);
    assert_eq!(assert_whole(&mem, &c, 2), 4);
    for p in [0u16, 2] {
        verify_partition(&mem, &c, p);
    }
}

/// S6.28 C′ condition 3 (SEAM-03 INV-MD-08), in ENCODED bytes: the largest batch body a seal writes (a BATCH_BUDGET of
/// 12 KiB events, and of 256 small events, signed, with a full 4 KiB two-certificate chain and every field at its
/// widest), the batch and cursor keys, the widest cursor body and a seal marker each stay within the bound
/// [`GROUP_WRITE_MAX`] was proved with at compile time, so a full group of [`GROUP_MAX`] stays under the 1 MiB
/// transaction. DENY: a group above [`GROUP_MAX`] is refused before any transaction begins.
#[test]
fn c_prime_a_full_group_stays_under_the_one_mib_transaction_in_encoded_bytes() {
    use nv_stx_metadata::authority::{MAX_WRITE_BYTES, outbox_class_page};
    use nv_stx_telemetry::audit::batch::MAX_CHAIN_BYTES;
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let signer = super::tests::signer();
    let acked = u64::MAX - 1_000;
    let mut widest = 0usize;
    for (n, len) in [(6u64, 12 * 1024usize), (256, BATCH_BUDGET / 256 - 4)] {
        let events: Vec<_> = (1..=n)
            .map(|i| {
                let (k, mut e) = event(u16::MAX, acked + i);
                e.data = vec![0xEE; len];
                (k, e)
            })
            .collect();
        let page = outbox_class_page(events, acked, MAX_OUTBOX_READ, EventClass::AuditRequired);
        let tail = ChainTail {
            batch_seq: u64::MAX - 1,
            last_audit_seq: u64::MAX - 1_000,
            digest: [0xFF; 32],
            last_order: acked,
        };
        let p = plan_from(Some(tail), acked, &page).unwrap().unwrap();
        let mut b = build(
            p,
            [0xFF; 16],
            [0xFF; 16],
            u16::MAX,
            [0xFF; 16],
            i64::MAX,
            Some(&signer),
        )
        .unwrap();
        b.sealer_cert_chain = vec![vec![0x30; MAX_CHAIN_BYTES / 2]; 2];
        let bytes = encode_batch(&b).unwrap().len();
        assert!(
            bytes <= BATCH_BUDGET + BATCH_OVERHEAD_MAX,
            "{n} events of {len}: {bytes} encoded bytes"
        );
        widest = widest.max(bytes);
    }
    // the widest keys: the last partition (the key codec refuses one at or past OUTBOX_PARTITIONS), the widest seq
    let bk = AuditBatchKey {
        stream_kind: STREAM_T1,
        partition: PARTITIONS - 1,
        batch_seq: u64::MAX,
    }
    .encode(&s)
    .unwrap();
    let ck = consumer_key(PARTITIONS - 1).encode(&s).unwrap();
    assert!(bk.len() <= ROW_KEY_MAX && ck.len() <= ROW_KEY_MAX);
    let mut cursor = Vec::new();
    OutboxConsumer {
        consumer_id: CONSUMER.into(),
        mandatory: true,
        class_filter: vec![EventClass::AuditRequired.as_str().into()],
        max_evidence_version: 0,
        acked_order: u64::MAX,
        consumer_fence: u64::MAX,
        updated_ns: i64::MAX,
        bytes_acked: Some(u64::MAX),
    }
    .encode_body(&mut cursor)
    .unwrap();
    assert!(cursor.len() <= CURSOR_BODY_MAX, "{}", cursor.len());
    let m = MarkerPut::standalone(seal_marker(bucket()).unwrap()).unwrap();
    let mut mb = Vec::new();
    m.body().encode_body(&mut mb).unwrap();
    let marker = m.key().encode(&s).unwrap().len() + mb.len();
    assert!(marker <= MARKER_ROW_MAX, "{marker}");
    let group = GROUP_MAX * (bk.len() + widest + ck.len() + cursor.len()) + marker;
    assert!(group <= GROUP_WRITE_MAX, "{group} > {GROUP_WRITE_MAX}");
    assert!(GROUP_WRITE_MAX < MAX_WRITE_BYTES as usize);
    // DENY: more than GROUP_MAX partitions are refused before any transaction begins
    let sealer = primed(&mem, &c);
    let parts: Vec<(u16, Option<(u64, u64)>)> = (0..=GROUP_MAX as u16).map(|p| (p, None)).collect();
    let mut ph = super::super::reserve_prof::Phases::new(None);
    let r = block_on(sealer.seal_group(
        &mem,
        &s,
        super::super::audit_reserve::ns_key(&c),
        Some(bucket()),
        &parts,
        &mut ph,
    ));
    match r {
        Err(e) => assert_eq!(e.code(), err::ERR_INTERNAL),
        Ok(_) => panic!("a group above GROUP_MAX was sealed"),
    }
    assert_eq!(mem.counts().0, 0, "a transaction began");
}

/// S6.28 C′ (b): only partitions queued at this pass are grouped (a partition with events nothing queued is never
/// read, let alone sealed), a lone queued partition is sealed in this pass (never held back to fill a group), and
/// more queued partitions than a group holds are all sealed in this pass.
#[test]
fn c_prime_only_queued_partitions_are_grouped_and_a_queued_one_never_waits_for_a_group() {
    let (mem, c) = (Mem::default(), ctx());
    let ns = super::super::audit_reserve::ns_key(&c);
    let sealer = primed(&mem, &c);
    for p in 0..4u16 {
        mem.publish(p, 1);
    }
    sealer.committed(&c, bucket(), 0);
    sealer.committed(&c, bucket(), 2);
    let _ = mem.rpcs();
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (2, 2, 0));
    assert_eq!(
        mem.rpcs().scan,
        4,
        "the two queued partitions scanned twice each (the seal, the look); no other partition read"
    );
    assert_eq!(chain(&mem, &c, 1), (0, vec![]));
    assert_eq!(chain(&mem, &c, 3), (0, vec![]));
    // one queued partition alone: sealed in this pass
    sealer.committed(&c, bucket(), 1);
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.failed), (1, 0));
    assert_eq!(chain(&mem, &c, 3), (0, vec![]));
    // more queued partitions than one group holds: all sealed in this pass
    for p in 8..8 + GROUP_MAX as u16 + 3 {
        mem.publish(p, 1);
        sealer.committed(&c, bucket(), p);
    }
    let _ = mem.counts();
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.failed), (GROUP_MAX + 3, 0));
    assert_eq!(mem.counts().1, 2, "two groups, one commit each");
    assert!(sealer.queued(ns).is_empty());
}
