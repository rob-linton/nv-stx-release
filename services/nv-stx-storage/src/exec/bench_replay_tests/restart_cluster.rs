//! MASTER_PLAN S6.23, the crash/restart case of cluster one-sync (S6.22 design §5.3, §14 "Writer killed, restarted
//! within T: own replay publishes; zero lost"). Two storage nodes, X and Y, over ONE in-memory metadata store (the REAL
//! publication, [`crate::exec::route_put::MdPublisher`] over [`Mem`], whose in-transaction head-age guard is under test)
//! and ONE window map (the q90 rows: X's row as its processes write it, Y as a reader through the barrier). A crash is a
//! new process of X over the same store and map: only the carriers (the answered PUTs' durable OBJECT_META) and what the
//! store and map committed survive. A restart runs what `ExecHost::hosted` runs, in its order: the replay with an empty
//! [`LeftUnpublished`], then `start_window`'s `hold_replayed`, `ready` and the settle. Test-only, never integration
//! evidence (the real-TiKV, multi-card half is S6.26's).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_errors::{Deadline, ErrorCode, NvStxError, io, lk};
use nv_stx_format::object_meta::ObjectMetaV1;
use nv_stx_metadata::authority::{
    MetadataScope, ObjectHeadKey, ObjectVersionKey, OutboxEventDraft, ScopePurpose,
};
use nv_stx_metadata::records::publication::{MarkerOutcome, ObjectHead, ObjectVersion};
use nv_stx_object_io::pipeline::engine::PutRequest;
use nv_stx_object_io::pipeline::publication::{PublishOutcome, PublishRequest};
use nv_stx_object_io::pipeline::reconcile::MarkerState;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{
    AuditEventKind, BucketId, CommitId, InternalGenerationId, NodeId, OutboxEventKind,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::NamespaceScope;

use super::{BUCKET, gen_id, job_of, live, meta, tid};
use crate::exec::audit_sealer::run_tests::{Mem, block_on};
use crate::exec::bench_ack::{Job, Published, object_meta_gate, publish_answered};
use crate::exec::bench_replay::{
    EventIds, FinalCounts, GivenUp, Head, HeldRecords, LeftUnpublished, Quarantine, Reconcile,
    RecoveryLive, ReplayPort, Replayed, floor_may_advance, replay_namespace_quarantining,
};
use crate::exec::node_window::NodeWindows;
use crate::exec::node_window_tests::{MapPort, Places};
use crate::exec::put::{Publish, Reconciled};

/// Node X (the writer that crashes) and node Y (the other member).
const X: [u8; 16] = [0x5A; 16];
const Y: [u8; 16] = [0x6B; 16];

/// One process's metadata port: the product publication over the shared store, with the replay's own entry
/// (`bench_ack::publish_replayed`).
struct Proc<'a> {
    mem: &'a Mem,
    /// The writer-lock code the store's `Guard::NoWriterLock` answers every publication with (`None`: no lock).
    lock: Option<ErrorCode>,
    /// The head read answers "no head" (a read that raced a newer publication of another node).
    stale_head: bool,
    left: LeftUnpublished,
    /// S6.23 (review M4): the process's kept-write registry, where both DELETE arms read their withdraw list.
    given_up: GivenUp,
    /// S6.23 (XO design B): the port withdraws a superseded release-era record (`MdReplay`'s `withdraw_reconciling`
    /// over the store); `false` answers as a failed withdrawal (M6a's keep).
    withdraws: bool,
    /// S6.23 (XO design B): this start's reconcile, as `MdReplay` answers it (default: never released).
    rc: Reconcile,
    /// S6.23 (XO design B): the records this start held (per-record floor holds), as `MdReplay` notes them.
    held: HeldRecords,
    /// S6.23 MAJOR-B: the process's held keys, as `MdReplay` notes them (allocation `HELD_ALLOCATION`).
    keys: Option<Arc<crate::exec::held_keys::HeldKeys>>,
}

/// S6.23 MAJOR-B: the allocation every [`Proc`] reads its carriers from.
const HELD_ALLOCATION: [u8; 16] = [0xA7; 16];

impl<'a> Proc<'a> {
    fn new(mem: &'a Mem) -> Self {
        Self {
            mem,
            lock: None,
            stale_head: false,
            left: LeftUnpublished::default(),
            given_up: GivenUp::default(),
            withdraws: false,
            rc: Reconcile::default(),
            held: HeldRecords::default(),
            keys: None,
        }
    }
}

impl Publish for Proc<'_> {
    async fn publish(&self, req: &PublishRequest<'_>) -> Result<PublishOutcome, NvStxError> {
        // the double does not evaluate SEAM-06 guards, so a held lock is answered here, as CP-019 answers it
        if let Some(code) = self.lock {
            return Err(NvStxError::builder(code).build());
        }
        crate::exec::route_put::MdPublisher(
            self.mem,
            None,
            None,
            None,
            None,
            None,
            nv_stx_kernel::resources::metering::Metering::Disabled,
        )
        .publish(req)
        .await
    }

    async fn reconcile(
        &self,
        _: &RequestContext,
        _: &PutRequest,
        _: CommitId,
    ) -> Result<Reconciled, NvStxError> {
        panic!("the one-sync arm never reconciles (an absent marker would be withdrawn)");
    }

    async fn marker(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<MarkerState, NvStxError> {
        // S6.23 (review M4): a DELETE's withdrawal (its `Abandoned` marker row), read as the product reads markers;
        // the double keeps a committed transaction's own marker in `markers`, read below
        let product = crate::exec::route_put::MdPublisher(
            self.mem,
            None,
            None,
            None,
            None,
            None,
            nv_stx_kernel::resources::metering::Metering::Disabled,
        );
        if Publish::marker(&product, ctx, put, commit_id).await? == MarkerState::Abandoned {
            return Ok(MarkerState::Abandoned);
        }
        // a transaction's own marker: a publication's `Committed`, or (S6.23 M4) the blind DELETE's withdrawal, which
        // commits under its first withdrawn commit's `Abandoned` marker
        let outcome = self
            .mem
            .markers
            .lock()
            .unwrap()
            .iter()
            .find(|m| m.key().commit() == commit_id)
            .map(|m| m.body().outcome);
        Ok(match outcome {
            None => MarkerState::Absent,
            Some(o) if o == MarkerOutcome::Abandoned as i32 => MarkerState::Abandoned,
            Some(_) => MarkerState::Committed,
        })
    }
}

impl ReplayPort for Proc<'_> {
    fn head(
        &self,
        ctx: &RequestContext,
        bucket: BucketId,
        key: &ObjectKey,
    ) -> Result<Option<Head>, NvStxError> {
        if self.stale_head {
            return Ok(None);
        }
        Ok(get(self.mem, ctx, bucket, key).map(|v| Head {
            generation: <[u8; 16]>::try_from(v.generation.as_slice()).unwrap(),
            committed_at_ns: Some(v.committed_at_ns),
        }))
    }

    fn publish(&self, job: &Job) -> Result<Published, NvStxError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        crate::exec::bench_ack::publish_replayed(self, rt.handle(), job)
    }

    fn marker(&self, job: &Job) -> Result<MarkerState, NvStxError> {
        block_on(<Self as Publish>::marker(
            self,
            &job.ctx,
            &job.put,
            job.commit_id,
        ))
    }

    fn left_unpublished(&self, bucket: BucketId) {
        self.left.note(bucket);
    }

    fn left_fenced(&self) {
        self.left.note_fenced();
    }

    fn reconcile(&self) -> Reconcile {
        self.rc.clone()
    }

    fn held(&self, m: &ObjectMetaV1, receipt: &DurabilityReceipt) {
        self.held.note(m, receipt);
    }

    fn held_key(&self, ctx: &Arc<RequestContext>, m: &ObjectMetaV1, receipt: &DurabilityReceipt) {
        if let Some(k) = &self.keys {
            k.note(ctx, HELD_ALLOCATION, m, receipt);
        }
    }

    fn resolved(&self, commit: &[u8; 16]) {
        if let Some(k) = &self.keys {
            k.resolved(commit);
        }
    }

    fn seen(&self, ctx: &RequestContext, _bucket: BucketId, _key: &ObjectKey) {
        // as `MdReplay`: the namespace's HeldKeyMarker rows are swept after the rejoin
        if let Some(k) = &self.keys {
            k.note_namespace(ctx);
        }
    }

    #[cfg(feature = "bed-config-source")]
    fn withdraw_superseded(&self, job: &Job) -> Result<(), NvStxError> {
        if !self.withdraws {
            return Err(NvStxError::builder(nv_stx_errors::err::ERR_NOT_AVAILABLE).build());
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let sealer = crate::exec::audit_sealer::AuditSealer::new(
            [1; 16],
            None,
            None,
            crate::stamp::tests::ANY,
        );
        // as `MdReplay`: resolving (the key's HeldKeyMarker deleted with it) once the FINAL is written
        crate::exec::bench_replay::withdraw_reconciling(
            self.mem,
            rt.handle(),
            &sealer,
            job,
            !self.rc.pending_final,
        )
    }

    // as `MdReplay` notes them (the replay's quarantine and context-refusal branches, then its writer-lock refusal)
    fn given_up(
        &self,
        bucket: BucketId,
        key: &ObjectKey,
        commit: CommitId,
        generation: InternalGenerationId,
        upload: Option<nv_stx_types::id::UploadId>,
    ) {
        self.given_up.note(bucket, key, commit, generation, upload);
    }

    fn kept(&self, job: &Job) {
        self.given_up.note_kept(job);
    }

    fn audit_quarantine(&self, _: &RequestContext, _: OutboxEventDraft) -> Result<(), NvStxError> {
        Ok(())
    }
}

/// What a GET of (`bucket`, `key`) resolves in `mem`: the head's current version row (`None`: no object).
fn get(
    mem: &Mem,
    ctx: &RequestContext,
    bucket: BucketId,
    key: &ObjectKey,
) -> Option<ObjectVersion> {
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let head = mem.get::<ObjectHead>(
        &scope,
        &ObjectHeadKey {
            bucket,
            key: key.clone(),
        },
    )?;
    let generation =
        InternalGenerationId::from_bytes(<[u8; 16]>::try_from(head.current.as_slice()).ok()?)
            .ok()?;
    mem.get::<ObjectVersion>(
        &scope,
        &ObjectVersionKey {
            bucket,
            key: key.clone(),
            generation,
        },
    )
}

/// The (generation, commit) a GET of `key` in BUCKET resolves to, read under `job`'s context.
fn read_back(mem: &Mem, job: &Job, key: &[u8]) -> Option<([u8; 16], [u8; 16])> {
    let key = ObjectKey::from_wire_bytes(key).unwrap();
    get(mem, &job.ctx, tid(BUCKET), &key).map(|v| {
        (
            <[u8; 16]>::try_from(v.generation.as_slice()).unwrap(),
            <[u8; 16]>::try_from(v.commit_id.as_slice()).unwrap(),
        )
    })
}

/// The commit ID a meta of generation `g` carries (`meta`'s rule).
fn commit_of(g: u8) -> [u8; 16] {
    let mut c = [0xC0u8; 16];
    c[15] = g;
    c
}

/// One start's replay of `carriers` under `live` through `port`, drawing its event IDs from `base` up.
fn replay(
    port: &Proc<'_>,
    live: &RecoveryLive,
    carriers: Vec<(ObjectMetaV1, DurabilityReceipt)>,
    base: u8,
) -> Replayed {
    replay_quarantining(port, live, carriers, base, &Quarantine::new())
}

/// [`replay`] of a start attempt that quarantines the carriers at `quarantine` (`bench_ack::replay_until_done`'s set).
fn replay_quarantining(
    port: &Proc<'_>,
    live: &RecoveryLive,
    carriers: Vec<(ObjectMetaV1, DurabilityReceipt)>,
    base: u8,
    quarantine: &Quarantine,
) -> Replayed {
    let dl = || Deadline::after(Instant::now(), Duration::from_secs(5));
    let mut n = base;
    let mut ids = || -> Result<EventIds, NvStxError> {
        n += 1;
        Ok((
            tid::<AuditEventKind>(n),
            tid::<OutboxEventKind>(n),
            tid::<OutboxEventKind>(n + 100),
        ))
    };
    port.left.clear();
    replay_namespace_quarantining(
        port,
        live,
        carriers,
        &dl,
        &mut ids,
        &mut |_| false,
        quarantine,
        &[],
    )
    .map_err(|f| f.error)
    .unwrap()
}

/// `start_window` of a restarted process of X after its replay through `port`: the buckets it left unpublished held,
/// then ready and settled over the shared map. Answers the process's rows.
fn start_window(map: &Arc<MapPort>, port: &Proc<'_>, scope: NamespaceScope) -> NodeWindows {
    let w = NodeWindows::new(NodeId::from_bytes(X).unwrap(), Arc::clone(map) as _);
    w.hold_replayed(port.left.take());
    w.ready();
    w.settle(&[scope], &Places::default());
    w
}

/// Node Y's barrier for a read, DELETE, lock change or DeleteBucket of BUCKET, with no wait: `true` passes.
fn y_passes(map: &Arc<MapPort>, scope: &NamespaceScope) -> bool {
    let y = NodeWindows::new(NodeId::from_bytes(Y).unwrap(), Arc::clone(map) as _);
    y.ready();
    y.hold_for(scope, tid(BUCKET), Duration::ZERO, &|_| {})
}

/// X's process before the crash: BUCKET listed in its row (a committed row write before each write's order TSO),
/// then the crash, with each answered PUT's publication lost. Answers the map.
fn x_crashes_with_bucket_listed(scope: NamespaceScope) -> Arc<MapPort> {
    let map = Arc::new(MapPort::with(|_| {}));
    let p1 = NodeWindows::new(NodeId::from_bytes(X).unwrap(), Arc::clone(&map) as _);
    p1.ready();
    let places = Places::default();
    places.take(tid(BUCKET), 105);
    assert!(p1.ensure_listed(&scope, tid(BUCKET), &places));
    let (row, _) = map.row(&scope).unwrap();
    let bucket: BucketId = tid(BUCKET);
    assert_eq!(row.buckets, vec![bucket.as_bytes().to_vec()]);
    map
}

/// S6.23 ALLOW (crash, restart, read back) with its DENY (a newer publication of another node is never overwritten).
/// X answers one-sync PUTs of k1 (order 100) and k2 (order 110) and crashes before either publication. While X is down
/// Y's barrier refuses BUCKET (X's row lists it), and Y's newer write of k2 (order 200) publishes. X restarts: its replay
/// publishes k1 under its original generation and CommitId and finds k2 superseded; its settle rewrites its row at the
/// next epoch without BUCKET, so Y's barrier passes; a GET resolves X's k1 and Y's k2. DENY, the race the head read
/// cannot see: a replay whose head read is stale (it answers no head) still publishes k2 through the in-transaction
/// head-age guard, which supersedes it: Y's k2 stays current, and no version of X's k2 exists.
#[test]
fn s623_a_crashed_node_restarts_replays_its_acked_writes_and_never_overwrites_a_newer_one() {
    let mem = Mem::default();
    let scope = live().scope;
    let carriers = || vec![meta(BUCKET, b"k1", 1, 100), meta(BUCKET, b"k2", 2, 110)];
    let map = x_crashes_with_bucket_listed(scope);
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    // X is down: nothing of X published, and Y never serves BUCKET around it
    assert_eq!(read_back(&mem, &reader, b"k1"), None);
    assert!(!y_passes(&map, &scope), "Y refuses BUCKET while X is down");
    // Y's newer write of k2, published (Y's own background publication)
    let y = Proc::new(&mem);
    ReplayPort::publish(&y, &job_of(meta(BUCKET, b"k2", 3, 200))).unwrap();
    assert_eq!(
        read_back(&mem, &reader, b"k2"),
        Some((gen_id(3), commit_of(3)))
    );

    // DENY first: a stale-read replay of X's k2 alone, under a process that settles nothing
    let stale = Proc {
        stale_head: true,
        ..Proc::new(&mem)
    };
    let r = replay(&stale, &live(), vec![meta(BUCKET, b"k2", 2, 110)], 10);
    assert_eq!(r.refused, 0);
    assert_eq!(
        read_back(&mem, &reader, b"k2"),
        Some((gen_id(3), commit_of(3))),
        "Y's newer k2 stays current"
    );
    assert!(
        mem.rows_of::<ObjectVersion>()
            .iter()
            .all(|v| v.generation != gen_id(2).to_vec()),
        "no version of X's older k2 was written"
    );

    // X restarts
    let x2 = Proc::new(&mem);
    let r = replay(&x2, &live(), carriers(), 20);
    assert_eq!(
        (r.published, r.superseded, r.refused),
        (1, 1, 0),
        "k1 published, k2 superseded"
    );
    assert!(floor_may_advance(&r));
    let w = start_window(&map, &x2, scope);
    let (row, _) = map.row(&scope).unwrap();
    assert_eq!(row.epoch, 2, "the restarted process's generation");
    assert!(row.buckets.is_empty(), "nothing left unpublished");
    assert!(y_passes(&map, &scope), "Y serves BUCKET again");
    // read back: X's acked k1 under its own generation and commit; Y's k2 untouched
    assert_eq!(
        read_back(&mem, &reader, b"k1"),
        Some((gen_id(1), commit_of(1)))
    );
    assert_eq!(
        read_back(&mem, &reader, b"k2"),
        Some((gen_id(3), commit_of(3)))
    );
    drop(w);
    // a second crash and restart republishes nothing and changes nothing
    let x3 = Proc::new(&mem);
    let r = replay(&x3, &live(), carriers(), 30);
    assert_eq!((r.published, r.current, r.superseded), (0, 1, 1));
    assert_eq!(mem.rows_of::<ObjectVersion>().len(), 2);
}

/// q143 = B (h), the replay half: a carrier whose OBJECT_META recorded no whole SHA-256 (v9, its flag clear: a CRC-32C
/// PUT past the bound) survives the crash as v9 bytes, decodes with no digest and is replayed through the real
/// publication with field 21 EMPTY, never 32 zero bytes (so a whole GET of it makes no digest comparison, which the
/// object-io test `q143_a_crc_body_past_the_bound_has_no_whole_sha_and_an_empty_field_21` serves through the real GET
/// engine). PRESERVE: a carrier with its digest replays it into field 21 unchanged.
#[test]
fn q143_h_a_replayed_carrier_without_a_digest_publishes_an_empty_field_21() {
    let mem = Mem::default();
    let (mut none, r1) = meta(BUCKET, b"k1", 1, 100);
    none.sha256 = None;
    let bytes = none.encode().unwrap();
    assert_eq!(bytes[8..10], [9, 0], "the writer emits v9");
    let none = ObjectMetaV1::decode(&bytes).unwrap();
    assert_eq!(none.sha256, None);
    let with = meta(BUCKET, b"k2", 2, 110);
    let x = Proc::new(&mem);
    let r = replay(&x, &live(), vec![(none, r1), with], 40);
    assert_eq!((r.published, r.refused), (2, 0));
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    let version = |key: &[u8]| {
        get(
            &mem,
            &reader.ctx,
            tid(BUCKET),
            &ObjectKey::from_wire_bytes(key).unwrap(),
        )
        .unwrap()
    };
    let v1 = version(b"k1");
    assert!(v1.payload_sha256.is_empty(), "field 21 absent, never zeros");
    assert_eq!(v1.payload_digest(), None);
    assert_eq!(version(b"k2").payload_sha256, vec![2u8; 32]);
}

/// S6.23 DENY (the restart settle must keep what the replay left unpublished): X answered k1 and crashed. Its first
/// restart cannot publish k1 (its bucket is not in the start's live view, `refused`), so the write waits for a later
/// start. The replay counts it refused, never published, keeps its segments off the floor and names its bucket; the
/// settle keeps BUCKET listed at the next epoch with the mark held, so Y's barrier still refuses it: Y cannot serve an
/// older k1 or commit a DELETE of k1 that the later start's publication would undo. Control (the settle before S6.23,
/// nothing held): the same row would drop BUCKET and Y would pass. ALLOW: the next restart publishes k1, its settle
/// drops BUCKET, Y passes and k1 reads back.
#[test]
fn s623_a_write_the_restart_could_not_publish_keeps_its_bucket_held_on_the_other_node() {
    let mem = Mem::default();
    let scope = live().scope;
    let map = x_crashes_with_bucket_listed(scope);
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    let carriers = || vec![meta(BUCKET, b"k1", 1, 100)];
    // first restart: the bucket is not live for this start
    let mut not_live = live();
    not_live.buckets.clear();
    let x2 = Proc::new(&mem);
    let r = replay(&x2, &not_live, carriers(), 10);
    assert_eq!((r.published, r.refused), (0, 1));
    assert!(!floor_may_advance(&r), "its segments stay off the floor");
    // control: what the settle did before S6.23 (the left set not handed over)
    {
        let control = Arc::new(MapPort::with(|_| {}));
        let p1 = NodeWindows::new(NodeId::from_bytes(X).unwrap(), Arc::clone(&control) as _);
        p1.ready();
        let places = Places::default();
        places.take(tid(BUCKET), 105);
        assert!(p1.ensure_listed(&scope, tid(BUCKET), &places));
        let p2 = NodeWindows::new(NodeId::from_bytes(X).unwrap(), Arc::clone(&control) as _);
        p2.ready();
        p2.settle(&[scope], &Places::default());
        assert!(
            y_passes(&control, &scope),
            "control: with nothing held, the settle drops BUCKET and Y passes around the unpublished k1"
        );
    }
    let w2 = start_window(&map, &x2, scope);
    let (row, _) = map.row(&scope).unwrap();
    assert_eq!(row.epoch, 2);
    assert_eq!(row.buckets.len(), 1, "BUCKET stays listed");
    assert!(!y_passes(&map, &scope), "Y still refuses BUCKET");
    assert_eq!(read_back(&mem, &reader, b"k1"), None);
    drop(w2);
    // the next restart publishes it
    let x3 = Proc::new(&mem);
    let r = replay(&x3, &live(), carriers(), 20);
    assert_eq!((r.published, r.refused), (1, 0));
    let _w3 = start_window(&map, &x3, scope);
    let (row, _) = map.row(&scope).unwrap();
    assert_eq!((row.epoch, row.buckets.len()), (3, 0));
    assert!(y_passes(&map, &scope));
    assert_eq!(
        read_back(&mem, &reader, b"k1"),
        Some((gen_id(1), commit_of(1)))
    );
}

/// S6.23 DENY (never counted as published): the restart's replay meets a writer lock on k1 (each of the four refusal
/// codes, through the replay's real settle, `publish_replayed`): nothing is written and the marker stays absent, and
/// the replay counts it refused, never published, so `floor_may_advance` is false (before S6.23 it counted it published
/// and the floor passed its carrier: no later start would replay it), and names its bucket, which the settle keeps
/// listed. ALLOW: the lock released, the next start publishes it and it reads back.
#[test]
fn s623_a_writer_lock_refusal_at_restart_is_left_for_a_later_start_never_counted_published() {
    for code in [
        lk::LK_LOCK_HELD,
        lk::LK_LOCK_ORPHANED,
        lk::LK_LOCK_RECOVERY_BLOCKED,
        lk::LK_UNSUPPORTED_RECORD,
    ] {
        let mem = Mem::default();
        let scope = live().scope;
        let map = x_crashes_with_bucket_listed(scope);
        let reader = job_of(meta(BUCKET, b"k1", 1, 100));
        let carriers = || vec![meta(BUCKET, b"k1", 1, 100)];
        let locked = Proc {
            lock: Some(code),
            ..Proc::new(&mem)
        };
        let r = replay(&locked, &live(), carriers(), 10);
        assert_eq!((r.published, r.refused), (0, 1), "{code}");
        assert!(!floor_may_advance(&r), "{code}: off the floor");
        assert_eq!(
            ReplayPort::marker(&locked, &reader).unwrap(),
            MarkerState::Absent,
            "{code}"
        );
        assert_eq!(read_back(&mem, &reader, b"k1"), None, "{code}");
        let held = start_window(&map, &locked, scope);
        assert_eq!(map.row(&scope).unwrap().0.buckets.len(), 1, "{code}");
        assert!(!y_passes(&map, &scope), "{code}");
        drop(held);
        // the lock released: the next start publishes it
        let x3 = Proc::new(&mem);
        let r = replay(&x3, &live(), carriers(), 20);
        assert_eq!((r.published, r.refused), (1, 0), "{code}");
        let _w = start_window(&map, &x3, scope);
        assert!(y_passes(&map, &scope), "{code}");
        assert_eq!(
            read_back(&mem, &reader, b"k1"),
            Some((gen_id(1), commit_of(1))),
            "{code}"
        );
        assert_eq!(
            BTreeSet::from_iter(
                mem.rows_of::<ObjectVersion>()
                    .iter()
                    .map(|v| v.commit_id.clone())
            ),
            BTreeSet::from([commit_of(1).to_vec()]),
            "{code}: one version"
        );
    }
}

/// S6.23 DENY (review MED-2, raised to HIGH under "never a loss window": a quarantined record keeps its bucket held):
/// X answered k1 and crashed; its restart quarantines k1's record (refused on consecutive start attempts). Quarantine
/// lives in memory only, so a later start may publish k1: the replay names its bucket as left unpublished, and the
/// settle keeps BUCKET listed at the next epoch, so Y's barrier still refuses it (Y never serves an older k1 or commits a
/// DELETE of k1 that the later publication would undo). Twice: a record that decodes, and one whose principal does not
/// (its key never named, its bucket still held). ALLOW: the next start, with nothing quarantined, publishes k1, drops
/// BUCKET from the row, Y passes and k1 reads back.
#[test]
fn s623_a_quarantined_record_keeps_its_bucket_held_on_the_other_node() {
    for poison in [false, true] {
        let mem = Mem::default();
        let scope = live().scope;
        let map = x_crashes_with_bucket_listed(scope);
        let reader = job_of(meta(BUCKET, b"k1", 1, 100));
        let (mut m, receipt) = meta(BUCKET, b"k1", 1, 100);
        if poison {
            m.principal = vec![0xFF; 8];
        }
        let at = (receipt.locator.segment_id, receipt.locator.offset);
        let x2 = Proc::new(&mem);
        let r = replay_quarantining(
            &x2,
            &live(),
            vec![(m, receipt)],
            10,
            &Quarantine::from([(at, io::IO_INTEGRITY_FAILURE)]),
        );
        assert_eq!((r.published, r.quarantined), (0, 1), "poison {poison}");
        assert!(!floor_may_advance(&r), "poison {poison}: off the floor");
        let w2 = start_window(&map, &x2, scope);
        let (row, _) = map.row(&scope).unwrap();
        assert_eq!(
            (row.epoch, row.buckets.len()),
            (2, 1),
            "poison {poison}: BUCKET stays listed"
        );
        assert!(
            !y_passes(&map, &scope),
            "poison {poison}: Y still refuses BUCKET"
        );
        assert_eq!(read_back(&mem, &reader, b"k1"), None, "poison {poison}");
        drop(w2);
        if poison {
            continue;
        }
        // ALLOW: the next start quarantines nothing and publishes k1
        let x3 = Proc::new(&mem);
        let r = replay(&x3, &live(), vec![meta(BUCKET, b"k1", 1, 100)], 20);
        assert_eq!((r.published, r.quarantined), (1, 0));
        let _w3 = start_window(&map, &x3, scope);
        let (row, _) = map.row(&scope).unwrap();
        assert_eq!((row.epoch, row.buckets.len()), (3, 0));
        assert!(y_passes(&map, &scope));
        assert_eq!(
            read_back(&mem, &reader, b"k1"),
            Some((gen_id(1), commit_of(1)))
        );
    }
}

/// S6.23 DENY (review MED-3, raised to HIGH under "never a loss window": a LIVE writer-lock refusal is never floored):
/// X's serving process answers a one-sync PUT of k1 (its place taken, BUCKET listed before its stamp), and a writer lock
/// refuses its live publication (the product arm, `publish_answered`): the job settles `Ok` and its place is released.
/// The replay-floor thread's pass (`serve::spawn_replay_floor`) then finds every ticket before its epoch settled, so
/// before S6.23 it added the carrier's segment to the floor and no later start replayed k1: an acked write lost. Now
/// k1's namespace stays off the floor (`BenchAck::floor_holds`) and the window row keeps BUCKET listed after the place
/// is released, so Y's barrier refuses it. ALLOW: X crashes, the lock is released, the restart reads the carrier (its
/// segment off the floor), publishes k1 under its own generation and commit, drops BUCKET, and k1 reads back.
#[test]
fn s623_a_live_writer_lock_refusal_stays_off_the_floor_and_the_restart_replays_it() {
    let mem = Mem::default();
    let scope = live().scope;
    let map = Arc::new(MapPort::with(|_| {}));
    // option (A)'s one-sync form: an answered PUT settles on the never-withdrawing arm
    let ack = object_meta_gate(None, true).expect("one-sync");
    let w = Arc::new(NodeWindows::new(
        NodeId::from_bytes(X).unwrap(),
        Arc::clone(&map) as _,
    ));
    w.ready();
    ack.set_window(Arc::clone(&w));
    // the live PUT of k1: its place, then BUCKET listed before its stamp (`BenchPut::start`)
    let ticket = ack.admit(tid(BUCKET), b"k1").unwrap();
    assert!(w.ensure_listed(&scope, tid(BUCKET), &*ack));
    // the floor pass takes the segment its carrier was written to, then reads its epoch (above k1's ticket)
    let epoch = ack.floor_epoch();
    let job = job_of(meta(BUCKET, b"k1", 1, 100));
    let locked = Proc {
        lock: Some(lk::LK_LOCK_HELD),
        ..Proc::new(&mem)
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    publish_answered(&locked, rt.handle(), &job, &ack).expect("Ok: the client has its answer");
    // the place is released however the job ended (`Pending`'s Drop)
    ack.finish(&ticket);
    assert_eq!(ack.answered_publications_lock_refused(), 1);
    assert_eq!(read_back(&mem, &job, b"k1"), None, "nothing written");
    // the floor thread's pass: the barrier passes (k1's ticket is released), then its namespace is checked
    assert!(
        ack.settled_before(epoch, Duration::ZERO),
        "the barrier alone would floor it"
    );
    let floored = !ack.floor_holds(scope.tenant.as_bytes(), scope.namespace.as_bytes());
    assert!(!floored, "k1's segment stays off the replay floor");
    // the row's next rewrite (a due tick) keeps BUCKET listed after the place is released
    w.tick(&*ack, Instant::now() + Duration::from_secs(3600));
    let (row, _) = map.row(&scope).unwrap();
    assert_eq!(row.buckets.len(), 1, "BUCKET stays listed");
    assert!(!y_passes(&map, &scope), "Y refuses BUCKET");
    drop(w);
    // ALLOW: X crashes; the restart reads only carriers in segments off the floor; the lock is released
    let carriers = if floored {
        Vec::new()
    } else {
        vec![meta(BUCKET, b"k1", 1, 100)]
    };
    let x2 = Proc::new(&mem);
    let r = replay(&x2, &live(), carriers, 20);
    assert_eq!((r.published, r.refused), (1, 0), "the restart replays k1");
    let _w2 = start_window(&map, &x2, scope);
    let (row, _) = map.row(&scope).unwrap();
    assert_eq!((row.epoch, row.buckets.len()), (2, 0));
    assert!(y_passes(&map, &scope));
    assert_eq!(
        read_back(&mem, &job, b"k1"),
        Some((gen_id(1), commit_of(1))),
        "the acked k1 reads back"
    );
}

/// The committed `io.object.withdrawn` records in `mem`'s outbox, decoded by SEAM-18's codec.
#[cfg(feature = "bed-config-source")]
fn withdrawn_records(mem: &Mem) -> Vec<nv_stx_telemetry::audit::proto::AuditEvent> {
    use nv_stx_metadata::records::outbox::OutboxEvent;
    mem.rows_of::<OutboxEvent>()
        .into_iter()
        .filter(|e| e.r#type == "nvstx.audit.required.v1")
        .map(|e| {
            nv_stx_telemetry::audit::decode(&e.data)
                .unwrap()
                .event()
                .clone()
        })
        .filter(|a| a.kind_code == nv_stx_telemetry::audit::kinds::IO_OBJECT_WITHDRAWN)
        .collect()
}

/// S6.23 (XO design B): X's release, after every carrier these tests answer (orders 100..300): its TSO as an order time.
const RELEASE_NS: i64 = 1_000;

/// S6.23 (the md.cleared_at gate): every member advertised `md.cleared_at` before every carrier these tests answer
/// (`Reconcile::absent_after_ns` 0: an absent head publishes any of them).
const GATE_OPEN_LONG_AGO: i64 = 0;

/// S6.23 (XO design B): the fenced first pass of X's return (its FINAL not written yet), the gate open long ago.
fn first_pass() -> Reconcile {
    Reconcile {
        release_ns: RELEASE_NS,
        withdraw: true,
        pending_final: true,
        absent_after_ns: GATE_OPEN_LONG_AGO,
        background: false,
        // S6.23 (b2): no member added under the floor; this node's renewal interval (5 ms) as the mark window
        late: std::sync::Arc::from(Vec::new()),
        mark_window_ns: 5_000_000,
    }
}

/// S6.23 (XO design B): the second pass, after the rejoin committed (the FINAL written, the row unfenced).
fn second_pass() -> Reconcile {
    Reconcile {
        pending_final: false,
        ..first_pass()
    }
}

/// S6.23 (XO design B, M1): any later ordinary start of X (Active again, its FINAL written).
fn later_start() -> Reconcile {
    Reconcile {
        withdraw: false,
        ..second_pass()
    }
}

/// A process of the released node X over `mem`, reconciling as `rc` says, its withdrawals working.
fn released(mem: &Mem, rc: Reconcile) -> Proc<'_> {
    Proc {
        withdraws: true,
        rc,
        ..Proc::new(mem)
    }
}

/// The FINAL record's counts of the start `port` ran, as `serve` sums them (`LeftUnpublished::note_counts`).
fn final_of(port: &Proc<'_>, r: &Replayed) -> FinalCounts {
    port.left.note_counts(r);
    port.left.counts()
}

/// `meta(BUCKET, key, g, at)` of an OLDER version of a key a carrier overwrites, under its own manifest ID (every
/// `meta` names the same one, and two versions of one key never share a manifest in the product: its pages are written
/// expected absent).
fn older(key: &[u8], g: u8, at: i64) -> (ObjectMetaV1, DurabilityReceipt) {
    let (mut m, r) = meta(BUCKET, key, g, at);
    m.manifest_id = [0x4E; 16];
    (m, r)
}

/// A read object: (generation, commit, payload SHA-256, length).
type Obj = ([u8; 16], [u8; 16], Vec<u8>, u64);

/// What a GET of `key` resolves: (generation, commit, payload SHA-256, length): the acked object's own bytes pinned.
fn object_of(mem: &Mem, job: &Job, key: &[u8]) -> Option<Obj> {
    let key = ObjectKey::from_wire_bytes(key).unwrap();
    get(mem, &job.ctx, tid(BUCKET), &key).map(|v| {
        (
            <[u8; 16]>::try_from(v.generation.as_slice()).unwrap(),
            <[u8; 16]>::try_from(v.commit_id.as_slice()).unwrap(),
            v.payload_sha256.clone(),
            v.logical_length,
        )
    })
}

/// The acked object of `meta(BUCKET, key, g, _)`: its generation, commit, digest and length.
fn acked(g: u8) -> Option<Obj> {
    Some((gen_id(g), commit_of(g), vec![g; 32], 65_536))
}

/// S6.23 (XO design B), the return half of the product case (c) (`membership_product_tests`): the released node's
/// one-sync answered k1 and k3 (new keys) and k2 (an overwrite of its own published older k2) survive on its disk. Its
/// fenced first pass holds all three (nothing withdrawn, nothing left fenced, no Abandoned marker, nothing reads back)
/// and its FINAL counts late_published 3, superseded 0, dropped 0, held_unresolved 0; `rejoin` gets those counts and
/// answers whether the rejoin committed (the fence lifted at a new generation). Only then does the second pass run,
/// publishing all three, never fenced again, each reading back with its own generation, commit and bytes; answers
/// whether it ran.
#[cfg(feature = "bed-config-source")]
pub(in crate::exec) fn released_node_returns(rejoin: impl FnOnce(FinalCounts) -> bool) -> bool {
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    ReplayPort::publish(&Proc::new(&mem), &job_of(older(b"k2", 9, 50))).unwrap();
    let carriers = || {
        vec![
            meta(BUCKET, b"k1", 1, 100),
            meta(BUCKET, b"k2", 2, 110),
            meta(BUCKET, b"k3", 3, 120),
        ]
    };
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = released(&mem, first_pass());
    let r = replay(&first, &live(), carriers(), 10);
    assert_eq!((r.held, r.published, r.refused, r.withdrawn), (3, 0, 0, 0));
    assert!(!first.left.fenced() && first.left.take().is_empty());
    assert!(withdrawn_records(&mem).is_empty(), "nothing withdrawn");
    for k in [&b"k1"[..], b"k3"] {
        assert_eq!(object_of(&mem, &reader, k), None, "not before the rejoin");
    }
    let counts = final_of(&first, &r);
    assert_eq!(
        counts,
        FinalCounts {
            late_published: 3,
            ..FinalCounts::default()
        }
    );
    if !rejoin(counts) {
        return false;
    }
    mem.fenced.store(false, std::sync::atomic::Ordering::SeqCst);
    let second = released(&mem, second_pass());
    let r = replay(&second, &live(), carriers(), 20);
    assert_eq!((r.published, r.held, r.refused), (3, 0, 0));
    for (g, k) in [(1u8, &b"k1"[..]), (2, b"k2"), (3, b"k3")] {
        assert_eq!(object_of(&mem, &reader, k), acked(g), "{g} reads back");
    }
    true
}

/// S6.23 (XO design B) (a), kill, release and return: X answered k1 and k3 (new keys) and k2 (an overwrite of its own
/// published older k2) one-sync, then was killed before any publication; Y released X. X returns with its disk. FIRST
/// PASS (fenced: CP-019 refuses every commit but a withdraw-only one, at commit, after G3): the three are HELD, never
/// withdrawn: no Abandoned marker, nothing refused or left fenced (the start may rejoin), its bucket not held, only the
/// held carriers' own segments kept off the floor, and the FINAL counts late_published 3, superseded 0, dropped 0,
/// held_unresolved 0. DENY meanwhile: nothing of X reads back. SECOND PASS, after the rejoin (the fence lifted): all
/// three publish (published, never fenced again, none held), each reads back with its own generation, commit and bytes;
/// a later start republishes nothing.
#[cfg(feature = "bed-config-source")]
#[test]
fn s623_ra_a_returning_node_publishes_every_acked_key() {
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    // X's older k2, published before the crash
    ReplayPort::publish(&Proc::new(&mem), &job_of(older(b"k2", 9, 50))).unwrap();
    let carriers = || {
        vec![
            meta(BUCKET, b"k1", 1, 100),
            meta(BUCKET, b"k2", 2, 110),
            meta(BUCKET, b"k3", 3, 120),
        ]
    };
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = released(&mem, first_pass());
    let r = replay(&first, &live(), carriers(), 10);
    assert_eq!(
        (
            r.held,
            r.published,
            r.refused,
            r.reconciled_superseded,
            r.withdrawn
        ),
        (3, 0, 0, 0, 0)
    );
    assert!(floor_may_advance(&r), "a held record never stops the floor");
    assert!(
        !first.left.fenced(),
        "nothing left fenced: the start rejoins"
    );
    assert!(first.left.take().is_empty(), "no bucket held");
    let (carriers_held, _, _) = first.held.take();
    assert_eq!(
        carriers_held.len(),
        1,
        "the held carriers' own segment only"
    );
    assert_eq!(
        final_of(&first, &r),
        FinalCounts {
            late_published: 3,
            superseded: 0,
            dropped: 0,
            held_unresolved: 0,
        }
    );
    for (g, k) in [(1, b"k1"), (3, b"k3")] {
        assert_eq!(
            object_of(&mem, &reader, k),
            None,
            "{g}: not before the rejoin"
        );
    }
    assert_eq!(
        object_of(&mem, &reader, b"k2"),
        acked(9),
        "the older k2 meanwhile"
    );
    assert!(withdrawn_records(&mem).is_empty(), "nothing withdrawn");
    for m in carriers() {
        assert_eq!(
            ReplayPort::marker(&first, &job_of(m)).unwrap(),
            MarkerState::Absent,
            "held, never Abandoned"
        );
    }
    // the rejoin committed (the row unfenced at its new generation, with the FINAL)
    mem.fenced.store(false, std::sync::atomic::Ordering::SeqCst);
    let second = released(&mem, second_pass());
    let r = replay(&second, &live(), carriers(), 20);
    assert_eq!(
        (r.published, r.held, r.refused, r.reconciled_superseded),
        (3, 0, 0, 0),
        "published under the new generation, never fenced again"
    );
    for (g, k) in [(1u8, &b"k1"[..]), (2, b"k2"), (3, b"k3")] {
        assert_eq!(
            object_of(&mem, &reader, k),
            acked(g),
            "{g} reads back with its bytes"
        );
    }
    let later = released(&mem, later_start());
    let r = replay(&later, &live(), carriers(), 30);
    assert_eq!((r.published, r.current, r.held), (0, 3, 0));
}

/// S6.23 (XO design B) (b), a key overwritten elsewhere after the release: X answered k1 (order 100) and k2 (110) and
/// was killed and released; Y then overwrote k1 (order 200, published). X returns. FIRST PASS (fenced): k1 is superseded
/// (the head read, and G3 in the publication before CP-019's fence) and withdrawn through the withdraw-only exemption:
/// its marker `Abandoned`, exactly one `io.object.withdrawn` record by the node's system actor with action 112; k2 is
/// held. FINAL: late_published 1, superseded 1, dropped 0. k1 reads Y's newer version throughout; after the second pass
/// k2 reads back and k1 is still Y's. A crash before the FINAL: the next first pass counts k1 superseded again, never
/// dropped.
#[cfg(feature = "bed-config-source")]
#[test]
fn s623_ra_b_overwritten_key_reads_the_newer_version_and_counts_superseded() {
    use nv_stx_telemetry::audit::proto::actor::Actor;
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    let carriers = || vec![meta(BUCKET, b"k1", 1, 100), meta(BUCKET, b"k2", 2, 110)];
    ReplayPort::publish(&Proc::new(&mem), &job_of(meta(BUCKET, b"k1", 5, 200))).unwrap();
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = released(&mem, first_pass());
    let r = replay(&first, &live(), carriers(), 10);
    assert_eq!(
        (
            r.held,
            r.reconciled_superseded,
            r.withdrawn,
            r.refused,
            r.published
        ),
        (1, 1, 0, 0, 0)
    );
    assert!(!first.left.fenced());
    assert_eq!(
        final_of(&first, &r),
        FinalCounts {
            late_published: 1,
            superseded: 1,
            dropped: 0,
            held_unresolved: 0,
        }
    );
    assert_eq!(
        ReplayPort::marker(&first, &reader).unwrap(),
        MarkerState::Abandoned,
        "k1 withdrawn for good"
    );
    let recs = withdrawn_records(&mem);
    assert_eq!(recs.len(), 1, "exactly one io.object.withdrawn record");
    assert!(matches!(
        recs[0].actor.as_ref().and_then(|x| x.actor.as_ref()),
        Some(Actor::System(s)) if s.service == "nv-stx-storage"
    ));
    assert_eq!(recs[0].action, 112, "membership.reconcile");
    assert_eq!(object_of(&mem, &reader, b"k1"), acked(5), "Y's newer k1");
    // a crash before the FINAL: the next first pass counts k1 superseded again (found withdrawn), never dropped
    let again = released(&mem, first_pass());
    let r = replay(&again, &live(), carriers(), 20);
    assert_eq!((r.reconciled_superseded, r.withdrawn, r.held), (1, 0, 1));
    assert_eq!(final_of(&again, &r).dropped, 0);
    assert_eq!(withdrawn_records(&mem).len(), 1, "no second record");
    // the rejoin, then the second pass
    mem.fenced.store(false, std::sync::atomic::Ordering::SeqCst);
    let second = released(&mem, second_pass());
    let r = replay(&second, &live(), carriers(), 30);
    assert_eq!((r.published, r.reconciled_superseded, r.held), (1, 1, 0));
    assert_eq!(object_of(&mem, &reader, b"k1"), acked(5), "k1 stays Y's");
    assert_eq!(
        object_of(&mem, &reader, b"k2"),
        acked(2),
        "k2 published late"
    );
    assert_eq!(withdrawn_records(&mem).len(), 1, "still one record");
}

/// S6.23 (XO design B, fail closed): a superseded release-era write whose withdrawal FAILS keeps M6a's stop: its record
/// kept (marker absent), counted refused (its namespace off the floor), marked fenced so the start does not rejoin;
/// k1 stays the newer version. (Was M6a's `s623_m6a_a_released_nodes_restart_never_republishes_and_keeps_its_record`,
/// whose fenced write is now held, `s623_ra_a_*`.)
#[cfg(feature = "bed-config-source")]
#[test]
fn s623_ra_a_failed_superseded_withdrawal_keeps_the_record_and_does_not_rejoin() {
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    ReplayPort::publish(&Proc::new(&mem), &job_of(meta(BUCKET, b"k1", 5, 200))).unwrap();
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let failing = Proc {
        withdraws: false,
        ..released(&mem, first_pass())
    };
    let r = replay(&failing, &live(), vec![meta(BUCKET, b"k1", 1, 100)], 10);
    assert_eq!((r.refused, r.reconciled_superseded, r.held), (1, 0, 0));
    assert!(!floor_may_advance(&r));
    assert!(failing.left.fenced(), "no rejoin");
    assert_eq!(
        ReplayPort::marker(&failing, &reader).unwrap(),
        MarkerState::Absent
    );
    assert_eq!(object_of(&mem, &reader, b"k1"), acked(5));
}

/// S6.23 (XO design B) (d), a publication failure in the second pass: X's held k1 meets a writer lock at its
/// second-pass publication. The record is kept (marker absent, counted refused, never withdrawn, never dropped) and the
/// next start publishes it once the lock is gone.
#[cfg(feature = "bed-config-source")]
#[test]
fn s623_ra_d_second_pass_publication_failure_keeps_the_record_for_the_next_start() {
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    let carriers = || vec![meta(BUCKET, b"k1", 1, 100)];
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = released(&mem, first_pass());
    let r = replay(&first, &live(), carriers(), 10);
    assert_eq!(final_of(&first, &r).late_published, 1);
    mem.fenced.store(false, std::sync::atomic::Ordering::SeqCst);
    let locked = Proc {
        lock: Some(lk::LK_LOCK_HELD),
        ..released(&mem, second_pass())
    };
    let r = replay(&locked, &live(), carriers(), 20);
    assert_eq!(
        (r.published, r.refused, r.reconciled_superseded, r.withdrawn),
        (0, 1, 0, 0)
    );
    assert_eq!(
        ReplayPort::marker(&locked, &reader).unwrap(),
        MarkerState::Absent,
        "kept, never withdrawn"
    );
    assert!(withdrawn_records(&mem).is_empty());
    assert_eq!(object_of(&mem, &reader, b"k1"), None);
    let next = released(&mem, later_start());
    let r = replay(&next, &live(), carriers(), 30);
    assert_eq!((r.published, r.refused), (1, 0));
    assert_eq!(object_of(&mem, &reader, b"k1"), acked(1));
}

/// An older binary's unversioned DELETE of `key`: the head left with no current version and NO order stamp
/// (`cleared_at_tso` 0), as main wrote it before S6.23's field 10.
fn unstamped_delete(mem: &Mem, ctx: &RequestContext, key: &[u8], seq: u64) {
    use nv_stx_metadata::authority::{
        GuardedTxn, MarkerPut, MetadataAuthority, TxnOptions, commit_placed,
    };
    use nv_stx_metadata::records::publication::PublicationMarker;
    let sc = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let mut t = block_on(mem.begin(&sc, TxnOptions::publication(sc.deadline()))).unwrap();
    t.put(
        &ObjectHeadKey {
            bucket: tid(BUCKET),
            key: ObjectKey::from_wire_bytes(key).unwrap(),
        },
        &ObjectHead {
            last_version_seq: seq,
            head_revision: 1,
            last_commit_id: tid::<nv_stx_types::id::CommitKind>(0x77)
                .as_bytes()
                .to_vec(),
            ..ObjectHead::default()
        },
    )
    .unwrap();
    block_on(commit_placed(
        t,
        MarkerPut::standalone,
        PublicationMarker {
            commit_id: tid::<nv_stx_types::id::CommitKind>(0x77)
                .as_bytes()
                .to_vec(),
            outcome: MarkerOutcome::Committed as i32,
            bucket_id: tid::<nv_stx_types::id::BucketKind>(BUCKET)
                .as_bytes()
                .to_vec(),
            key: Vec::new(),
            generation: gen_id(0x77).to_vec(),
            expires_after_ns: 0,
        },
    ))
    .unwrap();
}

/// The blind DELETE of `key` on another node (the lb resolved it absent), through object-io's order stamp at PD TSO
/// `ts` (the store's start timestamp), as `serve`'s `withdraw_only` writes it.
fn stamped_delete(mem: &Mem, ctx: &RequestContext, key: &[u8], ts: u64) {
    use nv_stx_object_io::pipeline::delete::{
        ClearOutcome, ClearRequest, OrderStamp, stamp_cleared,
    };
    mem.start_ts.store(ts, std::sync::atomic::Ordering::SeqCst);
    // the md.cleared_at gate open at membership revision 1, which the stamping transaction re-reads (C1)
    mem.membership_revision
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let key = ObjectKey::from_wire_bytes(key).unwrap();
    let wrote = block_on(stamp_cleared(
        mem,
        &ClearRequest {
            ctx,
            bucket: tid(BUCKET),
            key: &key,
            commit_id: tid(0x78),
            marker_generation: tid(0x79),
            stamp: OrderStamp::Gated {
                membership_revision: 1,
            },
        },
    ))
    .unwrap();
    assert_eq!(
        wrote,
        ClearOutcome::Stamped,
        "an unversioned bucket's DELETE is stamped"
    );
    mem.start_ts.store(0, std::sync::atomic::Ordering::SeqCst);
}

/// S6.23 (XO ruling on Q4) (f), a DELETE elsewhere after the ack: X answered k1 (order 100, a key never published) and k2
/// (order 5_000_000), was killed and released; then Y's blind DELETE of each committed with its order stamp, at PD TSO
/// physical 1 ms (order 1_000_000): after k1's answer, before k2's. X returns. DENY: k1's late publication is superseded
/// by the stamp (G3), withdrawn and counted superseded, and k1 stays 404 through the second pass. POSITIVE CONTROL: k2's
/// emptied head carries a stamp OLDER than its answer, so G3 orders it after the DELETE: held, never held_unresolved,
/// and published by the second pass. (nv-stx3's control: a stamped emptied head is ordered, never held unresolved.)
#[cfg(feature = "bed-config-source")]
#[test]
fn s623_ra_f_a_delete_after_the_ack_wins_and_an_older_one_orders_the_write_after_it() {
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    unversioned_bucket(&mem, &reader.ctx);
    let release = Reconcile {
        release_ns: 9_000_000,
        ..first_pass()
    };
    let carriers = || {
        vec![
            meta(BUCKET, b"k1", 1, 100),
            meta(BUCKET, b"k2", 2, 5_000_000),
        ]
    };
    stamped_delete(&mem, &reader.ctx, b"k1", 1 << 18);
    stamped_delete(&mem, &reader.ctx, b"k2", 1 << 18);
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = released(&mem, release.clone());
    let r = replay(&first, &live(), carriers(), 10);
    assert_eq!(
        (
            r.reconciled_superseded,
            r.held,
            r.held_unresolved,
            r.withdrawn
        ),
        (1, 1, 0, 0)
    );
    assert_eq!(
        final_of(&first, &r),
        FinalCounts {
            late_published: 1,
            superseded: 1,
            dropped: 0,
            held_unresolved: 0,
        }
    );
    // a crash before the FINAL: the next first pass finds k1 withdrawn and counts it superseded again, never dropped
    let again = released(&mem, release.clone());
    let r = replay(&again, &live(), carriers(), 15);
    assert_eq!(
        final_of(&again, &r),
        FinalCounts {
            late_published: 1,
            superseded: 1,
            dropped: 0,
            held_unresolved: 0,
        }
    );
    mem.fenced.store(false, std::sync::atomic::Ordering::SeqCst);
    let second = released(
        &mem,
        Reconcile {
            pending_final: false,
            ..release
        },
    );
    let r = replay(&second, &live(), carriers(), 20);
    assert_eq!((r.published, r.reconciled_superseded), (1, 1));
    assert_eq!(
        object_of(&mem, &reader, b"k1"),
        None,
        "k1 stays deleted (404)"
    );
    assert_eq!(
        object_of(&mem, &reader, b"k2"),
        acked(2),
        "k2 published after the older DELETE"
    );
}

/// S6.23 (XO ruling on Q4, nv-stx3's field 10) (f), an older binary's DELETE: X answered k1 (order 100) and was killed
/// and released; an older binary then DELETEd k1, leaving its head emptied with NO order stamp. X returns. The late
/// publication cannot be ordered against that DELETE: it is NOT published, its record is kept (marker absent), it is
/// counted held_unresolved, dropped 0, in both passes and at a later ordinary start (M1: a release-era carrier keeps the
/// strict guard there too), and the start may still rejoin.
#[cfg(feature = "bed-config-source")]
#[test]
fn s623_ra_f_an_unstamped_delete_holds_the_write_unresolved() {
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    unversioned_bucket(&mem, &reader.ctx);
    unstamped_delete(&mem, &reader.ctx, b"k1", 3);
    let carriers = || vec![meta(BUCKET, b"k1", 1, 100)];
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = released(&mem, first_pass());
    let r = replay(&first, &live(), carriers(), 10);
    assert_eq!(
        (r.held_unresolved, r.held, r.published, r.refused),
        (1, 0, 0, 0)
    );
    assert!(!first.left.fenced(), "the start may rejoin");
    assert_eq!(
        final_of(&first, &r),
        FinalCounts {
            late_published: 0,
            superseded: 0,
            dropped: 0,
            held_unresolved: 1,
        }
    );
    mem.fenced.store(false, std::sync::atomic::Ordering::SeqCst);
    for (rc, at) in [(second_pass(), 20), (later_start(), 30)] {
        let p = released(&mem, rc);
        let r = replay(&p, &live(), carriers(), at);
        assert_eq!((r.held_unresolved, r.published), (1, 0), "{at}");
        assert_eq!(
            ReplayPort::marker(&p, &reader).unwrap(),
            MarkerState::Absent,
            "kept, never withdrawn"
        );
    }
    assert_eq!(
        object_of(&mem, &reader, b"k1"),
        None,
        "never published over it"
    );
    assert!(withdrawn_records(&mem).is_empty());
}

/// S6.23 (XO design B) (e), a crash after the rejoin and before the second pass: the FINAL committed (the row unfenced),
/// then the process died. The next start is an ordinary start of an Active member (its FINAL written: no withdrawal, no
/// FINAL pending): it publishes the held carriers through G3 (the strict guard, M1), never withdraws them, and an
/// unorderable one (an older binary's DELETE) stays held there too.
#[cfg(feature = "bed-config-source")]
#[test]
fn s623_ra_e_a_crash_after_the_rejoin_is_completed_by_the_next_start() {
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    unversioned_bucket(&mem, &reader.ctx);
    let carriers = || {
        vec![
            meta(BUCKET, b"k1", 1, 100),
            meta(BUCKET, b"k2", 2, 110),
            meta(BUCKET, b"k3", 3, 120),
        ]
    };
    unstamped_delete(&mem, &reader.ctx, b"k3", 2);
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = released(&mem, first_pass());
    let r = replay(&first, &live(), carriers(), 10);
    assert_eq!((r.held, r.held_unresolved), (2, 1));
    // the rejoin commits, then the crash: no second pass
    mem.fenced.store(false, std::sync::atomic::Ordering::SeqCst);
    let next = released(&mem, later_start());
    let r = replay(&next, &live(), carriers(), 20);
    assert_eq!(
        (
            r.published,
            r.held_unresolved,
            r.reconciled_superseded,
            r.withdrawn,
            r.refused
        ),
        (2, 1, 0, 0, 0)
    );
    assert_eq!(object_of(&mem, &reader, b"k1"), acked(1));
    assert_eq!(object_of(&mem, &reader, b"k2"), acked(2));
    assert_eq!(
        object_of(&mem, &reader, b"k3"),
        None,
        "never over the unorderable DELETE"
    );
    assert!(withdrawn_records(&mem).is_empty(), "nothing withdrawn");
}

/// S6.23 (XO design B, per-record holds; nv-stx5's floor condition): a held record keeps only its own carrier segment
/// off the replay floor; every other segment of the scan, a LATER one included, settles (and is reclaimed as usual):
/// the held record never pins the namespace's floor.
#[test]
fn s623_ra_a_held_record_never_pins_a_later_segment() {
    use crate::exec::bench_replay::floor_segments;
    let (held_meta, held_receipt) = meta(BUCKET, b"k1", 1, 100);
    let held = HeldRecords::default();
    held.note(&held_meta, &held_receipt);
    let (carriers, segments, chained) = held.take();
    let own = held_receipt.locator.segment_id;
    assert_eq!(carriers.into_iter().collect::<Vec<_>>(), vec![own]);
    assert!(segments.contains(&own) && !chained);
    let later = [0xEE; 16];
    let settle = floor_segments(&[own, later], &[own].into_iter().collect());
    assert_eq!(
        settle,
        vec![later],
        "the later segment settles; only the held one stays off"
    );
    assert!(
        !segments.contains(&later),
        "the sweep keeps only the held record's segments"
    );
}

/// S6.23 M6b-2 (the SEAM-05 owner's ALLOW; XO design B: the superseded withdrawal): one real `withdraw_given_up_only`
/// batch, the replay's reconcile over the
/// storage double, passes CP-019's fence exemption as CP-019 would buffer it (the double records the committed write
/// set with the batch's own marker; it models no outbox partition head). DENY on the same set: without its marker it is
/// an outbox-only batch, refused.
#[cfg(feature = "bed-config-source")]
#[test]
fn s623_m6b2_a_real_withdraw_only_batch_passes_the_fence_exemption() {
    use nv_stx_cp_019_tikv_metadata::fence_exemption::{FencedWrite, withdraw_only};
    let mem = Mem::default();
    let job = job_of(meta(BUCKET, b"k1", 1, 100));
    // the released start's reconcile (its FINAL not written yet: still fenced), as `MdReplay` runs it
    let released = Proc {
        lock: Some(nv_stx_errors::md::MD_INSTANCE_FENCED),
        withdraws: true,
        rc: first_pass(),
        ..Proc::new(&mem)
    };
    ReplayPort::withdraw_superseded(&released, &job).unwrap();
    let set = mem.last_writes.lock().unwrap().clone();
    let ns = live().scope;
    let check = |set: &[crate::exec::audit_sealer::run_tests::BufferedWrite]| {
        withdraw_only(
            set.iter().map(|(k, v, a)| FencedWrite {
                key: k,
                put: v.as_deref(),
                absent: *a,
            }),
            (*ns.tenant.as_bytes(), *ns.namespace.as_bytes()),
        )
    };
    assert_eq!(
        set.len(),
        2,
        "its marker and its io.object.withdrawn record: {set:?}"
    );
    assert_eq!(check(&set), Ok(1));
    let marker_key = set.last().unwrap().0.clone();
    let outbox_only: Vec<_> = set.into_iter().filter(|w| w.0 != marker_key).collect();
    assert_eq!(
        check(&outbox_only),
        Err("no Abandoned marker (an outbox-only batch)")
    );
}

/// S6.23 M6a review HIGH-2 (b), the live pipeline of a released process (cut off past its release, then healed): its
/// queued one-sync publication of k1, started after the release, is refused by CP-019's membership fence (as the double
/// answers it): the settle never retries it (it would never succeed) and never withdraws it, nothing is written, the
/// answer stays `Ok` (the client has it) and the namespace stays off the replay floor (the record kept for M6b); BUCKET
/// is not held once the place is released (the fence keeps k1 unpublished, and Y goes on as the release allowed).
#[test]
fn s623_m6a_a_released_processes_live_publication_is_refused_and_kept() {
    let mem = Mem::default();
    let scope = live().scope;
    let map = Arc::new(MapPort::with(|_| {}));
    let ack = object_meta_gate(None, true).expect("one-sync");
    let w = Arc::new(NodeWindows::new(
        NodeId::from_bytes(X).unwrap(),
        Arc::clone(&map) as _,
    ));
    w.ready();
    ack.set_window(Arc::clone(&w));
    let ticket = ack.admit(tid(BUCKET), b"k1").unwrap();
    assert!(w.ensure_listed(&scope, tid(BUCKET), &*ack));
    let job = job_of(meta(BUCKET, b"k1", 1, 100));
    let released = Proc {
        lock: Some(nv_stx_errors::md::MD_INSTANCE_FENCED),
        ..Proc::new(&mem)
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let t = Instant::now();
    publish_answered(&released, rt.handle(), &job, &ack).expect("Ok: the client has its answer");
    assert!(t.elapsed() < Duration::from_secs(5), "never retried");
    ack.finish(&ticket);
    assert_eq!(ack.answered_publications_lock_refused(), 1);
    assert_eq!(read_back(&mem, &job, b"k1"), None, "nothing written");
    assert!(ack.floor_holds(scope.tenant.as_bytes(), scope.namespace.as_bytes()));
    w.tick(&*ack, Instant::now() + Duration::from_secs(3600));
    assert_eq!(
        map.row(&scope).unwrap().0.buckets.len(),
        0,
        "BUCKET not held"
    );
    assert!(y_passes(&map, &scope));
}

/// S6.23 M1 (universal participation), 1 -> 2: node X runs on a ONE-holder bed config (it is the whole cluster) and acks
/// a one-sync PUT of k1; node Y then starts on a two-holder config over the same store and rows. DENY (stale): while
/// X's publication is pending, Y's barrier for BUCKET refuses (a read waits, then 503s), because X listed BUCKET before
/// its stamp even alone. ALLOW: once X publishes and rewrites its row, Y passes and k1 reads back. Red with the
/// single-node exemption (`starts_window(.., 1)` false: X keeps no window, its row never lists BUCKET, and Y passes
/// over the unpublished k1, a stale read).
#[test]
fn s623_m1_one_to_two_a_lone_nodes_acked_write_holds_the_newcomers_reads_until_published() {
    let mem = Mem::default();
    let scope = live().scope;
    let map = Arc::new(MapPort::with(|_| {}));
    // X's start on a one-holder bed: the window starts whatever the count
    let ack = object_meta_gate(None, true).expect("one-sync");
    assert!(crate::exec::bench_ack::starts_window(&ack, 1));
    let w = Arc::new(NodeWindows::new(
        NodeId::from_bytes(X).unwrap(),
        Arc::clone(&map) as _,
    ));
    w.ready();
    ack.set_window(Arc::clone(&w));
    // the one-sync PUT of k1: its place, BUCKET listed before its stamp, then answered with its publication pending
    let ticket = ack.admit(tid(BUCKET), b"k1").expect("a one-sync place");
    assert!(w.ensure_listed(&scope, tid(BUCKET), &*ack));
    let job = job_of(meta(BUCKET, b"k1", 1, 100));
    assert_eq!(
        read_back(&mem, &job, b"k1"),
        None,
        "harness: not published yet"
    );
    // Y starts (two holders) and reads k1: DENY, held by X's row, never served stale
    assert!(
        !y_passes(&map, &scope),
        "Y must not serve BUCKET over X's acked write"
    );
    // X publishes; its place is released and the row's next rewrite drops BUCKET
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    publish_answered(&Proc::new(&mem), rt.handle(), &job, &ack).expect("published");
    ack.finish(&ticket);
    w.tick(&*ack, Instant::now() + Duration::from_secs(3600));
    // ALLOW: Y serves it
    assert!(y_passes(&map, &scope));
    assert_eq!(
        read_back(&mem, &job, b"k1"),
        Some((gen_id(1), commit_of(1))),
        "the acked k1 reads back on Y"
    );
}

/// Harness: BUCKET's record (unversioned, Active), as CreateBucket writes it; the key DELETE refuses without it.
fn unversioned_bucket(mem: &Mem, ctx: &RequestContext) {
    use nv_stx_metadata::authority::{
        BucketRecordKey, GuardedTxn, MarkerPut, MetadataAuthority, TxnOptions, commit_placed,
    };
    use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState, Versioning};
    use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
    use nv_stx_types::Cbe;
    let bucket: BucketId = tid(BUCKET);
    let sc = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    block_on(async {
        let mut t = mem
            .begin(&sc, TxnOptions::publication(sc.deadline()))
            .await
            .unwrap();
        t.put(
            &BucketRecordKey { bucket },
            &BucketRecord {
                bucket_id: bucket.as_bytes().to_vec(),
                name: b"photos".to_vec(),
                owner_principal: vec![0x50; 16],
                created_at_ns: 1,
                versioning: Versioning::Unversioned as i32,
                encryption_profile: super::bucket_ctx(BUCKET).encryption.id.as_bytes().to_vec(),
                pipeline_generation: 1,
                bucket_policy_generation: 1,
                state: BucketState::Active as i32,
                context: super::bucket_ctx(BUCKET).to_cbe_vec(),
                provider_attachment: Vec::new(),
                folders_ever: false,
                require_whole_sha256: false,
            },
        )
        .unwrap();
        commit_placed(
            t,
            MarkerPut::standalone,
            PublicationMarker {
                commit_id: vec![0x67; 16],
                outcome: MarkerOutcome::Committed as i32,
                bucket_id: bucket.as_bytes().to_vec(),
                key: Vec::new(),
                generation: vec![0x67; 16],
                expires_after_ns: 0,
            },
        )
        .await
        .unwrap();
    });
}

/// X's own DELETE of `key` (the writer lock's holder, on X), through the product arms' commits over the shared store,
/// each with the withdraw list both arms read (`serve::withdraw_list` over the process's registry): the key DELETE
/// (`serve::delete_commit`) of the current version `head`, or with no head the blind DELETE's withdrawal
/// (`serve::withdraw_commit`; nothing listed, no transaction, as `withdraw_only`). On success the list is forgotten, as
/// both arms do. Answers how many commits the DELETE listed.
fn x_deletes(
    mem: &Mem,
    given_up: &GivenUp,
    ctx: &RequestContext,
    key: &[u8],
    head: Option<InternalGenerationId>,
) -> usize {
    use crate::exec::audit_sealer::AuditSealer;
    use crate::exec::reclaim::Reclaimer;
    use crate::exec::serve::{delete_commit, withdraw_commit, withdraw_list};
    use nv_stx_object_io::pipeline::delete::{DeleteRequest, WithdrawRequest, WithdrawalIds};
    let bucket: BucketId = tid(BUCKET);
    let key = ObjectKey::from_wire_bytes(key).unwrap();
    let withdraw = withdraw_list(given_up, bucket, &key);
    let ids: Vec<WithdrawalIds> = (0..withdraw.len())
        .map(|i| {
            let n = 0x80 + u8::try_from(i).unwrap() * 2;
            WithdrawalIds {
                audit_event_id: tid(n),
                outbox_event_id: tid(n + 1),
                wake: None,
            }
        })
        .collect();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    // the records' time (an all-zero time is refused)
    let now_ns = 1_762_000_000_000_000_000;
    match head {
        Some(generation) => {
            let reclaim = Reclaimer::new(Duration::from_secs(60), crate::stamp::tests::ANY);
            delete_commit(
                mem,
                rt.handle(),
                None,
                &reclaim,
                &sealer,
                [0x5A; 16],
                &DeleteRequest {
                    bypass_governance: false,
                    ctx,
                    bucket,
                    key: &key,
                    generation,
                    commit_id: tid(0x65),
                    handoff_event_id: tid(0x66),
                    removed_event_id: None,
                    now_ns,
                    withdraw: &withdraw,
                    withdraw_ids: &ids,
                    withdraw_chunks: &[],
                    versioning: None,
                    marker_generation: None,
                    metered: false,
                    metering_event_id: None,
                },
            )
            .expect("the key DELETE commits");
        }
        None if withdraw.is_empty() => {}
        None => {
            withdraw_commit(
                mem,
                rt.handle(),
                &sealer,
                &WithdrawRequest {
                    ctx,
                    bucket,
                    key: &key,
                    withdraw: &withdraw,
                    withdraw_ids: &ids,
                    withdraw_chunks: &[],
                    now_ns,
                },
            )
            .expect("the blind DELETE's withdrawal commits");
        }
    }
    given_up.withdrawn(bucket, &key, &withdraw);
    withdraw.len()
}

/// S6.23 DENY (review M4, the resurrection window): an acknowledged DELETE on the node that keeps a refused write is
/// never undone by a later start. X answered k1 (W, order 100) and crashed; its restart's replay meets a writer lock on
/// k1, so W is kept for a later start. The lock's holder then DELETEs k1 on X, and the DELETE is answered. Twice: k1 has
/// no current version (the blind DELETE), and k1 has an older one (Y's, order 50: the key DELETE removes it). Before
/// this slice nothing was withdrawn, and the next start, with the lock released, published W over the DELETE (no head:
/// `HeadOlderThan` lets it through) and k1 came back (the blind variant runs first: in this double a publication after a
/// same-key key DELETE answers `IO_PUBLISH_CONFLICT`, which the replay waits out for its conflict budget instead). Now
/// the DELETE withdraws W in its own transaction (its `Abandoned` marker): the next start reads that marker and never
/// publishes W, and k1 stays deleted. A DeleteBucket of BUCKET was refused while W was kept, and passes once the DELETE
/// withdrew it.
#[test]
fn s623_m4_an_own_delete_after_a_kept_refused_write_stays_deleted_across_the_restart() {
    use crate::exec::serve::{kept_bucket_gate, kept_versioning_gate};
    for older in [false, true] {
        let mem = Mem::default();
        let scope = live().scope;
        let map = x_crashes_with_bucket_listed(scope);
        let reader = job_of(meta(BUCKET, b"k1", 1, 100));
        unversioned_bucket(&mem, &reader.ctx);
        let head = older.then(|| {
            // Y's older k1 (order 50), current before X's crash
            ReplayPort::publish(&Proc::new(&mem), &job_of(meta(BUCKET, b"k1", 9, 50))).unwrap();
            assert_eq!(
                read_back(&mem, &reader, b"k1"),
                Some((gen_id(9), commit_of(9)))
            );
            InternalGenerationId::from_bytes(gen_id(9)).unwrap()
        });
        // X restarts under a writer lock on k1: W is kept for a later start
        let locked = Proc {
            lock: Some(lk::LK_LOCK_HELD),
            ..Proc::new(&mem)
        };
        let r = replay(&locked, &live(), vec![meta(BUCKET, b"k1", 1, 100)], 10);
        assert_eq!((r.published, r.refused), (0, 1), "older {older}");
        let held = start_window(&map, &locked, scope);
        // (checked last, after the restart's outcome) a DeleteBucket of BUCKET now
        let delete_bucket = kept_bucket_gate(&locked.given_up, tid(BUCKET));
        // S6.25 slice 1 (review M1) DENY: a PutBucketVersioning while W is kept is refused uncommitted (retryable), so
        // no later PUT can be published past W under versioning and W's replay never calls it Superseded
        let e = kept_versioning_gate(&locked.given_up, tid(BUCKET)).unwrap_err();
        assert_eq!(e.code(), nv_stx_errors::md::MD_CONFLICT, "older {older}");
        assert_eq!(e.effect(), nv_stx_errors::Effect::None, "older {older}");
        // the lock holder's DELETE of k1 on X, answered
        let listed = x_deletes(&mem, &locked.given_up, &reader.ctx, b"k1", head);
        assert_eq!(read_back(&mem, &reader, b"k1"), None, "older {older}");
        drop(held);
        // X crashes; the lock is released; the restart replays W's carrier
        let x3 = Proc::new(&mem);
        let r = replay(&x3, &live(), vec![meta(BUCKET, b"k1", 1, 100)], 20);
        assert_eq!(
            read_back(&mem, &reader, b"k1"),
            None,
            "older {older}: the acknowledged DELETE was undone: the kept write came back (replay {r:?})"
        );
        assert_eq!((r.published, r.withdrawn), (0, 1), "older {older}");
        assert!(
            mem.rows_of::<ObjectVersion>()
                .iter()
                .all(|v| v.generation != gen_id(1).to_vec()),
            "older {older}: no version of W"
        );
        assert_eq!(listed, 1, "older {older}: the DELETE listed W");
        assert!(
            locked
                .given_up
                .of(tid(BUCKET), &ObjectKey::from_wire_bytes(b"k1").unwrap())
                .is_empty()
        );
        assert_eq!(
            delete_bucket.unwrap_err().code(),
            nv_stx_errors::md::MD_BUCKET_NOT_EMPTY,
            "older {older}: a DeleteBucket while W was kept would have dropped it"
        );
        assert!(kept_bucket_gate(&locked.given_up, tid(BUCKET)).is_ok());
        // S6.25 slice 1 ALLOW: nothing kept any more, so the versioning change may commit
        assert!(kept_versioning_gate(&locked.given_up, tid(BUCKET)).is_ok());
    }
}

/// S6.23 DENY (review M4), the live arm: a writer lock refuses k1's live publication after its answer
/// (`publish_answered`), so the write is kept for the next start; the lock holder's blind DELETE of k1 on the same node
/// withdraws it (the refusal was noted before the place was released), and the restart, the lock released, never
/// publishes it: k1 stays deleted.
#[test]
fn s623_m4_an_own_delete_withdraws_a_live_lock_refusal() {
    let mem = Mem::default();
    let given_up = Arc::new(GivenUp::default());
    let ack = object_meta_gate(None, true).expect("one-sync");
    ack.set_given_up(Arc::clone(&given_up));
    let ticket = ack.admit(tid(BUCKET), b"k1").unwrap();
    let job = job_of(meta(BUCKET, b"k1", 1, 100));
    let locked = Proc {
        lock: Some(lk::LK_LOCK_HELD),
        ..Proc::new(&mem)
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    publish_answered(&locked, rt.handle(), &job, &ack).expect("Ok: the client has its answer");
    ack.finish(&ticket);
    assert_eq!(ack.answered_publications_lock_refused(), 1);
    assert_eq!(read_back(&mem, &job, b"k1"), None, "nothing written");
    let listed = x_deletes(&mem, &given_up, &job.ctx, b"k1", None);
    // X crashes; the lock is released; the restart replays k1's carrier (its namespace kept off the floor)
    let x2 = Proc::new(&mem);
    let r = replay(&x2, &live(), vec![meta(BUCKET, b"k1", 1, 100)], 20);
    assert_eq!(
        read_back(&mem, &job, b"k1"),
        None,
        "the acknowledged DELETE was undone (replay {r:?})"
    );
    assert_eq!((listed, r.published, r.withdrawn), (1, 0, 1));
}

/// S6.23 ALLOW (review M4): a kept write that no DELETE of its key withdrew is still published at the next start. X's
/// restart keeps k1 (a writer lock); X's own DELETE of ANOTHER key (k2, with a current version) commits and withdraws
/// nothing of k1; the lock released, the next start publishes k1 under its own generation and commit, it reads back,
/// and k2 stays deleted. A DeleteBucket of another bucket is not refused for BUCKET's kept write.
#[test]
fn s623_m4_a_kept_write_no_delete_withdrew_is_published_at_the_next_start() {
    use crate::exec::serve::kept_bucket_gate;
    let mem = Mem::default();
    let scope = live().scope;
    let map = x_crashes_with_bucket_listed(scope);
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    unversioned_bucket(&mem, &reader.ctx);
    ReplayPort::publish(&Proc::new(&mem), &job_of(meta(BUCKET, b"k2", 9, 50))).unwrap();
    let locked = Proc {
        lock: Some(lk::LK_LOCK_HELD),
        ..Proc::new(&mem)
    };
    let r = replay(&locked, &live(), vec![meta(BUCKET, b"k1", 1, 100)], 10);
    assert_eq!((r.published, r.refused), (0, 1));
    let k1 = ObjectKey::from_wire_bytes(b"k1").unwrap();
    let w = (
        CommitId::from_bytes(commit_of(1)).unwrap(),
        InternalGenerationId::from_bytes(gen_id(1)).unwrap(),
    );
    assert_eq!(locked.given_up.of(tid(BUCKET), &k1), vec![w]);
    assert!(kept_bucket_gate(&locked.given_up, tid(0x77)).is_ok());
    let held = start_window(&map, &locked, scope);
    // X's own DELETE of k2
    let k2_reader = job_of(meta(BUCKET, b"k2", 9, 50));
    let listed = x_deletes(
        &mem,
        &locked.given_up,
        &k2_reader.ctx,
        b"k2",
        Some(InternalGenerationId::from_bytes(gen_id(9)).unwrap()),
    );
    assert_eq!(listed, 0, "k1's write is not k2's DELETE's");
    assert_eq!(read_back(&mem, &k2_reader, b"k2"), None);
    assert_eq!(locked.given_up.of(tid(BUCKET), &k1), vec![w], "still kept");
    drop(held);
    // the lock released: the next start publishes k1
    let x3 = Proc::new(&mem);
    let r = replay(&x3, &live(), vec![meta(BUCKET, b"k1", 1, 100)], 20);
    assert_eq!((r.published, r.withdrawn), (1, 0));
    assert_eq!(
        read_back(&mem, &reader, b"k1"),
        Some((gen_id(1), commit_of(1)))
    );
    assert_eq!(read_back(&mem, &k2_reader, b"k2"), None);
}

/// S6.23 (L1 of the SEAM-03 owner's yes): object-io's `tso_order_ns`, which orders a DELETE's stamp in G3, is exactly
/// storage's `route_put::tso_ns`, which stamps every answered PUT: physical ms x 10^6 plus the logical count, on TSOs
/// with a logical part and without, and at the edges.
#[test]
fn s623_ra_tso_order_ns_is_the_commit_stamp_mapping() {
    use nv_stx_object_io::pipeline::publication::tso_order_ns;
    for ts in [
        0u64,
        1,
        (1 << 18) - 1,
        1 << 18,
        (1_763_000_000_000 << 18) + 7,
        (1_763_000_000_123 << 18) + ((1 << 18) - 1),
        u64::MAX,
    ] {
        assert_eq!(
            tso_order_ns(ts),
            crate::exec::route_put::tso_ns(ts),
            "ts {ts}"
        );
    }
}

/// S6.23 (the md.cleared_at gate): what CP-019's `md_capability_gate` reads for X and Y, both Active at the
/// ClusterMembership revision `revision`: each member's (current lease, NodeMdCapabilities row). X's row lists
/// `md.cleared_at` since `x_since`; Y's as `y` says: its lease generation and capability row (`None`: Y runs a binary from
/// before the record and writes none), decided by the pure gate (`capability_gate_of`) for `own`'s carriers.
fn gate_over(
    revision: u64,
    x_since: u64,
    y: (
        u64,
        Option<nv_stx_metadata::records::node_md_capabilities::NodeMdCapabilities>,
    ),
    own: Option<&[u8; 16]>,
) -> nv_stx_metadata::records::node_md_capabilities::CapabilityGate {
    use nv_stx_metadata::records::binding_settings::CLEARED_AT_CAP;
    use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};
    use nv_stx_metadata::records::node_md_capabilities::{capability_gate_of, row_for};
    let member = |n: [u8; 16], generation: u64| Member {
        node: n.to_vec(),
        state: MemberState::Active as i32,
        instance_generation: generation,
        protocol: 1,
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
        fenced_at_generation: 0,
    };
    let record = ClusterMembership {
        cluster_epoch: 2,
        protocol_floor: 1,
        created_on_empty: false,
        members: vec![member(X, 1), member(Y, y.0)],
    };
    let x_lease = lease_of(X, 1);
    let x_row = row_for(&x_lease, &[CLEARED_AT_CAP], x_since, None, None).unwrap();
    let rows = vec![(Some(x_lease), Some(x_row)), (Some(lease_of(Y, y.0)), y.1)];
    capability_gate_of(Some((&record, revision)), &rows, CLEARED_AT_CAP, own)
}

/// Node `n`'s MemberLease row at `generation` (instance byte = generation).
fn lease_of(n: [u8; 16], generation: u64) -> nv_stx_metadata::records::member_lease::MemberLease {
    nv_stx_metadata::records::member_lease::MemberLease {
        node: n.to_vec(),
        instance: vec![u8::try_from(generation).unwrap(); 16],
        generation,
        renew_seq: 0,
        ttl_ms: 20_000,
        renew_ms: 5_000,
        ..Default::default()
    }
}

/// Y's capability row at generation 1, written by an acquire with no prior row: `md.cleared_at` since `since`.
fn y_row(since: u64) -> Option<nv_stx_metadata::records::node_md_capabilities::NodeMdCapabilities> {
    use nv_stx_metadata::records::binding_settings::CLEARED_AT_CAP;
    use nv_stx_metadata::records::node_md_capabilities::row_for;
    Some(row_for(&lease_of(Y, 1), &[CLEARED_AT_CAP], since, None, None).unwrap())
}

/// The stamp a DELETE on X decides over `gate` ([`crate::exec::cleared_at_gate::StampGate::order_stamp`], the one
/// stamp-or-not function `serve` calls), on a fresh process cache.
fn stamp_over(
    gate: nv_stx_metadata::records::node_md_capabilities::CapabilityGate,
) -> nv_stx_object_io::pipeline::delete::OrderStamp {
    use crate::exec::cleared_at_gate::{GateKey, StampGate};
    StampGate::default()
        .order_stamp(
            GateKey {
                lease_generation: 1,
                membership_revision: gate.membership_revision,
            },
            Instant::now(),
            Duration::from_secs(5),
            || Ok(gate),
        )
        .unwrap()
}

/// X's DELETEs under `stamp`, the store's transactions at PD TSO `ts`: the key DELETE of k1's current version (Y's
/// older g9, published first) through the product arm (`serve::delete_commit_ordered`), and the blind DELETE of k2, a key
/// that never existed (`serve`'s `withdraw_only`: nothing given up, so only object-io's `stamp_cleared`, through
/// `serve`'s one retry-or-refuse function [`crate::exec::cleared_at_gate::clear_ordered`], `fresh` its re-read).
/// Answers whether the blind DELETE wrote a stamp, or its refusal.
fn x_deletes_k1_and_k2(
    mem: &Mem,
    ctx: &RequestContext,
    stamp: nv_stx_object_io::pipeline::delete::OrderStamp,
    fresh: impl FnOnce() -> Result<nv_stx_object_io::pipeline::delete::OrderStamp, NvStxError>,
    ts: u64,
) -> Result<bool, NvStxError> {
    use crate::exec::audit_sealer::AuditSealer;
    use crate::exec::reclaim::Reclaimer;
    use crate::exec::serve::delete_commit_ordered;
    use nv_stx_object_io::pipeline::delete::{ClearRequest, DeleteRequest, stamp_cleared};
    ReplayPort::publish(&Proc::new(mem), &job_of(meta(BUCKET, b"k1", 9, 50))).unwrap();
    mem.start_ts.store(ts, std::sync::atomic::Ordering::SeqCst);
    let bucket: BucketId = tid(BUCKET);
    let k1 = ObjectKey::from_wire_bytes(b"k1").unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    let reclaim = Reclaimer::new(Duration::from_secs(60), crate::stamp::tests::ANY);
    delete_commit_ordered(
        mem,
        rt.handle(),
        None,
        &reclaim,
        &sealer,
        X,
        &DeleteRequest {
            bypass_governance: false,
            ctx,
            bucket,
            key: &k1,
            generation: InternalGenerationId::from_bytes(gen_id(9)).unwrap(),
            commit_id: tid(0x65),
            handoff_event_id: tid(0x66),
            removed_event_id: None,
            now_ns: 1_762_000_000_000_000_000,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            versioning: None,
            marker_generation: None,
            metered: false,
            metering_event_id: None,
        },
        stamp,
        None,
    )
    .expect("the key DELETE commits");
    let k2 = ObjectKey::from_wire_bytes(b"k2").unwrap();
    let mut attempt = 0u8;
    let wrote = crate::exec::cleared_at_gate::clear_ordered(
        || Ok(stamp),
        fresh,
        |stamp| {
            attempt += 1;
            block_on(stamp_cleared(
                mem,
                &ClearRequest {
                    ctx,
                    bucket,
                    key: &k2,
                    commit_id: tid(0x78 + attempt),
                    marker_generation: tid(0x7a + attempt),
                    stamp,
                },
            ))
        },
    );
    mem.start_ts.store(0, std::sync::atomic::Ordering::SeqCst);
    wrote
}

/// The head of `key` as the store holds it.
fn head_of(mem: &Mem, ctx: &RequestContext, key: &[u8]) -> Option<ObjectHead> {
    let sc = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    mem.get::<ObjectHead>(
        &sc,
        &ObjectHeadKey {
            bucket: tid(BUCKET),
            key: ObjectKey::from_wire_bytes(key).unwrap(),
        },
    )
}

/// How a binary from before `md.cleared_at` reads `key`'s head as CP-019 stores it (the value header's required caps
/// from the record, SEAM-03 INV-MD-39): decoded with its known caps (md.binding-settings, md.lineage).
fn old_binary_reads(ctx: &RequestContext, key: &[u8], head: &ObjectHead) -> Result<(), NvStxError> {
    use nv_stx_metadata::authority::Record;
    use nv_stx_metadata::records::binding_settings::{BINDING_SETTINGS_CAP, LINEAGE_CAP};
    use nv_stx_metadata::value::{ValueHeader, ValueProtection, decode_value, encode_value};
    let sc = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let k = nv_stx_metadata::authority::RecordKey::encode(
        &ObjectHeadKey {
            bucket: tid(BUCKET),
            key: ObjectKey::from_wire_bytes(key).unwrap(),
        },
        &sc,
    )
    .unwrap();
    let (kh, _) = nv_stx_metadata::families::validate_key(&k).unwrap();
    let header = ValueHeader {
        domain: kh.domain,
        family: kh.record_family,
        protection: ValueProtection::None,
        schema_id: <ObjectHead as Record>::SCHEMA_ID,
        schema_version: <ObjectHead as Record>::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: kh.tenant.unwrap(),
        owner_namespace: kh.namespace.unwrap(),
        record_revision: 1,
        required_caps: Record::required_caps(head),
        ext: Vec::new(),
    };
    let mut body = Vec::new();
    head.encode_body(&mut body).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    decode_value(&kh, &bytes, &[BINDING_SETTINGS_CAP, LINEAGE_CAP])
        .map(|_| ())
        .map_err(NvStxError::from)
}

/// S6.23 (the md.cleared_at gate) (m1), a MIXED cluster: Y runs a binary that writes no NodeMdCapabilities row, so the
/// gate is closed and X's DELETEs write NO order stamp: k1's key DELETE leaves its head emptied with `cleared_at_tso` 0
/// and no required capability, and k2's blind DELETE writes nothing. An older binary's read of every head of the bucket
/// (its LIST) succeeds, and k1 reads 404. (m2) ALLOW, every member advertising md.cleared_at: the same DELETEs stamp:
/// k1's emptied head carries the transaction's TSO and requires md.cleared_at (an older binary answers
/// `MD_UNKNOWN_REQUIRED_CAPABILITY`: the rolling-upgrade MINOR), and k2's absent head is written emptied and stamped.
#[test]
fn s623_m1_m2_a_mixed_cluster_writes_no_stamp_and_an_all_capable_one_stamps() {
    use nv_stx_metadata::authority::Record;
    use nv_stx_metadata::records::binding_settings::CLEARED_AT_CAP;
    use nv_stx_object_io::pipeline::delete::OrderStamp;
    let ts = (1_763_000_000_000u64 << 18) | 5;
    for all_capable in [false, true] {
        let mem = Mem::default();
        let reader = job_of(meta(BUCKET, b"k1", 1, 100));
        unversioned_bucket(&mem, &reader.ctx);
        mem.membership_revision
            .store(4, std::sync::atomic::Ordering::SeqCst);
        let y = if all_capable { y_row(1 << 18) } else { None };
        let gate = gate_over(4, 1 << 18, (1, y), None);
        assert_eq!(gate.all_capable, all_capable);
        let stamp = stamp_over(gate);
        assert_eq!(
            stamp,
            if all_capable {
                OrderStamp::Gated {
                    membership_revision: 4,
                }
            } else {
                // S6.23 (b2): a closed gate's decision carries the mark window (the 5 s renewal interval)
                OrderStamp::Closed {
                    mark_window_ms: 5_000,
                }
            }
        );
        let wrote = x_deletes_k1_and_k2(
            &mem,
            &reader.ctx,
            stamp,
            || panic!("no re-read at an unchanged membership revision"),
            ts,
        )
        .unwrap();
        assert_eq!(read_back(&mem, &reader, b"k1"), None, "k1 deleted");
        let k1 = head_of(&mem, &reader.ctx, b"k1").unwrap();
        assert!(k1.current.is_empty());
        if all_capable {
            assert!(wrote, "the blind DELETE stamped");
            assert_eq!(k1.cleared_at_tso, ts);
            assert_eq!(Record::required_caps(&k1), vec![CLEARED_AT_CAP]);
            let k2 = head_of(&mem, &reader.ctx, b"k2").unwrap();
            assert_eq!((k2.current.is_empty(), k2.cleared_at_tso), (true, ts));
            assert_eq!(
                old_binary_reads(&reader.ctx, b"k1", &k1)
                    .unwrap_err()
                    .code(),
                nv_stx_errors::md::MD_UNKNOWN_REQUIRED_CAPABILITY
            );
            assert_eq!(mark_of(&mem, &reader.ctx), None, "stamped: no mark");
        } else {
            assert!(!wrote, "DENY: no stamp in a mixed cluster");
            assert_eq!(k1.cleared_at_tso, 0, "DENY: no stamp in a mixed cluster");
            assert!(Record::required_caps(&k1).is_empty());
            assert_eq!(head_of(&mem, &reader.ctx, b"k2"), None, "nothing written");
            // S6.23 (b2): the unstamped DELETEs marked the bucket instead (no record an older binary reads)
            assert_eq!(mark_of(&mem, &reader.ctx), Some(ts));
            // the older binary's LIST of the bucket: every head decodes
            let heads = mem.rows_of::<ObjectHead>();
            assert!(!heads.is_empty());
            for h in &heads {
                old_binary_reads(&reader.ctx, b"k1", h).unwrap();
            }
        }
    }
}

/// The S3 rendering of a DELETE refusal, as the lb renders the code storage carried (SEAM-20 `to_s3`).
fn s3_of(e: &NvStxError) -> (&'static str, u16) {
    let m = nv_stx_errors::map::s3::to_s3(e, nv_stx_errors::map::s3::S3Resource::Object);
    (m.code, m.http)
}

/// S6.23 (the SEAM-03 owner's C1; review HIGH-1, nv-stx5's ruling "a join between gate and stamp aborts"): the stamping
/// transaction re-reads the ClusterMembership revision. X read the gate open at revision 4; a join commits (revision 5)
/// before X's DELETEs. k1's key DELETE (it removes a version) still commits with its emptied head UNSTAMPED
/// (`cleared_at_tso` 0, no required capability), which a late publication holds on (`held_unresolved`). k2's blind DELETE
/// of an absent key never answers success unstamped while the gate was open: (a) the fresh re-read finds the gate open
/// at 5 and the retry writes the stamp; (b) the fresh re-read finds it CLOSED (the joiner advertises nothing), the only
/// case that may skip the stamp; (c) DENY: the membership moves again under the retry: refused `MD_AUTHORITY_UNAVAILABLE`
/// (S3 503 ServiceUnavailable), nothing written; (d) DENY: the re-read fails: the same retryable refusal, never the 204.
#[test]
fn s623_c1_a_join_between_the_gate_read_and_the_stamp_rereads_the_gate_or_refuses() {
    use nv_stx_metadata::authority::Record;
    use nv_stx_object_io::pipeline::delete::OrderStamp;
    use std::sync::atomic::Ordering::SeqCst;
    let ts = (1_763_000_000_000u64 << 18) | 5;
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    let stamp = stamp_over(gate_over(4, 1 << 18, (1, y_row(1 << 18)), None));
    assert_eq!(
        stamp,
        OrderStamp::Gated {
            membership_revision: 4
        }
    );
    // X's two DELETEs after the join committed (revision 5), with `fresh` the re-read
    let after_join = |fresh: &dyn Fn(&Mem) -> Result<OrderStamp, NvStxError>| {
        let mem = Mem::default();
        unversioned_bucket(&mem, &reader.ctx);
        mem.membership_revision.store(5, SeqCst);
        let wrote = x_deletes_k1_and_k2(&mem, &reader.ctx, stamp, || fresh(&mem), ts);
        // k1: the key DELETE removed its version, its emptied head unstamped (held_unresolved), as before
        let k1 = head_of(&mem, &reader.ctx, b"k1").unwrap();
        assert_eq!((k1.current.is_empty(), k1.cleared_at_tso), (true, 0));
        assert!(Record::required_caps(&k1).is_empty());
        assert_eq!(
            read_back(&mem, &reader, b"k1"),
            None,
            "the key DELETE itself committed"
        );
        let k2 = head_of(&mem, &reader.ctx, b"k2");
        (wrote, k2)
    };
    // (a) the fresh gate is open at the new revision: the retry stamps k2
    let (wrote, k2) =
        after_join(&|_| Ok(stamp_over(gate_over(5, 1 << 18, (1, y_row(1 << 18)), None))));
    assert!(wrote.unwrap(), "the retry under the fresh gate stamps");
    let k2 = k2.unwrap();
    assert_eq!((k2.current.is_empty(), k2.cleared_at_tso), (true, ts));
    // (b) the fresh gate reads closed: the unstamped clear is allowed, nothing written
    let (wrote, k2) = after_join(&|_| Ok(stamp_over(gate_over(5, 1 << 18, (1, None), None))));
    assert!(!wrote.unwrap(), "a gate read closed skips the stamp");
    assert_eq!(k2, None);
    // (c) DENY: the membership moves again between the re-read and the retry's transaction
    let (wrote, k2) = after_join(&|mem| {
        let fresh = stamp_over(gate_over(5, 1 << 18, (1, y_row(1 << 18)), None));
        mem.membership_revision.store(6, SeqCst);
        Ok(fresh)
    });
    let refused = wrote.unwrap_err();
    assert_eq!(refused.code(), nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE);
    assert_eq!(
        crate::exec::put::engine_status(&refused),
        nv_stx_rpc::status::RpcStatus::AuthorityUnavailable
    );
    assert_eq!(
        s3_of(&refused),
        ("ServiceUnavailable", 503),
        "DENY: never the 204"
    );
    assert_eq!(k2, None, "nothing written");
    // (d) DENY: the re-read fails
    let (wrote, k2) = after_join(&|_| {
        crate::exec::cleared_at_gate::StampGate::default().fresh_stamp(
            crate::exec::cleared_at_gate::GateKey::default(),
            Instant::now(),
            || Err(NvStxError::builder(nv_stx_errors::md::MD_QUORUM_UNAVAILABLE).build()),
        )
    });
    let refused = wrote.unwrap_err();
    assert_eq!(refused.code(), nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE);
    assert_eq!(s3_of(&refused), ("ServiceUnavailable", 503));
    assert_eq!(k2, None);
}

/// S6.23 review HIGH-1 (nv-stx5's required case): the gate revision moves between the gate read and the stamp on
/// EVERY attempt. Exactly one retry (two stamping transactions), then the retryable refusal `MD_AUTHORITY_UNAVAILABLE`
/// (RetryClass backoff, S3 503 ServiceUnavailable), and nothing is written or deleted: the key's emptied head keeps its
/// older stamp and revision.
#[test]
fn s623_high1_a_revision_moving_under_the_stamp_retries_once_then_refuses_503() {
    use crate::exec::cleared_at_gate::clear_ordered;
    use nv_stx_object_io::pipeline::delete::{ClearRequest, OrderStamp, stamp_cleared};
    use std::sync::atomic::Ordering::SeqCst;
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    let mem = Mem::default();
    unversioned_bucket(&mem, &reader.ctx);
    // an earlier stamped DELETE left k's head emptied at physical 2 ms
    stamped_delete(&mem, &reader.ctx, b"k", 2 << 18);
    let before = head_of(&mem, &reader.ctx, b"k").unwrap();
    assert_eq!(before.cleared_at_tso, 2 << 18);
    mem.start_ts.store(10 << 18, SeqCst);
    let k = ObjectKey::from_wire_bytes(b"k").unwrap();
    let revision = std::cell::Cell::new(4u64);
    let gated = |r: u64| OrderStamp::Gated {
        membership_revision: r,
    };
    let mut attempts = 0u8;
    let refused = clear_ordered(
        || Ok(gated(revision.get())),
        || Ok(gated(revision.get())),
        |stamp| {
            attempts += 1;
            // a membership change commits after each gate read
            revision.set(revision.get() + 1);
            mem.membership_revision.store(revision.get(), SeqCst);
            block_on(stamp_cleared(
                &mem,
                &ClearRequest {
                    ctx: &reader.ctx,
                    bucket: tid(BUCKET),
                    key: &k,
                    commit_id: tid(0xc0 + attempts),
                    marker_generation: tid(0xd0 + attempts),
                    stamp,
                },
            ))
        },
    )
    .unwrap_err();
    mem.start_ts.store(0, SeqCst);
    assert_eq!(attempts, 2, "one retry");
    assert_eq!(refused.code(), nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE);
    assert_eq!(refused.retry(), nv_stx_errors::RetryClass::Backoff);
    assert_eq!(
        crate::exec::put::engine_status(&refused),
        nv_stx_rpc::status::RpcStatus::AuthorityUnavailable
    );
    assert_eq!(
        s3_of(&refused),
        ("ServiceUnavailable", 503),
        "DENY: never the 204"
    );
    assert_eq!(
        head_of(&mem, &reader.ctx, b"k"),
        Some(before),
        "nothing written or deleted"
    );
}

/// S6.23 review HIGH-1 (a), a gate that could not be read on the DELETE of an absent key: refused retryable (S3 503
/// ServiceUnavailable), never the 204, and nothing written; the next DELETE reads the gate again (nothing cached).
/// ALLOW: once the read succeeds open, the same DELETE stamps.
#[test]
fn s623_high1_a_gate_read_failure_refuses_an_absent_key_delete_retryable() {
    use crate::exec::cleared_at_gate::{GateKey, StampGate, clear_ordered};
    use nv_stx_object_io::pipeline::delete::{ClearRequest, stamp_cleared};
    use std::sync::atomic::Ordering::SeqCst;
    let ts = (1_763_000_000_000u64 << 18) | 9;
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    let mem = Mem::default();
    unversioned_bucket(&mem, &reader.ctx);
    mem.membership_revision.store(4, SeqCst);
    mem.start_ts.store(ts, SeqCst);
    let gate = StampGate::default();
    let key = GateKey {
        lease_generation: 1,
        membership_revision: 4,
    };
    let k = ObjectKey::from_wire_bytes(b"absent").unwrap();
    let delete = |read: &dyn Fn() -> Result<
        nv_stx_metadata::records::node_md_capabilities::CapabilityGate,
        NvStxError,
    >| {
        clear_ordered(
            || gate.order_stamp(key, Instant::now(), Duration::from_secs(5), read),
            || gate.fresh_stamp(key, Instant::now(), read),
            |stamp| {
                block_on(stamp_cleared(
                    &mem,
                    &ClearRequest {
                        ctx: &reader.ctx,
                        bucket: tid(BUCKET),
                        key: &k,
                        commit_id: tid(0x91),
                        marker_generation: tid(0x92),
                        stamp,
                    },
                ))
            },
        )
    };
    let refused =
        delete(&|| Err(NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build()))
            .unwrap_err();
    assert_eq!(refused.code(), nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE);
    assert_eq!(
        crate::exec::put::engine_status(&refused),
        nv_stx_rpc::status::RpcStatus::AuthorityUnavailable
    );
    assert_eq!(
        s3_of(&refused),
        ("ServiceUnavailable", 503),
        "DENY: never the 204"
    );
    assert_eq!(
        head_of(&mem, &reader.ctx, b"absent"),
        None,
        "nothing written"
    );
    // ALLOW: the next DELETE reads the gate again and stamps
    let open = gate_over(4, 1 << 18, (1, y_row(1 << 18)), None);
    assert!(delete(&|| Ok(open)).unwrap());
    let h = head_of(&mem, &reader.ctx, b"absent").unwrap();
    assert_eq!((h.current.is_empty(), h.cleared_at_tso), (true, ts));
}

/// The released node X's first pass and second pass over `carriers` under the gate bound `absent_after_ns` (release at
/// order 9 ms): answers each pass's replay.
fn x_returns_under(
    mem: &Mem,
    absent_after_ns: i64,
    carriers: &dyn Fn() -> Vec<(ObjectMetaV1, DurabilityReceipt)>,
) -> (Replayed, FinalCounts, Replayed) {
    let rc = Reconcile {
        release_ns: 9_000_000,
        absent_after_ns,
        ..first_pass()
    };
    x_returns_with(mem, rc, carriers)
}

/// [`x_returns_under`] with the whole first-pass [`Reconcile`] given (S6.23 (b2): its late members and mark window).
fn x_returns_with(
    mem: &Mem,
    rc: Reconcile,
    carriers: &dyn Fn() -> Vec<(ObjectMetaV1, DurabilityReceipt)>,
) -> (Replayed, FinalCounts, Replayed) {
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = released(mem, rc.clone());
    let r1 = replay(&first, &live(), carriers(), 10);
    let counts = final_of(&first, &r1);
    mem.fenced.store(false, std::sync::atomic::Ordering::SeqCst);
    let second = released(
        mem,
        Reconcile {
            pending_final: false,
            ..rc
        },
    );
    let r2 = replay(&second, &live(), carriers(), 20);
    (r1, counts, r2)
}

/// S6.23 (the SEAM-03 owner's gate ruling (c)) (m3): a released node's answered PUT of a key with NO head publishes only
/// when its answer is later than all_capable_since plus the gate's cache bound (renew_ms). Every member capable since
/// TSO physical 1 ms (order 1_000_000), renew 5 ms: the bound is order 6_000_000. k1, answered AT the bound, may be the
/// write a not-yet-stamping DELETE removed: held, counted held_unresolved, never published, kept (no Abandoned
/// marker). k2, answered one ns later, publishes in the second pass and reads back with its own bytes. DENY: a closed
/// gate (Y without a row) holds both.
#[test]
fn s623_m3_an_absent_head_publishes_only_above_all_capable_since_plus_the_bound() {
    use crate::exec::bench_replay::absent_after_ns;
    let carriers = || {
        vec![
            meta(BUCKET, b"k1", 1, 6_000_000),
            meta(BUCKET, b"k2", 2, 6_000_001),
        ]
    };
    let open = gate_over(1, 1 << 18, (1, y_row(1 << 18)), Some(&X));
    assert_eq!((open.all_capable, open.since_tso), (true, 1 << 18));
    let bound = absent_after_ns(&open, 5);
    assert_eq!(bound, 6_000_000);
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    unversioned_bucket(&mem, &reader.ctx);
    let (r1, counts, r2) = x_returns_under(&mem, bound, &carriers);
    assert_eq!((r1.held, r1.held_unresolved), (1, 1));
    assert_eq!(
        counts,
        FinalCounts {
            late_published: 1,
            held_unresolved: 1,
            ..FinalCounts::default()
        }
    );
    assert_eq!((r2.published, r2.held_unresolved), (1, 1));
    assert_eq!(
        object_of(&mem, &reader, b"k1"),
        None,
        "k1 held at the bound"
    );
    assert_eq!(
        ReplayPort::marker(&released(&mem, later_start()), &reader).unwrap(),
        MarkerState::Absent,
        "k1 kept, never withdrawn"
    );
    assert_eq!(
        object_of(&mem, &reader, b"k2"),
        acked(2),
        "k2 above it publishes"
    );
    // DENY: a closed gate holds every absent-head carrier
    let closed = gate_over(1, 1 << 18, (1, None), Some(&X));
    assert_eq!(absent_after_ns(&closed, 5), i64::MAX);
    let mem = Mem::default();
    unversioned_bucket(&mem, &reader.ctx);
    let (r1, _, r2) = x_returns_under(&mem, absent_after_ns(&closed, 5), &carriers);
    assert_eq!((r1.held, r1.held_unresolved), (0, 2));
    assert_eq!((r2.published, r2.held_unresolved), (0, 2));
    assert_eq!(object_of(&mem, &reader, b"k2"), None);
}

/// S6.23 review HIGH-1 (b), the review's end-to-end scenario: X acks a PUT of a brand-new key k (order 7 ms, above the
/// absent-head bound of 6 ms, so a late publication over an ABSENT head would publish) and is released; the release
/// bumps the ClusterMembership revision (4 -> 5), and Y's cached gate still names 4. Y's blind DELETE of k meets the
/// moved revision in its stamping transaction, re-reads the gate and stamps (PD TSO physical 10 ms). X returns: its
/// late publication of k is superseded by the stamp, and k stays 404 through the second pass. POSITIVE CONTROL: with no
/// DELETE, the same carrier publishes (the bound alone would let it through: the unstamped 204 was the resurrection).
#[test]
fn s623_high1_a_delete_on_a_stale_cached_gate_after_the_release_keeps_the_key_deleted() {
    use crate::exec::bench_replay::absent_after_ns;
    use nv_stx_object_io::pipeline::delete::{ClearRequest, OrderStamp, stamp_cleared};
    use std::sync::atomic::Ordering::SeqCst;
    let carriers = || vec![meta(BUCKET, b"k", 1, 7_000_000)];
    let open = gate_over(4, 1 << 18, (1, y_row(1 << 18)), Some(&X));
    let bound = absent_after_ns(&open, 5);
    assert_eq!(bound, 6_000_000);
    let reader = job_of(meta(BUCKET, b"k", 1, 100));
    // POSITIVE CONTROL: no DELETE, k publishes above the bound
    let mem = Mem::default();
    unversioned_bucket(&mem, &reader.ctx);
    let (_, _, r2) = x_returns_under(&mem, bound, &carriers);
    assert_eq!(r2.published, 1);
    assert_eq!(object_of(&mem, &reader, b"k"), acked(1));
    // the scenario
    let mem = Mem::default();
    unversioned_bucket(&mem, &reader.ctx);
    let cached = stamp_over(gate_over(4, 1 << 18, (1, y_row(1 << 18)), None));
    assert_eq!(
        cached,
        OrderStamp::Gated {
            membership_revision: 4
        }
    );
    // X's release commits: revision 5; Y's DELETE of k at PD TSO physical 10 ms
    mem.membership_revision.store(5, SeqCst);
    mem.start_ts.store(10 << 18, SeqCst);
    let k = ObjectKey::from_wire_bytes(b"k").unwrap();
    let mut attempts = Vec::new();
    let wrote = crate::exec::cleared_at_gate::clear_ordered(
        || Ok(cached),
        || Ok(stamp_over(gate_over(5, 1 << 18, (1, y_row(1 << 18)), None))),
        |stamp| {
            attempts.push(stamp);
            block_on(stamp_cleared(
                &mem,
                &ClearRequest {
                    ctx: &reader.ctx,
                    bucket: tid(BUCKET),
                    key: &k,
                    commit_id: tid(0xa0 + u8::try_from(attempts.len()).unwrap()),
                    marker_generation: tid(0xb0 + u8::try_from(attempts.len()).unwrap()),
                    stamp,
                },
            ))
        },
    )
    .unwrap();
    assert!(wrote, "the DELETE answers its 204 only stamped");
    assert_eq!(
        attempts,
        vec![
            cached,
            OrderStamp::Gated {
                membership_revision: 5
            }
        ],
        "the stale revision aborted once, the fresh one stamped"
    );
    mem.start_ts.store(0, SeqCst);
    // X returns
    let (r1, counts, r2) = x_returns_under(&mem, bound, &carriers);
    assert_eq!((r1.reconciled_superseded, r1.held_unresolved), (1, 0));
    assert_eq!(
        counts,
        FinalCounts {
            superseded: 1,
            ..FinalCounts::default()
        }
    );
    assert_eq!((r2.published, r2.held_unresolved), (0, 0));
    assert_eq!(object_of(&mem, &reader, b"k"), None, "DENY: k stays 404");
}

/// S6.23 (the SEAM-03 owner's decision: NodeMdCapabilities field 6 `capable_since`) (a): X answered a brand-new key
/// (order 7 ms) and was released; while X is away, Y restarts on the same capable binary (a new lease generation, its
/// row rewritten by the acquire with `capable_since` KEPT from its row that was current for the pre-acquire lease). X
/// returns: the gate over the other members (Y) still dates from 1 ms, so the bound is 6 ms and X's brand-new key
/// publishes and reads back. (b) DENY: had Y been downgraded in between (its stored row stale for the pre-acquire
/// lease), its re-acquire resets `capable_since` to the acquire's TSO (8 ms): the bound passes X's answer and the key is
/// held (held_unresolved), never published over a DELETE an unstamping binary may have committed.
#[test]
fn s623_field6_a_restart_of_another_member_while_x_is_away_keeps_its_new_key_publishing() {
    use crate::exec::bench_replay::absent_after_ns;
    use nv_stx_metadata::records::binding_settings::CLEARED_AT_CAP;
    use nv_stx_metadata::records::node_md_capabilities::row_for;
    let carriers = || vec![meta(BUCKET, b"k1", 1, 7_000_000)];
    let y1 = lease_of(Y, 1);
    let y1_row = y_row(1 << 18).unwrap();
    let y2 = lease_of(Y, 2);
    let restart_tso = 8u64 << 18;
    for downgraded in [false, true] {
        // a downgraded binary's acquire wrote no row: the stored one stays at generation 0, stale for lease 1
        let stored = if downgraded {
            row_for(&lease_of(Y, 3), &[CLEARED_AT_CAP], 1 << 18, None, None).unwrap()
        } else {
            y1_row.clone()
        };
        let y2_row = row_for(
            &y2,
            &[CLEARED_AT_CAP],
            restart_tso,
            Some(&y1),
            Some(&stored),
        )
        .unwrap();
        assert_eq!(
            y2_row.capable_since,
            if downgraded { restart_tso } else { 1 << 18 },
            "downgraded {downgraded}"
        );
        let gate = gate_over(2, 1 << 18, (2, Some(y2_row)), Some(&X));
        assert!(gate.all_capable);
        let mem = Mem::default();
        let reader = job_of(meta(BUCKET, b"k1", 1, 100));
        unversioned_bucket(&mem, &reader.ctx);
        let (_, counts, r2) = x_returns_under(&mem, absent_after_ns(&gate, 5), &carriers);
        if downgraded {
            assert_eq!(counts.held_unresolved, 1);
            assert_eq!((r2.published, r2.held_unresolved), (0, 1));
            assert_eq!(object_of(&mem, &reader, b"k1"), None);
        } else {
            assert_eq!(
                counts,
                FinalCounts {
                    late_published: 1,
                    ..FinalCounts::default()
                }
            );
            assert_eq!((r2.published, r2.held_unresolved), (1, 0));
            assert_eq!(
                object_of(&mem, &reader, b"k1"),
                acked(1),
                "the brand-new key reads back"
            );
        }
    }
}

/// S6.23 MAJOR-B: one process's held keys, its own-key read check and its per-key write gate, over the real pieces
/// ([`crate::exec::held_keys`]).
mod majb {
    use super::*;
    pub(super) use crate::exec::held_keys::HeldKeys;
    use crate::exec::held_keys::{held_write_gate, not_found_held};
    use nv_stx_rpc::proto::exec as px;

    /// The bucket ID bytes every `meta(BUCKET, ..)` names.
    pub(super) fn bucket_bytes() -> [u8; 16] {
        let mut b = [0u8; 16];
        b[15] = BUCKET;
        b
    }

    /// A ResolveRead's own-key not-found check of `key` on a node with `keys`: the S3 status it answers.
    pub(super) fn reads(keys: &HeldKeys, scope: &NamespaceScope, key: &[u8]) -> u16 {
        if not_found_held(keys, scope, &bucket_bytes(), key) {
            s3_of(&NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build()).1
        } else {
            404
        }
    }

    pub(super) fn put(key: &[u8]) -> px::target_identity::Kind {
        px::target_identity::Kind::Put(px::PutTarget {
            bucket: bucket_bytes().to_vec(),
            key: key.to_vec(),
            ..Default::default()
        })
    }

    pub(super) fn delete(key: &[u8]) -> px::target_identity::Kind {
        px::target_identity::Kind::Delete(px::DeleteTarget {
            bucket: bucket_bytes().to_vec(),
            key: key.to_vec(),
            ..Default::default()
        })
    }

    pub(super) fn complete(key: &[u8]) -> px::target_identity::Kind {
        px::target_identity::Kind::Complete(px::CompleteTarget {
            bucket: bucket_bytes().to_vec(),
            key: key.to_vec(),
            ..Default::default()
        })
    }

    /// The S3 status of a local write of `kind` on X.
    pub(super) fn writes(keys: &HeldKeys, kind: &px::target_identity::Kind) -> u16 {
        match held_write_gate(keys, Some(kind)) {
            Ok(()) => 200,
            Err(e) => s3_of(&e).1,
        }
    }

    /// X's process instance (its MemberLease `instance`).
    pub(super) const X_INSTANCE: [u8; 16] = [0x2B; 16];

    /// X as the marker writer: its node, its instance, its lease row's generation.
    pub(super) fn x_holder() -> crate::exec::held_keys::Holder {
        crate::exec::held_keys::Holder {
            node: X,
            instance: X_INSTANCE,
            generation: 3,
        }
    }

    /// X binds its node and instance to CP-019's fence (the double's `marker_holder`, as `bind_member_instance`).
    pub(super) fn bind_x(mem: &Mem) {
        *mem.marker_holder.lock().unwrap() = Some((X, X_INSTANCE));
    }

    /// X writes its held keys' HeldKeyMarker rows (the product `write_markers` over the store).
    pub(super) fn write_markers(
        mem: &Mem,
        keys: &HeldKeys,
        holder: crate::exec::held_keys::Holder,
    ) -> Result<usize, NvStxError> {
        block_on(crate::exec::held_keys::write_markers(mem, keys, holder))
    }

    /// The HeldKeyMarker of `key` in the namespace of `job`'s context, as a reader reads it.
    pub(super) fn marker_of(
        mem: &Mem,
        job: &Job,
        key: &[u8],
    ) -> Option<nv_stx_metadata::records::held_key_marker::HeldKeyMarker> {
        let scope = MetadataScope::from_verified(&job.ctx, ScopePurpose::ObjectIo).unwrap();
        mem.get::<nv_stx_metadata::records::held_key_marker::HeldKeyMarker>(
            &scope,
            &nv_stx_metadata::authority::HeldKeyMarkerKey {
                bucket: tid(BUCKET),
                key: ObjectKey::from_wire_bytes(key).unwrap(),
            },
        )
    }

    /// How many HeldKeyMarker rows the store holds (any namespace).
    pub(super) fn marker_rows(mem: &Mem) -> usize {
        mem.rows
            .lock()
            .unwrap()
            .keys()
            .filter(|k| {
                nv_stx_metadata::key::read_header(k).is_ok_and(|(h, _)| {
                    h.family == nv_stx_metadata::authority::FAMILY_HELD_KEY_MARKER
                })
            })
            .count()
    }

    /// Y's GET of `key` (a node that holds nothing itself): 200 when a version is published, else what CP-019's
    /// not-found path answers from the key's marker (`held_marker::not_found_answer`, the record listing X as not
    /// Removed): 503 for a held key, 404 for any other.
    pub(super) fn y_reads(mem: &Mem, job: &Job, key: &[u8]) -> u16 {
        use nv_stx_cp_019_tikv_metadata::held_marker::{NotFound, not_found_answer};
        if object_of(mem, job, key).is_some() {
            return 200;
        }
        match not_found_answer(Ok(marker_of(mem, job, key)), Ok(None)) {
            Ok(NotFound::Held) => {
                s3_of(&nv_stx_cp_019_tikv_metadata::held_marker::held_refusal()).1
            }
            Ok(NotFound::Absent | NotFound::RemovedHolder) => 404,
            Err(e) => s3_of(&e).1,
        }
    }
}

/// S6.23 MAJOR-B (a): X answered k1 and k2 one-sync, was killed and released, and returns. Its fenced first pass holds
/// both. The rejoin does not commit within the cap (`wait_rejoin` bound runs out): the write gate opens, and meanwhile
/// a ResolveRead of k1 answers 503 on X (its own held set), never 404. The rejoin then commits: the background pass
/// replays ONLY the held carriers in memory (`Reconcile::background`), both publish, each key's gate opens, and k1 reads
/// 200 with X's bytes. Y's half (H2 ruled (A)): X wrote both keys' HeldKeyMarker rows under its fence before the
/// rejoin, so Y reads both 503 (never 404) and an unheld key 404; each marker goes with its key's publication, and Y
/// then reads 200.
#[test]
fn s623_majb_a_after_the_cap_a_held_key_reads_503_on_x_then_200_once_resolved_in_the_background() {
    use majb::*;
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    let carriers = || vec![meta(BUCKET, b"k1", 1, 100), meta(BUCKET, b"k2", 2, 110)];
    let keys = Arc::new(crate::exec::held_keys::HeldKeys::default());
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = Proc {
        keys: Some(Arc::clone(&keys)),
        ..released(&mem, first_pass())
    };
    let r = replay(&first, &live(), carriers(), 10);
    let counts = final_of(&first, &r);
    assert_eq!((r.held, counts.late_published), (2, 2));
    assert_eq!(keys.count(), 2, "both held keys noted");
    // before the rejoin, still fenced: X writes its held keys' markers (the narrow exemption)
    bind_x(&mem);
    assert_eq!(write_markers(&mem, &keys, x_holder()).unwrap(), 2);
    assert_eq!(marker_rows(&mem), 2);
    // the cap: the rejoin has not committed (a new process's lease, not yet acquired)
    let lease = crate::exec::writer_lease::WriterLease::new(
        true,
        nv_stx_types::id::NodeId::from_bytes(X).unwrap(),
        [2; 16],
        20_000,
        5_000,
    );
    assert_eq!(
        crate::exec::serve::wait_rejoin(&lease, Some(Duration::from_millis(60))),
        None,
        "the cap passes with the rejoin pending"
    );
    let scope = live().scope;
    for key in [&b"k1"[..], b"k2"] {
        assert_eq!(reads(&keys, &scope, key), 503, "on X");
        assert_eq!(y_reads(&mem, &reader, key), 503, "on Y, never 404");
    }
    assert_eq!(reads(&keys, &scope, b"k3"), 404, "a key X does not hold");
    assert_eq!(
        y_reads(&mem, &reader, b"k3"),
        404,
        "Y: a key X does not hold"
    );
    assert_eq!(
        object_of(&mem, &reader, b"k1"),
        None,
        "not before the rejoin"
    );
    // the rejoin commits: the background pass, from the held carriers in memory only
    mem.fenced.store(false, std::sync::atomic::Ordering::SeqCst);
    let metas = keys.metas_of(&HELD_ALLOCATION);
    assert_eq!(metas.len(), 2);
    let bg = Proc {
        keys: Some(Arc::clone(&keys)),
        ..released(
            &mem,
            Reconcile {
                pending_final: false,
                background: true,
                ..second_pass()
            },
        )
    };
    let r = replay(&bg, &live(), metas, 20);
    assert_eq!((r.published, r.held), (2, 0));
    assert!(keys.is_empty(), "each key's gate opened as it published");
    for (g, key) in [(1u8, &b"k1"[..]), (2, b"k2")] {
        assert_eq!(
            object_of(&mem, &reader, key),
            acked(g),
            "{g}: 200 with its bytes"
        );
        assert_eq!(reads(&keys, &scope, key), 404, "X: no longer held");
        assert_eq!(y_reads(&mem, &reader, key), 200, "{g}: Y reads it");
        assert!(marker_of(&mem, &reader, key).is_none(), "{g}: marker gone");
    }
    assert_eq!(
        marker_rows(&mem),
        0,
        "each marker went with its publication"
    );
    assert_eq!(keys.counters().1, 2, "every 503 counted");
}

/// S6.23 MAJOR-B (b), the fail-safe MAJOR-A case: X leaves, Y is added with no capabilities row (the md.cleared_at gate
/// closed), X returns: its brand-new key k (absent head) cannot be ordered, so it is held_unresolved in the first pass
/// AND in the second; it reads 503 (never 404) on X, counted (WARN), and stays held (the gate never opens it). Y's
/// half (H2 ruled (A)): k's marker, written before the rejoin, stays (nothing resolved k), so Y reads k 503 and its
/// neighbours 404.
#[test]
fn s623_majb_b_a_held_unresolved_new_key_reads_503_not_404() {
    use majb::*;
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k", 1, 100));
    unversioned_bucket(&mem, &reader.ctx);
    let carriers = || vec![meta(BUCKET, b"k", 1, 100)];
    let keys = Arc::new(crate::exec::held_keys::HeldKeys::default());
    let rc = Reconcile {
        release_ns: 9_000_000,
        absent_after_ns: i64::MAX,
        ..first_pass()
    };
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = Proc {
        keys: Some(Arc::clone(&keys)),
        ..released(&mem, rc.clone())
    };
    let r1 = replay(&first, &live(), carriers(), 10);
    let counts = final_of(&first, &r1);
    assert_eq!(counts.held_unresolved, 1);
    // before the rejoin, still fenced: X writes k's marker
    bind_x(&mem);
    assert_eq!(write_markers(&mem, &keys, x_holder()).unwrap(), 1);
    mem.fenced.store(false, std::sync::atomic::Ordering::SeqCst);
    let second = Proc {
        keys: Some(Arc::clone(&keys)),
        ..released(
            &mem,
            Reconcile {
                pending_final: false,
                background: true,
                ..rc
            },
        )
    };
    let r2 = replay(&second, &live(), keys.metas_of(&HELD_ALLOCATION), 20);
    assert_eq!((r2.held_unresolved, r2.published), (1, 0));
    assert_eq!(keys.count(), 1, "still held");
    let scope = live().scope;
    assert_eq!(object_of(&mem, &reader, b"k"), None, "absent");
    assert_eq!(reads(&keys, &scope, b"k"), 503, "on X, never 404");
    assert_eq!(reads(&keys, &scope, b"k2"), 404, "its neighbour");
    assert_eq!(keys.counters().1, 1, "counted");
    // Y: the held_unresolved key alone reads 503 (its marker stays: nothing resolved it); its neighbours 404
    assert_eq!(y_reads(&mem, &reader, b"k"), 503, "on Y, never 404");
    for key in [&b"k2"[..], b"j", b"k/"] {
        assert_eq!(y_reads(&mem, &reader, key), 404, "Y: a neighbour");
    }
    assert_eq!(marker_rows(&mem), 1);
}

/// S6.23 MAJOR-B (H2 ruled (A); nv-stx5's yes, item 2), the narrow fence exemption, security-relevant. X is released
/// (its fence refuses every commit but the withdraw-only batch) and its first pass holds k1 and k2. DENY: with no
/// instance bound, a marker of another node, or another instance, the marker write is refused (`MD_SCOPE_VIOLATION`)
/// with nothing written; a write of another family (ObjectHead `0x10`) under the `HeldKeyMarker` scope is refused by the
/// scope gate. ALLOW: its own markers are written under the fence, then the rejoin (the fence lifts) and the background
/// pass resolve both keys: k1's publication deletes k1's marker IN THE SAME TRANSACTION as its head; k2, superseded by
/// Y's newer PUT meanwhile, is withdrawn and its marker goes with the withdrawal.
#[test]
fn s623_majb_exemption_a_fenced_x_writes_only_its_own_markers_then_rejoins() {
    use majb::*;
    use nv_stx_metadata::authority::{GuardedTxn, MetadataAuthority, TxnOptions};
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    let keys = Arc::new(crate::exec::held_keys::HeldKeys::default());
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = Proc {
        keys: Some(Arc::clone(&keys)),
        ..released(&mem, first_pass())
    };
    let r = replay(
        &first,
        &live(),
        vec![meta(BUCKET, b"k1", 1, 100), meta(BUCKET, b"k2", 2, 110)],
        10,
    );
    assert_eq!(r.held, 2);
    let refused = |r: Result<usize, NvStxError>, what: &str| {
        assert_eq!(
            r.expect_err(what).code(),
            nv_stx_errors::md::MD_SCOPE_VIOLATION,
            "{what}"
        );
        assert_eq!(marker_rows(&mem), 0, "{what}: nothing written");
    };
    // DENY: nothing bound; another node; another instance
    refused(write_markers(&mem, &keys, x_holder()), "no bound instance");
    bind_x(&mem);
    let mut other = x_holder();
    other.node = Y;
    refused(write_markers(&mem, &keys, other), "a marker naming Y");
    let mut other = x_holder();
    other.instance = [0x3C; 16];
    refused(
        write_markers(&mem, &keys, other),
        "a marker naming another instance",
    );
    // DENY: another family under the marker scope (the scope gate, before the store)
    let scope = MetadataScope::for_held_key_marker(
        &reader.ctx,
        crate::exec::bench_replay::deadline(),
        tid(0xE1),
    );
    let mut t = block_on(mem.begin(&scope, TxnOptions::publication(scope.deadline()))).unwrap();
    let head = ObjectHeadKey {
        bucket: tid(BUCKET),
        key: ObjectKey::from_wire_bytes(b"k1").unwrap(),
    };
    assert_eq!(
        t.put::<ObjectHead>(&head, &ObjectHead::default())
            .unwrap_err()
            .code(),
        nv_stx_errors::md::MD_SCOPE_VIOLATION,
        "an ObjectHead put under the marker scope"
    );
    drop(t);
    assert_eq!(marker_rows(&mem), 0);
    // ALLOW: X's own markers, through the fence
    assert_eq!(write_markers(&mem, &keys, x_holder()).unwrap(), 2);
    let m = marker_of(&mem, &reader, b"k1").expect("k1's marker");
    assert_eq!(
        (m.node.as_slice(), m.instance.as_slice(), m.generation),
        (&X[..], &X_INSTANCE[..], 3)
    );
    assert!(m.at_tso != 0 && m.carrier.len() == 16);
    // the rejoin: the fence lifts; Y's newer PUT of k2 lands before the background pass
    mem.fenced.store(false, std::sync::atomic::Ordering::SeqCst);
    {
        // a client PUT on Y (the live arm: it never touches a marker)
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        crate::exec::bench_ack::publish_settled(
            &Proc::new(&mem),
            rt.handle(),
            &job_of(meta(BUCKET, b"k2", 9, 200)),
        )
        .unwrap();
    }
    assert!(
        marker_of(&mem, &reader, b"k2").is_some(),
        "Y's PUT leaves X's marker"
    );
    let bg = Proc {
        keys: Some(Arc::clone(&keys)),
        ..released(
            &mem,
            Reconcile {
                background: true,
                ..second_pass()
            },
        )
    };
    let only_k1 = keys
        .metas_of(&HELD_ALLOCATION)
        .into_iter()
        .filter(|(m, _)| m.key == b"k1")
        .collect();
    let r = replay(&bg, &live(), only_k1, 20);
    assert_eq!(r.published, 1);
    // k1's marker was deleted in the very transaction that published its head
    let marker_family = nv_stx_metadata::authority::FAMILY_HELD_KEY_MARKER;
    let family = |k: &[u8]| nv_stx_metadata::key::read_header(k).map(|(h, _)| h.family);
    let last = mem.last_writes.lock().unwrap().clone();
    assert!(
        last.iter()
            .any(|(k, v, _)| v.is_none() && family(k) == Ok(marker_family)),
        "the marker delete is in the publication's write set"
    );
    assert!(
        last.iter().any(|(k, v, _)| v.is_some()
            && family(k) == Ok(nv_stx_metadata::authority::FAMILY_OBJECT_HEAD)),
        "with its head"
    );
    assert!(marker_of(&mem, &reader, b"k1").is_none());
    // k2: superseded by Y's version, withdrawn, its marker gone with the withdrawal
    let rest = keys.metas_of(&HELD_ALLOCATION);
    let r = replay(&bg, &live(), rest, 30);
    assert_eq!(r.reconciled_superseded, 1, "{r:?}");
    assert!(
        marker_of(&mem, &reader, b"k2").is_none(),
        "k2's marker gone"
    );
    assert_eq!(marker_rows(&mem), 0);
    assert!(keys.is_empty());
}

/// S6.23 MAJOR-B (pilot review HIGH-1): a held key that resolves with NO write of its own (found current: an earlier
/// attempt's publication had committed) keeps no marker past the rejoin. X holds k1 and k2 and writes both markers under
/// its fence; after the rejoin both are found current by the background pass (nothing written, so neither marker goes
/// with a write). ALLOW: the post-rejoin clean-up (`clear_markers`, under the maintenance scope, not the put-only marker
/// scope) deletes X's row of k1, and once k1 is DELETEd it reads 404, never 503. DENY: k2's row, rewritten meanwhile by
/// another node Y, is not X's: it survives, and k2 DELETEd still reads 503.
#[test]
fn s623_majb_high1_a_key_resolved_with_no_write_loses_its_marker_after_the_rejoin() {
    use majb::*;
    use nv_stx_metadata::authority::{GuardedTxn, MetadataAuthority, TxnOptions};
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    let keys = Arc::new(crate::exec::held_keys::HeldKeys::default());
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = Proc {
        keys: Some(Arc::clone(&keys)),
        ..released(&mem, first_pass())
    };
    let carriers = || vec![meta(BUCKET, b"k1", 1, 100), meta(BUCKET, b"k2", 2, 110)];
    let r = replay(&first, &live(), carriers(), 10);
    assert_eq!(r.held, 2);
    bind_x(&mem);
    assert_eq!(write_markers(&mem, &keys, x_holder()).unwrap(), 2);
    // the rejoin: the fence lifts; both carriers' publications are found committed (the live arm, no marker touched)
    mem.fenced.store(false, std::sync::atomic::Ordering::SeqCst);
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        for c in carriers() {
            crate::exec::bench_ack::publish_settled(&Proc::new(&mem), rt.handle(), &job_of(c))
                .unwrap();
        }
    }
    // Y's row of k2 (another node's marker of the same key; written here through a self-marked scope)
    {
        let sc = MetadataScope::for_held_key_marker_clear(
            &reader.ctx,
            crate::exec::bench_replay::deadline(),
            tid(0xE2),
        );
        let mut t = block_on(mem.begin(&sc, TxnOptions::publication(sc.deadline()))).unwrap();
        let mut y = marker_of(&mem, &reader, b"k2").unwrap();
        y.node = Y.to_vec();
        t.put(
            &nv_stx_metadata::authority::HeldKeyMarkerKey {
                bucket: tid(BUCKET),
                key: ObjectKey::from_wire_bytes(b"k2").unwrap(),
            },
            &y,
        )
        .unwrap();
        block_on(t.commit(None)).unwrap();
    }
    let bg = Proc {
        keys: Some(Arc::clone(&keys)),
        ..released(
            &mem,
            Reconcile {
                background: true,
                ..second_pass()
            },
        )
    };
    let r = replay(&bg, &live(), keys.metas_of(&HELD_ALLOCATION), 20);
    assert_eq!((r.current, r.published), (2, 0), "{r:?}");
    assert!(keys.is_empty());
    assert_eq!(
        marker_rows(&mem),
        2,
        "no write resolved them: both rows are left"
    );
    // the post-rejoin clean-up
    assert_eq!(
        block_on(crate::exec::held_keys::clear_markers(&mem, &keys, X)).unwrap(),
        1
    );
    assert!(
        marker_of(&mem, &reader, b"k1").is_none(),
        "X's row of k1 is gone"
    );
    assert_eq!(
        marker_of(&mem, &reader, b"k2").map(|m| m.node),
        Some(Y.to_vec()),
        "Y's row of k2 is untouched"
    );
    assert_eq!(keys.uncleared(), 0);
    // a DELETE of k1 now reads 404, not 503; k2's (Y's marker) still 503
    unstamped_delete(&mem, &reader.ctx, b"k1", 9);
    assert_eq!(y_reads(&mem, &reader, b"k1"), 404);
    unstamped_delete(&mem, &reader.ctx, b"k2", 9);
    assert_eq!(y_reads(&mem, &reader, b"k2"), 503);
    // a second run deletes nothing more
    assert_eq!(
        block_on(crate::exec::held_keys::clear_markers(&mem, &keys, X)).unwrap(),
        0
    );
}

/// S6.23 MAJOR-B (pilot review HIGH-1, the sweep): a later start after the FINAL clears the markers an earlier
/// instance of its node left. Instance 1 of X held k1 and k2, wrote both markers and crashed after its rejoin, before
/// its clean-up; Y holds a marker of k3. k1's publication had committed. The restart (a later start: no FINAL pending)
/// finds k1 current and never holds it, re-holds k2 and upserts k2's marker under its own instance. ALLOW: the sweep
/// deletes k1's row (X's, a key this start does not hold), and k1 DELETEd reads 404, not 503. DENY: k2's row (this
/// start holds k2) and Y's row of k3 survive.
#[test]
fn s623_majb_sweep_a_later_start_clears_an_earlier_instances_marker_of_a_key_it_does_not_hold() {
    use majb::*;
    use nv_stx_metadata::authority::{GuardedTxn, MetadataAuthority, TxnOptions};
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    const OLD: [u8; 16] = [0x4D; 16];
    // instance 1: fenced, holds k1 and k2, writes both markers
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let old_keys = Arc::new(crate::exec::held_keys::HeldKeys::default());
    let first = Proc {
        keys: Some(Arc::clone(&old_keys)),
        ..released(&mem, first_pass())
    };
    let r = replay(
        &first,
        &live(),
        vec![meta(BUCKET, b"k1", 1, 100), meta(BUCKET, b"k2", 2, 110)],
        10,
    );
    assert_eq!(r.held, 2);
    *mem.marker_holder.lock().unwrap() = Some((X, OLD));
    let old = crate::exec::held_keys::Holder {
        instance: OLD,
        ..x_holder()
    };
    assert_eq!(write_markers(&mem, &old_keys, old).unwrap(), 2);
    // its rejoin: unfenced; k1's publication committed; then it crashed. Y holds a marker of k3
    mem.fenced.store(false, std::sync::atomic::Ordering::SeqCst);
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        crate::exec::bench_ack::publish_settled(
            &Proc::new(&mem),
            rt.handle(),
            &job_of(meta(BUCKET, b"k1", 1, 100)),
        )
        .unwrap();
    }
    {
        let sc = MetadataScope::for_held_key_marker_clear(
            &reader.ctx,
            crate::exec::bench_replay::deadline(),
            tid(0xE3),
        );
        let mut t = block_on(mem.begin(&sc, TxnOptions::publication(sc.deadline()))).unwrap();
        let mut y = marker_of(&mem, &reader, b"k2").unwrap();
        y.node = Y.to_vec();
        y.key = b"k3".to_vec();
        t.put(
            &nv_stx_metadata::authority::HeldKeyMarkerKey {
                bucket: tid(BUCKET),
                key: ObjectKey::from_wire_bytes(b"k3").unwrap(),
            },
            &y,
        )
        .unwrap();
        block_on(t.commit(None)).unwrap();
    }
    assert_eq!(marker_rows(&mem), 3);
    // the restart (instance 2), a later start: k1 found current, never held
    let keys = Arc::new(crate::exec::held_keys::HeldKeys::default());
    let next = Proc {
        keys: Some(Arc::clone(&keys)),
        ..released(&mem, later_start())
    };
    let r = replay(&next, &live(), vec![meta(BUCKET, b"k1", 1, 100)], 20);
    assert_eq!(r.current, 1, "{r:?}");
    assert!(keys.is_empty());
    // it re-holds k2 and upserts k2's marker under its own instance
    let (m2, receipt2) = meta(BUCKET, b"k2", 2, 110);
    keys.note(
        &job_of(meta(BUCKET, b"k2", 2, 110)).ctx,
        HELD_ALLOCATION,
        &m2,
        &receipt2,
    );
    bind_x(&mem);
    assert_eq!(write_markers(&mem, &keys, x_holder()).unwrap(), 1);
    // the sweep
    assert_eq!(
        block_on(crate::exec::held_keys::sweep_markers(&mem, &keys, X)).unwrap(),
        1
    );
    assert!(
        marker_of(&mem, &reader, b"k1").is_none(),
        "the earlier instance's row of k1 is gone"
    );
    assert_eq!(
        marker_of(&mem, &reader, b"k2").map(|m| m.instance),
        Some(X_INSTANCE.to_vec()),
        "k2's row (held by this start) is kept"
    );
    assert_eq!(
        marker_of(&mem, &reader, b"k3").map(|m| m.node),
        Some(Y.to_vec()),
        "Y's row is kept"
    );
    unstamped_delete(&mem, &reader.ctx, b"k1", 9);
    assert_eq!(y_reads(&mem, &reader, b"k1"), 404);
    // a second sweep deletes nothing
    assert_eq!(
        block_on(crate::exec::held_keys::sweep_markers(&mem, &keys, X)).unwrap(),
        0
    );
}

/// S6.23 MAJOR-B (pilot review HIGH-2): the marker write takes a fresh deadline, never its carrier context's. The held
/// carrier's context was minted by the first pass with a short deadline that has run out by the write (the store
/// refuses an expired deadline, `MD_DEADLINE`, as CP-019's `begin` does: DENY for a scope that kept it); the markers
/// still commit (ALLOW), so the returning node is not kept from rejoining.
#[test]
fn s623_majb_high2_markers_commit_after_the_carrier_context_deadline_ran_out() {
    use majb::*;
    use nv_stx_metadata::authority::{MetadataAuthority, TxnOptions};
    let mem = Mem::default();
    mem.refuse_expired
        .store(true, std::sync::atomic::Ordering::SeqCst);
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    bind_x(&mem);
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    let carrier = crate::exec::bench_replay_tests::job_within(
        meta(BUCKET, b"k1", 1, 100),
        std::time::Duration::from_millis(1),
    );
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert!(carrier.ctx.deadline().expired(std::time::Instant::now()));
    // DENY: a scope that kept the carrier's deadline is refused
    let stale = MetadataScope::for_maintenance(&carrier.ctx, carrier.ctx.deadline());
    match block_on(mem.begin(&stale, TxnOptions::publication(stale.deadline()))) {
        Err(e) => assert_eq!(e.code(), nv_stx_errors::md::MD_DEADLINE),
        Ok(_) => panic!("an expired deadline begins"),
    }
    // ALLOW: the marker write
    let keys = crate::exec::held_keys::HeldKeys::default();
    let (m, receipt) = meta(BUCKET, b"k1", 1, 100);
    keys.note(&carrier.ctx, HELD_ALLOCATION, &m, &receipt);
    assert_eq!(write_markers(&mem, &keys, x_holder()).unwrap(), 1);
    assert_eq!(
        marker_of(&mem, &reader, b"k1").map(|m| m.node),
        Some(X.to_vec())
    );
}

/// S6.23 MAJOR-B (nv-stx5's yes, item 3): a restart that re-holds the same key upserts its one marker. Process 1 holds
/// k1 and writes its marker, and dies before its rejoin; process 2 (another instance) holds k1 again and writes it
/// again: exactly ONE marker row, now naming process 2's instance.
#[test]
fn s623_majb_a_restart_re_holding_the_same_key_leaves_one_marker() {
    use majb::*;
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let start = |instance: [u8; 16]| {
        let keys = Arc::new(crate::exec::held_keys::HeldKeys::default());
        let p = Proc {
            keys: Some(Arc::clone(&keys)),
            ..released(&mem, first_pass())
        };
        let r = replay(&p, &live(), vec![meta(BUCKET, b"k1", 1, 100)], 10);
        assert_eq!(r.held, 1);
        *mem.marker_holder.lock().unwrap() = Some((X, instance));
        let holder = crate::exec::held_keys::Holder {
            instance,
            ..x_holder()
        };
        assert_eq!(write_markers(&mem, &keys, holder).unwrap(), 1);
    };
    start(X_INSTANCE);
    assert_eq!(marker_rows(&mem), 1);
    start([0x4D; 16]);
    assert_eq!(marker_rows(&mem), 1, "a re-hold upserts the same row");
    assert_eq!(
        marker_of(&mem, &reader, b"k1").unwrap().instance,
        vec![0x4D; 16],
        "the restart's instance"
    );
    assert_eq!(y_reads(&mem, &reader, b"k1"), 503);
}

/// S6.23 MAJOR-B (c): after the cap, X's own PUT, DELETE and Complete of a held key answer 503 (retryable) until it
/// resolves; ALLOW: every other key is served, and the held key once its carrier resolved.
#[test]
fn s623_majb_c_a_local_write_of_a_held_key_is_refused_503_other_keys_unaffected() {
    use majb::*;
    let mem = Mem::default();
    let keys = Arc::new(crate::exec::held_keys::HeldKeys::default());
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = Proc {
        keys: Some(Arc::clone(&keys)),
        ..released(&mem, first_pass())
    };
    let r = replay(&first, &live(), vec![meta(BUCKET, b"k1", 1, 100)], 10);
    assert_eq!(r.held, 1);
    for kind in [put(b"k1"), delete(b"k1"), complete(b"k1")] {
        assert_eq!(writes(&keys, &kind), 503, "a held key's write");
    }
    for kind in [put(b"k2"), delete(b"k2"), complete(b"k2")] {
        assert_eq!(writes(&keys, &kind), 200, "another key is served");
    }
    assert_eq!(keys.counters().0, 3, "each refusal counted");
    // the carrier resolves: the key's gate opens
    assert!(keys.resolved(&commit_of(1)));
    for kind in [put(b"k1"), delete(b"k1")] {
        assert_eq!(writes(&keys, &kind), 200);
    }
}

/// S6.23 MAJOR-B (#2997 review M1): a held carrier the publication finds Superseded OUTSIDE the withdrawal (not
/// release-era: X answered k after its release, so the second pass does not withdraw it) is resolved all the same, and
/// its key's gate opens. X's fenced first pass holds k (answered at order 2_000, after RELEASE_NS); after the rejoin Y's
/// newer PUT of k (order 3_000) lands, and the background pass's head read races it (stale: no head), so the
/// publication's head-age guard answers Superseded. DENY: X's k is never published over Y's. ALLOW: the carrier is
/// counted superseded, and k leaves X's held set (writes 200 and reads 404 on X, never 503 until a restart).
#[test]
fn s623_majb_m1_a_held_carrier_superseded_outside_the_withdrawal_opens_its_key_gate() {
    use majb::*;
    let mem = Mem::default();
    let reader = job_of(meta(BUCKET, b"k", 1, 2_000));
    let keys = Arc::new(crate::exec::held_keys::HeldKeys::default());
    mem.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let first = Proc {
        keys: Some(Arc::clone(&keys)),
        ..released(&mem, first_pass())
    };
    let r = replay(&first, &live(), vec![meta(BUCKET, b"k", 1, 2_000)], 10);
    assert_eq!(r.held, 1, "{r:?}");
    assert_eq!(keys.count(), 1, "k held by the first pass");
    let scope = live().scope;
    assert_eq!(reads(&keys, &scope, b"k"), 503, "held: 503 on X");
    assert_eq!(writes(&keys, &put(b"k")), 503, "held: a local PUT 503");
    // the rejoin: the fence lifts; Y's newer PUT of k lands before the background pass
    mem.fenced.store(false, std::sync::atomic::Ordering::SeqCst);
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        crate::exec::bench_ack::publish_settled(
            &Proc::new(&mem),
            rt.handle(),
            &job_of(meta(BUCKET, b"k", 9, 3_000)),
        )
        .unwrap();
    }
    let bg = Proc {
        keys: Some(Arc::clone(&keys)),
        stale_head: true,
        ..released(
            &mem,
            Reconcile {
                background: true,
                ..second_pass()
            },
        )
    };
    let r = replay(&bg, &live(), keys.metas_of(&HELD_ALLOCATION), 20);
    assert_eq!(
        (r.superseded, r.reconciled_superseded, r.published, r.held),
        (1, 0, 0, 0),
        "{r:?}"
    );
    // DENY: Y's newer k stays current
    assert_eq!(object_of(&mem, &reader, b"k"), acked(9), "Y's k stays");
    // ALLOW: the superseded carrier is resolved, so its key's gate opens
    assert!(
        keys.is_empty(),
        "a superseded held carrier opens its key's gate"
    );
    assert_eq!(reads(&keys, &scope, b"k"), 404, "X: no longer held");
    assert_eq!(writes(&keys, &put(b"k")), 200, "X: a local PUT is served");
}

/// S6.23 (b2): a TSO at `ms` physical milliseconds (order time `ms` × 10⁶ ns).
const fn tso_ms(ms: u64) -> u64 {
    ms << 18
}

/// S6.23 (b2): the bucket's UnstampedDeleteMark as the store holds it (its TSO).
fn mark_of(mem: &Mem, ctx: &RequestContext) -> Option<u64> {
    use nv_stx_metadata::authority::UnstampedDeleteMarkKey;
    use nv_stx_metadata::records::delete_mark::UnstampedDeleteMark;
    let sc = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    mem.get::<UnstampedDeleteMark>(
        &sc,
        &UnstampedDeleteMarkKey {
            bucket: tid(BUCKET),
        },
    )
    .map(|m| m.unstamped_delete_at_tso)
}

/// S6.23 (b2): the blind DELETE of `key` (no current version) at TSO `ts` under `stamp`, through `serve`'s one
/// retry-or-refuse function and object-io's `stamp_cleared`. Answers whether a stamp was written.
fn blind_delete(
    mem: &Mem,
    ctx: &RequestContext,
    key: &[u8],
    stamp: nv_stx_object_io::pipeline::delete::OrderStamp,
    ts: u64,
) -> Result<bool, NvStxError> {
    use nv_stx_object_io::pipeline::delete::{ClearRequest, stamp_cleared};
    mem.start_ts.store(ts, std::sync::atomic::Ordering::SeqCst);
    let key = ObjectKey::from_wire_bytes(key).unwrap();
    let wrote = crate::exec::cleared_at_gate::clear_ordered(
        || Ok(stamp),
        || Ok(stamp),
        |stamp| {
            block_on(stamp_cleared(
                mem,
                &ClearRequest {
                    ctx,
                    bucket: tid(BUCKET),
                    key: &key,
                    commit_id: tid(0x78),
                    marker_generation: tid(0x79),
                    stamp,
                },
            ))
        },
    );
    mem.start_ts.store(0, std::sync::atomic::Ordering::SeqCst);
    wrote
}

/// S6.23 (b2): the DELETE decision of a member over the gate it reads, its renewal interval 5 ms (the one stamp-or-not
/// function, `StampGate::order_stamp`): a closed gate answers `Closed` with the 5 ms mark window.
fn b2_stamp_over(
    gate: nv_stx_metadata::records::node_md_capabilities::CapabilityGate,
) -> nv_stx_object_io::pipeline::delete::OrderStamp {
    use crate::exec::cleared_at_gate::{GateKey, StampGate};
    StampGate::default()
        .order_stamp(
            GateKey {
                lease_generation: 1,
                membership_revision: gate.membership_revision,
            },
            Instant::now(),
            Duration::from_millis(5),
            || Ok(gate),
        )
        .unwrap()
}

/// S6.23 (b2): the ClusterMembership record a gate reads.
type B2Record = nv_stx_metadata::records::cluster_membership::ClusterMembership;
/// S6.23 (b2): one member's MemberLease and NodeMdCapabilities rows, as a gate reads them.
type B2Rows = (
    Option<nv_stx_metadata::records::member_lease::MemberLease>,
    Option<nv_stx_metadata::records::node_md_capabilities::NodeMdCapabilities>,
);

/// S6.23 (b2), nv-stx5's world: X (the released node) and Y members capable since 1 ms; the S6.23 floor written at
/// 2 ms; Z added under the floor at 8 ms (`z_added`, its row's `added_tso`; 0: added with no `added_tso`, as before
/// (b2)), advertised at generation 0 (no lease) until `z_capable_at` (`None`: not yet), when its first acquire writes
/// generation 1 (keeping `added_tso`). Answers the record and each member's rows, as CP-019's one snapshot reads them.
fn b2_world(z_added: u64, z_capable_at: Option<u64>) -> (B2Record, Vec<B2Rows>) {
    use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};
    use nv_stx_metadata::records::node_md_capabilities::{advertised_row, row_for};
    const Z: [u8; 16] = [0x7C; 16];
    let caps = nv_stx_cp_019_tikv_metadata::authority::KNOWN_CAPS;
    let member = |n: [u8; 16]| Member {
        node: n.to_vec(),
        state: MemberState::Active as i32,
        instance_generation: 1,
        protocol: 1,
        fenced_at_generation: 0,
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
    };
    let record = ClusterMembership {
        cluster_epoch: 2,
        protocol_floor: 1,
        created_on_empty: false,
        members: vec![member(X), member(Y), member(Z)],
    };
    let at_1ms = |n: [u8; 16]| {
        let l = lease_of(n, 1);
        let r = row_for(&l, caps, tso_ms(1), None, None).unwrap();
        (Some(l), Some(r))
    };
    let mut advertised = advertised_row(&Z, &[0x11; 16], caps, tso_ms(8), None).unwrap();
    advertised.added_tso = z_added;
    let z = match z_capable_at {
        None => (None, Some(advertised)),
        Some(ms) => {
            let l = lease_of(Z, 1);
            let r = row_for(&l, caps, tso_ms(ms), None, Some(&advertised)).unwrap();
            assert_eq!(r.added_tso, z_added, "the acquire keeps added_tso");
            (Some(l), Some(r))
        }
    };
    (record, vec![at_1ms(X), at_1ms(Y), z])
}

/// S6.23 (b2): X's first-pass [`Reconcile`] over `b2_world`, the floor at `floor` (CP-019 `md_absent_bound`'s pure
/// half, X's own `capable_since` left out), its renewal interval 5 ms, released at 9 ms.
fn b2_reconcile(z_added: u64, z_capable_at: Option<u64>, floor: Option<u64>) -> Reconcile {
    use nv_stx_metadata::records::binding_settings::CLEARED_AT_CAP;
    use nv_stx_metadata::records::node_md_capabilities::absent_bound_of;
    let (record, rows) = b2_world(z_added, z_capable_at);
    let bound = absent_bound_of(Some((&record, 3)), &rows, CLEARED_AT_CAP, Some(&X), floor);
    let (absent_after_ns, late) = crate::exec::bench_replay::bound_of(&bound, 5);
    Reconcile {
        release_ns: 9_000_000,
        absent_after_ns,
        late,
        mark_window_ns: 5_000_000,
        ..first_pass()
    }
}

/// S6.23 (b2), the XO's test (i), nv-stx5's exact sequence: X acks a PUT of brand-new key k (order 7 ms) and crashes
/// (released); Z, a (b2) core, is added under the S6.23 floor (2 ms) at 8 ms, advertised but not yet holding a lease,
/// so the md.cleared_at gate is closed; Y's DELETE of k (no current version: the blind DELETE) at 9 ms writes no order
/// stamp but marks the bucket; Z becomes capable at 10 ms; X returns. Z, added after the answer, is left out of X's
/// bound (Y's 1 ms + 5 ms = 6 ms < 7 ms: the absent head alone would let k publish), but the bucket's mark (9 ms + the
/// 5 ms window > 7 ms) holds it: k stays deleted through both passes, its record kept (never withdrawn, never
/// dropped), counted held_unresolved. CONTROL: the same world with no mark publishes k (`s623_b2_med2_...`).
#[test]
fn s623_b2_nv_stx5_sequence_an_unstamped_delete_under_a_late_join_keeps_k_deleted() {
    use nv_stx_metadata::records::binding_settings::CLEARED_AT_CAP;
    use nv_stx_metadata::records::node_md_capabilities::capability_gate_of;
    let carriers = || vec![meta(BUCKET, b"k", 1, 7_000_000)];
    let reader = job_of(meta(BUCKET, b"k", 1, 100));
    let mem = Mem::default();
    unversioned_bucket(&mem, &reader.ctx);
    // Z added at 8 ms, no lease yet: the gate Y's DELETE reads is closed
    let (record, rows) = b2_world(tso_ms(8), None);
    let gate = capability_gate_of(Some((&record, 3)), &rows, CLEARED_AT_CAP, None);
    assert!(
        !gate.all_capable,
        "Z advertised with no lease is not counted"
    );
    let stamp = b2_stamp_over(gate);
    assert_eq!(
        stamp,
        nv_stx_object_io::pipeline::delete::OrderStamp::Closed { mark_window_ms: 5 }
    );
    // Y's DELETE of k at 9 ms: no stamp, the 204 answered, the bucket marked in the same transaction
    assert!(!blind_delete(&mem, &reader.ctx, b"k", stamp, tso_ms(9)).unwrap());
    assert_eq!(head_of(&mem, &reader.ctx, b"k"), None, "no stamped head");
    assert_eq!(mark_of(&mem, &reader.ctx), Some(tso_ms(9)));
    // Z capable at 10 ms; X returns: Z is left out of k's bound (added after the answer)
    let rc = b2_reconcile(tso_ms(8), Some(10), Some(tso_ms(2)));
    assert_eq!(rc.absent_after_at(7_000_000), 6_000_000, "Z left out for k");
    assert_eq!(
        rc.absent_after_at(8_000_000),
        15_000_000,
        "Z counts from its add on"
    );
    let (r1, counts, r2) = x_returns_with(&mem, rc, &carriers);
    assert_eq!((r1.held, r1.held_unresolved), (0, 1));
    assert_eq!(
        counts,
        FinalCounts {
            held_unresolved: 1,
            ..FinalCounts::default()
        }
    );
    assert_eq!((r2.published, r2.held_unresolved), (0, 1));
    assert_eq!(object_of(&mem, &reader, b"k"), None, "k stays deleted");
    assert_eq!(
        ReplayPort::marker(&released(&mem, later_start()), &reader).unwrap(),
        MarkerState::Absent,
        "k kept, never withdrawn"
    );
}

/// S6.23 (b2), the XO's test (ii), MED-2 with NO DELETE: X acks k (7 ms) and crashes; Z is added under the floor at
/// 8 ms and becomes capable at 10 ms; nobody deletes k. X returns: Z, added after the answer, is left out of k's bound
/// and no mark exists, so k publishes in the second pass and reads back (200) with its acked bytes. DENY (the MED-2
/// hole the floor closes): the same Z counted as an (a) member (no floor, or no `added_tso`) bounds k at 10 + 5 ms, so
/// k is held and never reads back.
#[test]
fn s623_b2_med2_a_late_join_with_no_delete_lets_k_read_back() {
    let carriers = || vec![meta(BUCKET, b"k", 1, 7_000_000)];
    let reader = job_of(meta(BUCKET, b"k", 1, 100));
    let mem = Mem::default();
    unversioned_bucket(&mem, &reader.ctx);
    let (r1, counts, r2) = x_returns_with(
        &mem,
        b2_reconcile(tso_ms(8), Some(10), Some(tso_ms(2))),
        &carriers,
    );
    assert_eq!((r1.held, r1.held_unresolved), (1, 0));
    assert_eq!(counts.late_published, 1);
    assert_eq!((r2.published, r2.held_unresolved), (1, 0));
    assert_eq!(object_of(&mem, &reader, b"k"), acked(1), "k reads back");
    assert_eq!(mark_of(&mem, &reader.ctx), None);
    // DENY: no floor (Z counted as before (b2)), or Z with no added_tso: k held, never published
    for rc in [
        b2_reconcile(tso_ms(8), Some(10), None),
        b2_reconcile(0, Some(10), Some(tso_ms(2))),
    ] {
        assert_eq!(rc.absent_after_at(7_000_000), 15_000_000);
        let mem = Mem::default();
        unversioned_bucket(&mem, &reader.ctx);
        let (_, _, r2) = x_returns_with(&mem, rc, &carriers);
        assert_eq!((r2.published, r2.held_unresolved), (0, 1));
        assert_eq!(object_of(&mem, &reader, b"k"), None);
    }
    // a late member not capable yet that is NOT left out (added before the answer) holds it
    let early = b2_reconcile(tso_ms(6), None, Some(tso_ms(2)));
    assert_eq!(early.absent_after_at(7_000_000), i64::MAX);
}

/// S6.23 (b2), nv-stx5's rate limit: under a closed gate (window 5 ms) the first unstamped DELETE in the bucket marks
/// it (20 ms); a second within the window (22 ms) writes nothing (the mark stays at 20 ms); one at the window's edge
/// (25 ms) raises it. A carrier answered at 21 ms, before the unmarked 22 ms DELETE of its key, is still held
/// (20 + 5 > 21), never published over that DELETE; one answered at 31 ms, past the raised mark's window, publishes.
#[test]
fn s623_b2_the_mark_is_rate_limited_yet_a_carrier_in_its_window_is_held() {
    use nv_stx_object_io::pipeline::delete::OrderStamp;
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    let mem = Mem::default();
    unversioned_bucket(&mem, &reader.ctx);
    let closed = OrderStamp::Closed { mark_window_ms: 5 };
    assert!(!blind_delete(&mem, &reader.ctx, b"k1", closed, tso_ms(20)).unwrap());
    assert_eq!(mark_of(&mem, &reader.ctx), Some(tso_ms(20)));
    let _ = mem.counts();
    assert!(!blind_delete(&mem, &reader.ctx, b"k2", closed, tso_ms(22)).unwrap());
    assert_eq!(
        mark_of(&mem, &reader.ctx),
        Some(tso_ms(20)),
        "within the window: nothing written"
    );
    assert_eq!(mem.counts().1, 0, "nothing committed");
    assert!(!blind_delete(&mem, &reader.ctx, b"k3", closed, tso_ms(25)).unwrap());
    assert_eq!(
        mark_of(&mem, &reader.ctx),
        Some(tso_ms(25)),
        "at the edge: raised"
    );
    // X returns (the gate open long ago, so only the mark decides)
    let carriers = || {
        vec![
            meta(BUCKET, b"k2", 2, 21_000_000),
            meta(BUCKET, b"k4", 4, 31_000_000),
        ]
    };
    let rc = Reconcile {
        release_ns: 40_000_000,
        ..first_pass()
    };
    let (_, _, r2) = x_returns_with(&mem, rc, &carriers);
    assert_eq!((r2.published, r2.held_unresolved), (1, 1));
    assert_eq!(object_of(&mem, &reader, b"k2"), None, "held in the window");
    assert_eq!(object_of(&mem, &reader, b"k4"), acked(4));
}

/// S6.23 (b2), nv-stx5's "DeleteObjects under a closed gate marks": each DeleteObjects entry reaches storage as one key
/// DELETE (the lb fans the batch out), through the two arms `serve` takes: the version DELETE of a key with a current
/// version (`delete_commit_ordered`) and the blind DELETE of one without (`stamp_cleared`). Under a closed gate both
/// mark the bucket in their own transaction; the version DELETE's emptied head carries no stamp. ALLOW: under an open
/// gate (stamped) neither marks. A stored mark that does not decode refuses the DELETE (`MD_VALUE_MALFORMED`), never
/// skipped.
#[test]
fn s623_b2_delete_objects_entries_under_a_closed_gate_mark_the_bucket() {
    use nv_stx_object_io::pipeline::delete::OrderStamp;
    let reader = job_of(meta(BUCKET, b"k1", 1, 100));
    let closed = OrderStamp::Closed { mark_window_ms: 5 };
    // the version DELETE arm (k1, current version g9) alone
    let mem = Mem::default();
    unversioned_bucket(&mem, &reader.ctx);
    assert!(!x_deletes_k1_and_k2(&mem, &reader.ctx, closed, || Ok(closed), tso_ms(30)).unwrap());
    let k1 = head_of(&mem, &reader.ctx, b"k1").expect("k1's emptied head");
    assert!(k1.current.is_empty());
    assert_eq!(k1.cleared_at_tso, 0, "no stamp under a closed gate");
    assert_eq!(mark_of(&mem, &reader.ctx), Some(tso_ms(30)));
    // the blind DELETE arm alone
    let mem = Mem::default();
    unversioned_bucket(&mem, &reader.ctx);
    assert!(!blind_delete(&mem, &reader.ctx, b"k2", closed, tso_ms(31)).unwrap());
    assert_eq!(mark_of(&mem, &reader.ctx), Some(tso_ms(31)));
    // ALLOW: an open gate stamps and marks nothing
    let mem = Mem::default();
    unversioned_bucket(&mem, &reader.ctx);
    mem.membership_revision
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let open = OrderStamp::Gated {
        membership_revision: 1,
    };
    assert!(x_deletes_k1_and_k2(&mem, &reader.ctx, open, || Ok(open), tso_ms(32)).unwrap());
    assert_eq!(mark_of(&mem, &reader.ctx), None);
    // DENY: a stored mark that does not decode refuses the DELETE, nothing written
    let mem = Mem::default();
    unversioned_bucket(&mem, &reader.ctx);
    let key = {
        use nv_stx_metadata::authority::{RecordKey, UnstampedDeleteMarkKey};
        let sc = MetadataScope::from_verified(&reader.ctx, ScopePurpose::ObjectIo).unwrap();
        UnstampedDeleteMarkKey {
            bucket: tid(BUCKET),
        }
        .encode(&sc)
        .unwrap()
    };
    mem.rows
        .lock()
        .unwrap()
        .insert(key, (1, b"\xff\xff junk".to_vec()));
    let _ = mem.counts();
    let refused = blind_delete(&mem, &reader.ctx, b"k2", closed, tso_ms(33)).unwrap_err();
    assert_eq!(refused.code(), nv_stx_errors::md::MD_VALUE_MALFORMED);
    assert_eq!(mem.counts().1, 0, "nothing committed");
}
