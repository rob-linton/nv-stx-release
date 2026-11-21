//! S6.23 P1, the simulated world: a serial TiKV stand-in, one clock per node with bounded rate drift, and the sim nodes
//! that drive the real `NodeWindows`, `WriterLease` and membership join through their ports. Every outcome a client
//! could observe goes to the event log ([`Ev`]); the checker reads only that log.
//!
//! Serial model (stated): each port call is one atomic step of the store, so the interleavings inside one TiKV
//! transaction (a listing racing DeleteBucket's scan) are not explored here; CP-019's real-TiKV scenarios S42 and S43
//! cover those.
//!
//! Interleaving (slice 2): each node's process runs its operations on its own lane, a thread that runs only while it
//! holds the world's baton, so a run stays serial and seeded. Every port call (TSO, row read, rows, row write, lease
//! and membership CAS) is a yield point: a drawn operation of another node may be started on its idle lane (a
//! background round, a PUT, a GET or a DeleteBucket), the baton may pass to any lane with an operation in flight, and,
//! with faults, this node may be cut off (the call fails) or crash before the call or after it committed (its answer
//! lost). Every `sleep` of the real code also starts a background round on every idle lane (a node's refresh at most
//! once per `REFRESH` on its own clock), and every one-sync ack a read of its key through another node. One operation
//! per lane at a time: the tick thread of a node never runs alongside the same node's request (not modelled), and two
//! processes of one node never coexist (the pool's exclusive `flock`, SEAM-04 INV-PF-36).

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use nv_stx_cp_019_tikv_metadata::authority::{MemberActivity, ReleaseOutcome};
use nv_stx_cp_019_tikv_metadata::membership_audit::ReleaseAuditIds;
use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::records::cluster_membership::{
    ClusterMembership, MemberState, check_own_change, check_release, released_record,
};
use nv_stx_metadata::records::member_lease::{
    LeaseStep, MemberLease, acquire_step, rejoin_step, renew_step,
};
use nv_stx_metadata::records::node_window::NodeWindow;
use nv_stx_telemetry::audit::proto::TopMembershipStatus;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, NamespaceId, NodeId, TenantId};

use super::super::membership::{Join, MembershipPort};
use super::super::node_window::{
    LEASE, LEAVE_BOUND, MARGIN, NodeWindows, PendingPlaces, REFRESH, ROW_PERIOD, WindowClock,
    WindowPort,
};
use super::super::writer_lease::{
    DEFAULT_RENEW_MS, DEFAULT_TTL_MS, LeaseCas, LeasePort, WriterLease, renew_and_join,
};

/// A short lease (half the seeds) so a restarted process's one TTL wait ends within a run (`check_timing` holds).
const SHORT_TTL_MS: u32 = 4_000;
const SHORT_RENEW_MS: u32 = 1_500;
/// At a port-call yield: the chance (%) to start another node's drawn operation, and the faults (per mille).
const SPAWN_PCT: u64 = 30;
const CUT_PERMILLE: u64 = 2;
const CRASH_PERMILLE: u64 = 2;
/// S6.23 M3 (e): at a write port call that committed (membership CAS, lease acquire or renew, NodeWindow row write), the
/// chance (per mille) that its answer is lost and the caller, still running, gets an error instead
/// (`MD_AMBIGUOUS_COMMIT`, or a transport error after the commit: TiKV's real failure mode on these paths).
const AMBIGUOUS_PERMILLE: u64 = 6;
/// S6.23 M4: the same for an Active CAS (rarer than the other writes: most fall in the end's drain, where no fault is
/// drawn), so the fixed seeds reach its ambiguous commit.
const AMBIGUOUS_ACTIVE_PERMILLE: u64 = 150;

/// Buckets of the one namespace.
pub(super) const NB: u8 = 3;
/// Object keys; key `k` lives in bucket `k % NB`.
pub(super) const NK: u8 = 6;
/// Node slots: the first [`FIRST`] start at time 0, the rest join later.
pub(super) const SLOTS: usize = 4;
const FIRST: usize = 3;
/// What a read (or a DELETE) waits at most for the barrier (the product's is `READ_BARRIER`, 5 s).
const READ_BOUND: Duration = Duration::from_secs(1);

/// The bucket of `key`.
pub(super) fn bucket_of(key: u8) -> u8 {
    key % NB
}

fn bid(b: u8) -> BucketId {
    BucketId::from_bytes([0xB0 + b; 16]).unwrap()
}

fn node_id(i: usize) -> NodeId {
    NodeId::from_bytes([0x10 + u8::try_from(i).unwrap(); 16]).unwrap()
}

/// The slot of a node's 16 id bytes.
fn slot_of(node: &[u8]) -> usize {
    usize::from(node[0] - 0x10)
}

fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
}

fn md_err(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).build()
}

/// splitmix64: a fixed seed gives a fixed run (no wall clock, no threads).
pub(super) struct Rng(u64);

impl Rng {
    pub(super) fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub(super) fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// What a read returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Got {
    /// The published version (order `t`, value `vid`; a delete marker too).
    Value { t: u64, vid: u64 },
    /// Nothing published for the key.
    Absent,
    /// Retryable 503 (the barrier ran out, a read failed, the node is cut off).
    Unavailable,
    /// The bucket is Deleting.
    NoBucket,
}

/// One infrastructure audit record as the run logs it: (seq, member, releasing member, cluster epoch, N, status,
/// dropped).
pub(super) type AuditRow = (u64, usize, usize, u64, usize, i32, u64);

/// The history log: what clients and operators could observe, in serial order.
#[allow(dead_code)] // some fields are read only through Debug, in a failing seed's trace
#[derive(Clone, Debug)]
pub(super) enum Ev {
    /// A PUT (`del` false) or DELETE (`del` true) of `key` answered 200 with order `t`.
    Ack {
        node: usize,
        key: u8,
        t: u64,
        vid: u64,
        del: bool,
        one_sync: bool,
    },
    /// `vid` (order `t`) reached the published table.
    Publish {
        node: usize,
        key: u8,
        t: u64,
        vid: u64,
    },
    /// A GET of `key` admitted when the log held `admitted` events.
    Read {
        node: usize,
        key: u8,
        admitted: usize,
        got: Got,
        last: bool,
    },
    /// DeleteBucket committed (the bucket is Deleting).
    DeleteBucket {
        node: usize,
        bucket: u8,
    },
    /// The process died; with `media_lost` its pool's unpublished writes are gone.
    Crash {
        node: usize,
        media_lost: bool,
    },
    /// A planned stop (the real leave ran first).
    Stop {
        node: usize,
    },
    /// A process started (first join or restart; its replay ran first).
    Start {
        node: usize,
    },
    Partition {
        node: usize,
    },
    Heal {
        node: usize,
    },
    /// The membership record committed by `writer`: (slot, state, instance generation) per entry.
    Members {
        writer: usize,
        entries: Vec<(usize, i32, u64)>,
    },
    /// S6.23 M6a: `writer` released `victim` (the record committed with `entries` at cluster epoch `epoch`); its
    /// PROVISIONAL loss report named `pending` buckets. S6.23 M6b-1: the release's answer named its durable record's
    /// seq `audit_seq` on the infrastructure stream.
    Release {
        writer: usize,
        victim: usize,
        epoch: u64,
        pending: usize,
        entries: Vec<(usize, i32, u64)>,
        audit_seq: u64,
    },
    /// S6.23 M6b-1, written once after the run: the store's infrastructure audit stream as it holds it, (seq, member,
    /// releasing member, cluster epoch, N, status, dropped) per record in seq order.
    AuditStream {
        rows: Vec<AuditRow>,
    },
    /// S6.23 M6b-2: `node`'s start withdrew its acked write `vid` (option R-a: the membership fence refused it), its
    /// `Abandoned` marker committed.
    Withdraw {
        node: usize,
        vid: u64,
    },
    /// S6.23 M6b-2: `node`'s rejoin committed the FINAL record of its release at `epoch`, counting `dropped`, at seq
    /// `audit_seq`.
    Final {
        node: usize,
        epoch: u64,
        dropped: u64,
        audit_seq: u64,
    },
    /// S6.23 M4: `node`'s MemberLease row write committed at global time `at_us` (its answer may be lost), TTL
    /// `ttl_ms`.
    LeaseWrite {
        node: usize,
        at_us: u64,
        ttl_ms: u32,
    },
    /// S6.23 M4: `node`'s process asked for the other members' lease rows at global time `at_us` (its Active check's
    /// read; the clock it judges them by was read at the same instant).
    LeaseRead {
        node: usize,
        at_us: u64,
    },
    /// A coverage mark (no client outcome; the checker ignores it).
    Cov {
        node: usize,
        what: Cov,
    },
}

/// What a run reached, for the coverage floors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cov {
    /// A read passed the cross-node barrier from the leased cache (`fast_pass`).
    FastPass,
    /// A listing handshake waited `LEASE + MARGIN` or more after its `L′`.
    HandshakeLapsed,
    /// The q90 Q4 race: a refresh whose snapshot `C` predates another node's committed listing (`C` below that row
    /// write's `S`) published `seen` after that node's handshake read its `L′`.
    Q4Race,
    /// A restart held a bucket for a place its replay could not publish (`hold_replayed`).
    HoldReplayed,
    /// A listing write refused because its new bucket was Deleting (J1a).
    J1aRefused,
    /// A one-sync ack by a process whose lease acquire took over an older generation.
    AckAfterTakeover,
    /// A node crashed in the middle of an operation (before a port call, or after it committed).
    MidOpCrash,
    /// S6.23 M3 (e): a membership CAS committed and its caller got an error.
    AmbiguousMembership,
    /// S6.23 M3 (e): a lease acquire or renewal committed and its caller got an error.
    AmbiguousLease,
    /// S6.23 M3 (e): a NodeWindow row write committed and its caller got an error.
    AmbiguousRow,
    /// S6.23 M4: an Active CAS (Joining -> Active) committed and its caller got an error.
    AmbiguousActive,
    /// S6.23 M4: a read or DELETE refused while this Joining node saw an UNKNOWN (Declared-seeded, no live lease)
    /// member.
    UnknownRefused,
    /// S6.23 M6a: a released node's process re-acquired its fenced lease row at a new generation.
    Rejoined,
    /// S6.23 M6a (review HIGH-2): CP-019's membership fence refused a released process's publication.
    FenceRefused,
    /// S6.23 M6a: a start's replay kept a place the membership fence refused (not listed; the start does not rejoin).
    FencedLeft,
}

/// The store: one namespace's NodeWindow rows, the member lease rows, the membership record, the published objects
/// (last writer wins on the order `T`) and the bucket states.
#[derive(Default)]
struct Tikv {
    tso: u64,
    windows: BTreeMap<Vec<u8>, (NodeWindow, u64)>,
    leases: BTreeMap<[u8; 16], (MemberLease, u64)>,
    members: Option<(ClusterMembership, u64)>,
    objects: BTreeMap<u8, (u64, u64)>,
    deleting: [bool; NB as usize],
    /// S6.23 M6b-1: the infrastructure audit stream (CP-019 appends a release's record in its transaction): (member,
    /// releasing member, cluster epoch, N, status, dropped), seq = index + 1.
    audit: Vec<(usize, usize, u64, usize, i32, u64)>,
}

#[derive(Clone, Debug)]
struct Place {
    key: u8,
    floor: u64,
    /// The order TSO; 0 until stamped.
    t: u64,
    vid: u64,
    /// S6.23 M6a (review HIGH-2): the membership fence refused its publication in this process: kept on the pool (its
    /// record, for M6b), never retried by this process and never listed (product: `BenchAck::keep_fenced`, the
    /// replay's `left_fenced`).
    fenced: bool,
}

/// A node's local pool: the places of its writes not yet published. It survives a crash unless the media is lost.
#[derive(Default)]
pub(super) struct Pool(Mutex<Vec<Place>>);

impl Pool {
    fn lock(&self) -> MutexGuard<'_, Vec<Place>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl PendingPlaces for Pool {
    fn pending_in(&self, buckets: &BTreeSet<BucketId>) -> (BTreeSet<BucketId>, Option<u64>) {
        let mut busy = BTreeSet::new();
        let mut floor: Option<u64> = None;
        for p in self.lock().iter().filter(|p| !p.fenced) {
            let b = bid(bucket_of(p.key));
            if buckets.contains(&b) {
                busy.insert(b);
                floor = Some(floor.map_or(p.floor, |f| f.min(p.floor)));
            }
        }
        (busy, floor)
    }
}

/// One running process of a node.
#[derive(Clone)]
struct Proc {
    win: Arc<NodeWindows>,
    lease: Arc<WriterLease>,
    join: Join,
    port: Arc<Port>,
}

struct Slot {
    id: NodeId,
    /// Clock rate in per mille of the global time (bounded drift), and the boot offset.
    rate: u64,
    offset_us: u64,
    cut: AtomicBool,
    /// The newest TSO this process saw (the floor of a new place).
    seen: AtomicU64,
    pool: Arc<Pool>,
    proc_: Mutex<Option<Proc>>,
    started: AtomicBool,
    incarnation: AtomicU64,
    /// A PUT's `ensure_listed` is in flight; the `S` of the listing row write it committed (0: none yet) and the
    /// handshake's `L′` read after it (0: none yet), with this node's clock then (µs), for the Q4 race mark.
    listing: AtomicBool,
    list_s: AtomicU64,
    hs_l: AtomicU64,
    hs_at_us: AtomicU64,
    /// This node's clock (µs) at its tick thread's last refresh and last tick (paced at `REFRESH`, `ROW_PERIOD`).
    refreshed_us: AtomicU64,
    ticked_us: AtomicU64,
    /// S6.23 M6a: this node's clock (µs) at its last background renewal (paced in scenarios).
    renewed_us: AtomicU64,
    /// S6.23 M6b-2: acks a start withdrew whose records stay above the replay floor (it does not advance at a start
    /// that withdrew): the next start counts them again as found withdrawn. Survives a crash unless the media is lost.
    withdrawn: Mutex<Vec<u64>>,
}

/// How a run is set up.
#[derive(Clone, Copy, Debug)]
pub(super) struct Cfg {
    pub(super) seed: u64,
    pub(super) events: usize,
    /// Crash, media loss, partition and planned leave are drawn, between operations and at port calls.
    pub(super) faults: bool,
    /// Bite switch (sim driver only): a one-sync PUT skips the listing before its stamp.
    pub(super) skip_listing: bool,
    /// Mutation switch (sim store only): a refresh's `seen` publish stores the row write's own TSO `S` instead of its
    /// snapshot `C` (and `seen` never goes back down), the Q4 bug the oracle must catch.
    pub(super) mutate_seen: bool,
    /// S6.23 M4: each node's barrier is gated on its membership verdict while Joining (`NodeWindows::gate_on`), as
    /// the product start does. Off only for the seen-mutation bite test (module doc of `super`).
    pub(super) m4_gate: bool,
    /// S6.23 M6a: a scripted fate for node [`VICTIM`] (faults off, short lease, renewals paced), or none.
    pub(super) scenario: Scenario,
    /// S6.23 M6a: the record is created `created_on_empty` (a bed source naming no namespace); false: a normal bed,
    /// where only the per-victim rule releases.
    pub(super) created_on_empty: bool,
    /// Bite switch (sim store only): CP-019's membership fence is off, so a released process's publications commit.
    pub(super) no_member_fence: bool,
}

/// S6.23 M6a: the node a scenario scripts.
pub(super) const VICTIM: usize = 1;
/// S6.23 M6a: the event at which a scenario's victim crashes or is cut off, and (Partitioned) is healed.
const SCRIPT_AT: usize = 40;
const HEAL_AT: usize = 280;

/// S6.23 M6a: the scripted fate of [`VICTIM`] (a seeded node).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Scenario {
    /// No script: every fate is drawn.
    Random,
    /// It never boots: the others must reach Active after T.
    NeverBoots,
    /// It crashes at [`SCRIPT_AT`] and never returns.
    CrashForever,
    /// It crashes at [`SCRIPT_AT`] and returns in the end's drain (after its release).
    Returns,
    /// It is cut off at [`SCRIPT_AT`] (its process running) and healed at [`HEAL_AT`].
    Partitioned,
}

/// An operation run on a node's lane.
type Task = Box<dyn FnOnce(&World) + Send>;

/// The unwind payload of a crashed process's operation (no panic hook runs for it).
struct Crashed;

/// The baton: which lane runs (`None`: the driver), the operation queued per lane, and which lanes have one in flight.
struct Sched {
    turn: Option<usize>,
    task: Vec<Option<Task>>,
    active: Vec<bool>,
    quit: bool,
    failed: Option<String>,
}

pub(super) struct World {
    me: Weak<World>,
    cfg: Cfg,
    db: Mutex<Tikv>,
    now_us: AtomicU64,
    rng: Mutex<Rng>,
    log: Mutex<Vec<Ev>>,
    nodes: Vec<Slot>,
    holders: Vec<NodeId>,
    next_vid: AtomicU64,
    lease_ms: (u32, u32),
    sched: Mutex<Sched>,
    /// One per lane, then the driver's.
    wake: Vec<Condvar>,
    /// The end of the run: no fault and no new client operation at a yield.
    draining: AtomicBool,
}

/// A node's ports onto the store; every call is a yield point and fails while the node is cut off.
struct Port {
    w: Weak<World>,
    i: usize,
    /// This process's lease acquire replaced another generation's row.
    took_over: AtomicBool,
    /// S6.23 M6a: TiKV time (ms) of this process's last own lease write (0: none), CP-019's fence anchor.
    renewed_ms: AtomicU64,
}

impl Port {
    /// S6.23 M6a: notes a committed own lease write's TiKV time (CP-019 `note_own_lease_write`).
    fn noted(&self, w: &World, a: &LeaseCas) {
        if matches!(a, LeaseCas::Written { .. }) {
            self.renewed_ms
                .store(w.now_us.load(Ordering::Acquire) / 1000, Ordering::Release);
        }
    }

    /// One port call: the yield point first (another lane may run, a fault may land on this node), then the call
    /// unless the node is cut off, then possibly a crash with the call committed.
    fn call<T>(&self, f: impl FnOnce(&World) -> Result<T, NvStxError>) -> Result<T, NvStxError> {
        let w = self.w.upgrade().expect("world");
        w.yield_at(self.i);
        if w.cut(self.i) {
            return Err(md_err(md::MD_AUTHORITY_UNAVAILABLE));
        }
        let r = f(&w);
        if w.fault_drawn(CRASH_PERMILLE) {
            w.die(self.i);
        }
        r
    }

    /// [`Self::call`] for a write: with faults, a call that committed (`committed` of its answer) may answer an error
    /// to its caller, which keeps running (S6.23 M3 (e), the ambiguous commit), marked `cov`.
    fn write_call<T>(
        &self,
        cov: Cov,
        committed: impl FnOnce(&T) -> bool,
        f: impl FnOnce(&World) -> Result<T, NvStxError>,
    ) -> Result<T, NvStxError> {
        let r = self.call(f)?;
        let w = self.w.upgrade().expect("world");
        let permille = if cov == Cov::AmbiguousActive {
            AMBIGUOUS_ACTIVE_PERMILLE
        } else {
            AMBIGUOUS_PERMILLE
        };
        if committed(&r) && w.fault_drawn(permille) {
            w.cov(self.i, cov);
            // SEAM-20 INV-ERR-13: an ambiguous commit carries its reconcile reference (as CP-019 raises it)
            return Err(if w.below(2) == 0 {
                let commit = nv_stx_types::id::CommitId::from_bytes([0xAC; 16]).expect("non-zero");
                nv_stx_metadata::authority::ambiguous_commit(&commit)
            } else {
                md_err(md::MD_AUTHORITY_UNAVAILABLE)
            });
        }
        Ok(r)
    }
}

impl WindowPort for Port {
    fn tso(&self) -> Result<u64, NvStxError> {
        self.call(|w| {
            let t = w.next_tso();
            let s = &w.nodes[self.i];
            s.seen.fetch_max(t, Ordering::AcqRel);
            // the first TSO after this PUT's listing write is its handshake's L′
            if s.listing.load(Ordering::Acquire)
                && s.list_s.load(Ordering::Acquire) != 0
                && s.hs_l.load(Ordering::Acquire) == 0
            {
                s.hs_l.store(t, Ordering::Release);
                s.hs_at_us.store(us(w.node_now(self.i)), Ordering::Release);
            }
            Ok(t)
        })
    }
    fn read(
        &self,
        _: &NamespaceScope,
        node: NodeId,
    ) -> Result<Option<(NodeWindow, u64)>, NvStxError> {
        self.call(|w| Ok(w.db().windows.get(node.as_bytes().as_slice()).cloned()))
    }
    fn rows(&self, _: &NamespaceScope) -> Result<(u64, Vec<NodeWindow>), NvStxError> {
        self.call(|w| {
            let ts = w.next_tso();
            let rows = w.db().windows.values().map(|(r, _)| r.clone()).collect();
            Ok((ts, rows))
        })
    }
    fn write(
        &self,
        _: &NamespaceScope,
        row: &NodeWindow,
        expected: Option<u64>,
    ) -> Result<u64, NvStxError> {
        self.write_call(
            Cov::AmbiguousRow,
            |_| true,
            |w| {
                let mut db = w.db();
                let stored = db.windows.get(&row.node).cloned();
                if stored.as_ref().map(|(_, r)| *r) != expected {
                    return Err(md_err(md::MD_CONFLICT));
                }
                // J1a: a write that adds a bucket admits it only while the bucket is Active (atomic in this serial order)
                let refused = (0..NB).any(|b| {
                    let key = *bid(b).as_bytes();
                    db.deleting[usize::from(b)]
                        && row.lists(&key)
                        && !stored.as_ref().is_some_and(|(s, _)| s.lists(&key))
                });
                if refused {
                    drop(db);
                    w.cov(self.i, Cov::J1aRefused);
                    return Err(md_err(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND));
                }
                let mut row = row.clone();
                let stored_seen = stored.as_ref().map_or(0, |(s, _)| s.seen);
                // only a refresh raises `seen` (its snapshot C); a listing or a tick keeps the one last published
                let raced = row.seen > stored_seen && w.q4_race(self.i, row.seen);
                if w.cfg.mutate_seen {
                    if row.seen > stored_seen {
                        row.seen = row.s;
                    }
                    row.seen = row.seen.max(stored_seen);
                }
                let rev = expected.unwrap_or(0) + 1;
                db.windows.insert(row.node.clone(), (row.clone(), rev));
                drop(db);
                let s = &w.nodes[self.i];
                if s.listing.load(Ordering::Acquire) {
                    s.list_s.store(row.s, Ordering::Release);
                }
                if raced {
                    w.cov(self.i, Cov::Q4Race);
                }
                Ok(rev)
            },
        )
    }
}

fn us(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap()
}

fn lease_answer(db: &mut Tikv, node: NodeId, step: LeaseStep) -> LeaseCas {
    match step {
        LeaseStep::Write {
            row,
            revision,
            took_over,
        } => {
            let generation = row.generation;
            db.leases.insert(*node.as_bytes(), (row, revision));
            LeaseCas::Written {
                generation,
                revision,
                took_over,
            }
        }
        LeaseStep::Conflict => LeaseCas::Conflict,
        LeaseStep::Fenced => LeaseCas::Fenced,
    }
}

impl LeasePort for Port {
    fn acquire(
        &self,
        node: NodeId,
        instance: [u8; 16],
        ttl_ms: u32,
        renew_ms: u32,
    ) -> Result<LeaseCas, NvStxError> {
        self.write_call(
            Cov::AmbiguousLease,
            |a| matches!(a, LeaseCas::Written { .. }),
            |w| {
                let mut db = w.db();
                let stored = db.leases.get(node.as_bytes()).cloned();
                let step = acquire_step(
                    stored.as_ref().map(|(r, v)| (r, *v)),
                    node.as_bytes(),
                    &instance,
                    ttl_ms,
                    renew_ms,
                )
                .map_err(|_| md_err(md::MD_VALUE_MALFORMED))?;
                let a = lease_answer(&mut db, node, step);
                drop(db);
                w.lease_written(self.i, &a);
                self.noted(w, &a);
                if matches!(
                    a,
                    LeaseCas::Written {
                        took_over: true,
                        ..
                    }
                ) {
                    self.took_over.store(true, Ordering::Release);
                }
                Ok(a)
            },
        )
    }
    fn renew(
        &self,
        node: NodeId,
        instance: [u8; 16],
        generation: u64,
        expected: Option<u64>,
    ) -> Result<LeaseCas, NvStxError> {
        self.write_call(
            Cov::AmbiguousLease,
            |a| matches!(a, LeaseCas::Written { .. }),
            |w| {
                let mut db = w.db();
                let stored = db.leases.get(node.as_bytes()).cloned();
                let step = renew_step(
                    stored.as_ref().map(|(r, v)| (r, *v)),
                    &instance,
                    generation,
                    expected,
                )
                .map_err(|_| md_err(md::MD_VALUE_MALFORMED))?;
                let a = lease_answer(&mut db, node, step);
                drop(db);
                w.lease_written(self.i, &a);
                self.noted(w, &a);
                Ok(a)
            },
        )
    }
    // CP-019 `rejoin_member_with_final`: only while the node's entry is Fenced; the lease row and the FINAL record
    // over the node's last PROVISIONAL (once per epoch, else refused whole) in one atomic step
    fn rejoin(
        &self,
        node: NodeId,
        instance: [u8; 16],
        ttl_ms: u32,
        renew_ms: u32,
        counts: crate::exec::bench_replay::FinalCounts,
    ) -> Result<LeaseCas, NvStxError> {
        let dropped = counts.dropped;
        self.write_call(
            Cov::AmbiguousLease,
            |a| matches!(a, LeaseCas::Written { .. }),
            |w| {
                let mut db = w.db();
                let fenced = db.members.as_ref().is_some_and(|(r, _)| {
                    r.member(node.as_bytes())
                        .is_some_and(|m| m.member_state() == MemberState::Fenced)
                });
                if !fenced {
                    return Ok(LeaseCas::Fenced);
                }
                let stored = db.leases.get(node.as_bytes()).cloned();
                let step = rejoin_step(
                    stored.as_ref().map(|(r, v)| (r, *v)),
                    node.as_bytes(),
                    &instance,
                    ttl_ms,
                    renew_ms,
                )
                .map_err(|_| md_err(md::MD_VALUE_MALFORMED))?;
                // S6.23 M6b-2: the FINAL over the node's last PROVISIONAL, refused whole without one or once written
                let me = slot_of(node.as_bytes());
                let mut release = None;
                let mut finals = BTreeSet::new();
                for &(m, by, e, n, st, _) in &db.audit {
                    if m != me {
                        continue;
                    }
                    if st == TopMembershipStatus::Final as i32 {
                        finals.insert(e);
                    } else {
                        release = Some((by, e, n));
                    }
                }
                let final_of = match (&step, release) {
                    (LeaseStep::Write { .. }, None) => {
                        return Err(md_err(nv_stx_errors::err::ERR_FAILED_PREREQUISITE));
                    }
                    (LeaseStep::Write { .. }, Some((_, e, _))) if finals.contains(&e) => {
                        return Err(md_err(nv_stx_errors::err::ERR_FAILED_PREREQUISITE));
                    }
                    (LeaseStep::Write { .. }, Some(r)) => Some(r),
                    _ => None,
                };
                let a = lease_answer(&mut db, node, step);
                let fin = final_of.map(|(by, e, n)| {
                    db.audit
                        .push((me, by, e, n, TopMembershipStatus::Final as i32, dropped));
                    (e, db.audit.len() as u64)
                });
                drop(db);
                if let Some((epoch, audit_seq)) = fin {
                    w.push(Ev::Final {
                        node: me,
                        epoch,
                        dropped,
                        audit_seq,
                    });
                }
                w.lease_written(self.i, &a);
                self.noted(w, &a);
                w.cov(self.i, Cov::Rejoined);
                self.took_over.store(true, Ordering::Release);
                Ok(a)
            },
        )
    }
}

impl MembershipPort for Port {
    fn read(&self) -> Result<Option<(ClusterMembership, u64)>, NvStxError> {
        self.call(|w| Ok(w.db().members.clone()))
    }
    fn put(
        &self,
        writer: NodeId,
        expected: Option<u64>,
        new: &ClusterMembership,
    ) -> Result<u64, NvStxError> {
        // S6.23 M4: only the Active CAS writes the writer's own entry Active
        let activating = new
            .member(writer.as_bytes())
            .is_some_and(|m| m.member_state() == MemberState::Active);
        self.write_call(
            if activating {
                Cov::AmbiguousActive
            } else {
                Cov::AmbiguousMembership
            },
            |_| true,
            |w| {
                let rev = {
                    let mut db = w.db();
                    if db.members.as_ref().map(|(_, r)| *r) != expected {
                        return Err(md_err(md::MD_CONFLICT));
                    }
                    // M8, the rule CP-019's CAS applies: a writer changes only its own entry
                    check_own_change(db.members.as_ref().map(|(m, _)| m), new, writer.as_bytes())
                        .map_err(|_| md_err(md::MD_SCOPE_VIOLATION))?;
                    let rev = expected.unwrap_or(0) + 1;
                    db.members = Some((new.clone(), rev));
                    rev
                };
                let entries = new
                    .members
                    .iter()
                    .map(|m| (slot_of(&m.node), m.state, m.instance_generation))
                    .collect();
                w.push(Ev::Members {
                    writer: self.i,
                    entries,
                });
                Ok(rev)
            },
        )
    }
    fn leases(&self, nodes: &[NodeId]) -> Result<Vec<Option<MemberLease>>, NvStxError> {
        // the caller read its clock just before this call, at this global instant (no yield in between)
        let w = self.w.upgrade().expect("world");
        w.push(Ev::LeaseRead {
            node: self.i,
            at_us: w.now_us.load(Ordering::Acquire),
        });
        self.call(|w| {
            let db = w.db();
            Ok(nodes
                .iter()
                .map(|n| db.leases.get(n.as_bytes()).map(|(r, _)| r.clone()))
                .collect())
        })
    }
    // TiKV time is the global time
    fn activity(&self, nodes: &[NodeId]) -> Result<(u64, Vec<MemberActivity>), NvStxError> {
        self.call(|w| {
            let db = w.db();
            let acts = nodes.iter().map(|n| activity_of(&db, n)).collect();
            Ok((w.now_us.load(Ordering::Acquire) / 1000, acts))
        })
    }
    // CP-019 `release_member`'s rule (`release_apply`) over the serial store: one atomic step
    fn release(
        &self,
        writer: NodeId,
        victim: NodeId,
        expected: u64,
        seen: &MemberActivity,
        _ids: &ReleaseAuditIds,
    ) -> Result<ReleaseOutcome, NvStxError> {
        self.write_call(
            Cov::AmbiguousMembership,
            |o| matches!(o, ReleaseOutcome::Released { .. }),
            |w| {
                let mut db = w.db();
                let Some((old, rev)) = db.members.clone() else {
                    return Ok(ReleaseOutcome::Changed);
                };
                let now = activity_of(&db, &victim);
                if rev != expected || now.revisions() != seen.revisions() {
                    return Ok(ReleaseOutcome::Changed);
                }
                // the per-victim rule over the rows read in the step, never the observer's word
                if !nv_stx_cp_019_tikv_metadata::authority::release_allowed(
                    old.created_on_empty,
                    now.lease.is_some(),
                    now.windows.iter().any(Option::is_some),
                    nv_stx_cp_019_tikv_metadata::authority::windowless_unlisted(
                        &old,
                        victim.as_bytes(),
                    ),
                ) {
                    return Ok(ReleaseOutcome::NotAllowed);
                }
                let fenced_at = now.lease.as_ref().map_or(0, |(r, _)| r.generation);
                let Some(new) = released_record(&old, victim.as_bytes(), fenced_at) else {
                    return Ok(ReleaseOutcome::Changed);
                };
                check_release(&old, &new, writer.as_bytes(), victim.as_bytes())
                    .map_err(|_| md_err(md::MD_SCOPE_VIOLATION))?;
                db.members = Some((new.clone(), rev + 1));
                if let Some((r, lrev)) = db.leases.get_mut(victim.as_bytes()) {
                    r.fenced_at_generation = r.generation;
                    *lrev += 1;
                }
                db.tso += 1;
                let s = db.tso;
                let mut pending = 0;
                if let Some((r, wrev)) = db.windows.get_mut(victim.as_bytes().as_slice()) {
                    pending = r.buckets.len();
                    *r = r.settled_by_release(s);
                    *wrev += 1;
                }
                // S6.23 M6b-1: the PROVISIONAL record, in the same atomic step
                db.audit.push((
                    slot_of(victim.as_bytes()),
                    slot_of(writer.as_bytes()),
                    new.cluster_epoch,
                    pending,
                    TopMembershipStatus::Provisional as i32,
                    0,
                ));
                let audit_seq = db.audit.len() as u64;
                drop(db);
                w.push(Ev::Release {
                    writer: self.i,
                    victim: slot_of(victim.as_bytes()),
                    epoch: new.cluster_epoch,
                    pending,
                    entries: new
                        .members
                        .iter()
                        .map(|m| (slot_of(&m.node), m.state, m.instance_generation))
                        .collect(),
                    audit_seq,
                });
                Ok(ReleaseOutcome::Released {
                    cluster_epoch: new.cluster_epoch,
                    pending_buckets: pending,
                    audit_seq,
                })
            },
        )
    }

    // q162 C1: CP-019's `add_pending_bucket` rule over the serial store (nothing in the sim calls it before C2)
    fn add_pending_bucket(
        &self,
        writer: NodeId,
        bucket: BucketId,
        expected: u64,
    ) -> Result<nv_stx_cp_019_tikv_metadata::authority::PendingAddOutcome, NvStxError> {
        self.call(|w| {
            let mut db = w.db();
            let (out, new) = nv_stx_cp_019_tikv_metadata::authority::pending_bucket_step(
                db.members.as_ref().map(|(r, rev)| (r, *rev)),
                writer.as_bytes(),
                bucket.as_bytes(),
                expected,
            )?;
            if let Some(new) = new {
                db.members = Some((new, expected + 1));
            }
            Ok(out)
        })
    }
}

/// S6.23 M6a: `node`'s lease row and window row with their revisions, as the store holds them.
fn activity_of(db: &Tikv, node: &NodeId) -> MemberActivity {
    MemberActivity {
        lease: db.leases.get(node.as_bytes()).cloned(),
        windows: vec![db.windows.get(node.as_bytes().as_slice()).cloned()],
    }
}

/// A node's CLOCK_BOOTTIME stand-in: `offset + global * rate / 1000`. A sleep advances the global time and runs
/// background steps of every live node.
struct Clock {
    w: Weak<World>,
    i: usize,
}

impl WindowClock for Clock {
    fn now(&self) -> Duration {
        self.w.upgrade().expect("world").node_now(self.i)
    }
    fn sleep(&self, d: Duration) {
        self.w.upgrade().expect("world").sleep(self.i, d);
    }
}

impl World {
    pub(super) fn new(cfg: Cfg) -> Arc<Self> {
        let mut rng = Rng::new(cfg.seed);
        let nodes: Vec<Slot> = (0..SLOTS)
            .map(|i| Slot {
                id: node_id(i),
                rate: 900 + rng.below(201),
                offset_us: rng.below(10_000_000),
                cut: AtomicBool::new(false),
                seen: AtomicU64::new(0),
                pool: Arc::new(Pool::default()),
                proc_: Mutex::new(None),
                started: AtomicBool::new(false),
                incarnation: AtomicU64::new(0),
                listing: AtomicBool::new(false),
                list_s: AtomicU64::new(0),
                hs_l: AtomicU64::new(0),
                hs_at_us: AtomicU64::new(0),
                refreshed_us: AtomicU64::new(0),
                ticked_us: AtomicU64::new(0),
                renewed_us: AtomicU64::new(0),
                withdrawn: Mutex::new(Vec::new()),
            })
            .collect();
        // the bed's holders: the first nodes, and a late node seeded or not (it then adds its own entry)
        let holders = (0..SLOTS)
            .filter(|i| *i < FIRST || rng.below(2) == 0)
            .map(node_id)
            .collect();
        let lease_ms = if cfg.scenario == Scenario::Random && rng.below(2) == 0 {
            (DEFAULT_TTL_MS, DEFAULT_RENEW_MS)
        } else {
            (SHORT_TTL_MS, SHORT_RENEW_MS)
        };
        Arc::new_cyclic(|me| Self {
            me: me.clone(),
            cfg,
            db: Mutex::new(Tikv::default()),
            now_us: AtomicU64::new(0),
            rng: Mutex::new(rng),
            log: Mutex::new(Vec::new()),
            nodes,
            holders,
            next_vid: AtomicU64::new(1),
            lease_ms,
            sched: Mutex::new(Sched {
                turn: None,
                task: (0..SLOTS).map(|_| None).collect(),
                active: vec![false; SLOTS],
                quit: false,
                failed: None,
            }),
            wake: (0..=SLOTS).map(|_| Condvar::new()).collect(),
            draining: AtomicBool::new(false),
        })
    }

    fn db(&self) -> MutexGuard<'_, Tikv> {
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sched(&self) -> MutexGuard<'_, Sched> {
        self.sched.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn next_tso(&self) -> u64 {
        let mut db = self.db();
        db.tso += 1;
        db.tso
    }

    fn push(&self, e: Ev) {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(e);
    }

    fn cov(&self, node: usize, what: Cov) {
        self.push(Ev::Cov { node, what });
    }

    /// S6.23 M4: logs a committed lease row write of node `i`.
    fn lease_written(&self, i: usize, a: &LeaseCas) {
        if matches!(a, LeaseCas::Written { .. }) {
            self.push(Ev::LeaseWrite {
                node: i,
                at_us: self.now_us.load(Ordering::Acquire),
                ttl_ms: self.lease_ms.0,
            });
        }
    }

    fn log_len(&self) -> usize {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    pub(super) fn log(&self) -> Vec<Ev> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn below(&self, n: u64) -> u64 {
        self.rng
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .below(n)
    }

    fn chance(&self, pct: u64) -> bool {
        self.below(100) < pct
    }

    fn node_now(&self, i: usize) -> Duration {
        let s = &self.nodes[i];
        Duration::from_micros(s.offset_us + self.now_us.load(Ordering::Acquire) * s.rate / 1000)
    }

    /// A drawn fault at a port call (faults on, not while draining).
    fn fault_drawn(&self, permille: u64) -> bool {
        self.cfg.faults && !self.draining.load(Ordering::Acquire) && self.below(1000) < permille
    }

    /// Whether node `b`'s refresh publishing snapshot `c` lands after another node's handshake `L′` whose listing
    /// committed above `c` (the q90 Q4 race, [`Cov::Q4Race`]).
    fn q4_race(&self, b: usize, c: u64) -> bool {
        self.nodes.iter().enumerate().any(|(a, s)| {
            a != b
                && s.listing.load(Ordering::Acquire)
                && s.hs_l.load(Ordering::Acquire) != 0
                && c < s.list_s.load(Ordering::Acquire)
        })
    }

    // ---- the baton ----

    /// Lane `k`'s thread: runs each operation queued on it while it holds the baton, then hands the baton on.
    fn worker(&self, k: usize) {
        loop {
            let task = {
                let mut st = self.sched();
                loop {
                    if st.quit {
                        return;
                    }
                    if st.turn == Some(k)
                        && let Some(t) = st.task[k].take()
                    {
                        break t;
                    }
                    st = self.wake[k]
                        .wait(st)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            };
            let r = catch_unwind(AssertUnwindSafe(|| task(self)));
            let mut st = self.sched();
            st.active[k] = false;
            if let Err(p) = r
                && !p.is::<Crashed>()
            {
                let what = p
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_string()))
                    .unwrap_or_default();
                st.failed = Some(format!("lane {k} panicked: {what}"));
                st.quit = true;
                self.wake.iter().for_each(Condvar::notify_all);
                return;
            }
            let next = self.draw_lane(&st);
            self.hand(&mut st, next);
        }
    }

    /// A lane with an operation in flight, drawn; `None` (the driver) when there is none.
    fn draw_lane(&self, st: &Sched) -> Option<usize> {
        let live: Vec<usize> = (0..SLOTS).filter(|k| st.active[*k]).collect();
        (!live.is_empty()).then(|| live[usize::try_from(self.below(live.len() as u64)).unwrap()])
    }

    fn hand(&self, st: &mut Sched, to: Option<usize>) {
        st.turn = to;
        self.wake[to.unwrap_or(SLOTS)].notify_one();
    }

    /// Lane `me` passes the baton to a drawn lane in flight (itself included) and returns once it has it back.
    fn switch(&self, me: usize) {
        let mut st = self.sched();
        let next = self.draw_lane(&st);
        if next == Some(me) {
            return;
        }
        self.hand(&mut st, next);
        while st.turn != Some(me) {
            if st.quit {
                drop(st);
                resume_unwind(Box::new(Crashed));
            }
            st = self.wake[me]
                .wait(st)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Queues `t` on lane `j` when it has nothing in flight; it runs when the baton reaches it.
    fn spawn(&self, j: usize, t: Task) -> bool {
        let mut st = self.sched();
        if st.active[j] {
            return false;
        }
        st.task[j] = Some(t);
        st.active[j] = true;
        true
    }

    /// The driver: runs `tasks` on their lanes (all idle) and returns once no lane has anything in flight.
    fn on_lanes(&self, tasks: Vec<(usize, Task)>) {
        if tasks.is_empty() {
            return;
        }
        for (j, t) in tasks {
            assert!(self.spawn(j, t), "lane {j} busy at a driver step");
        }
        let mut st = self.sched();
        let next = self.draw_lane(&st);
        self.hand(&mut st, next);
        while st.turn.is_some() && !st.quit {
            st = self.wake[SLOTS]
                .wait(st)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn on_lane(&self, i: usize, t: impl FnOnce(&World) + Send + 'static) {
        self.on_lanes(vec![(i, Box::new(t))]);
    }

    /// The yield point before a port call of node `i`: maybe another node's drawn operation starts on its idle lane;
    /// with faults, node `i` may be cut off or crash; then the baton may pass.
    fn yield_at(&self, i: usize) {
        if !self.draining.load(Ordering::Acquire) && self.chance(SPAWN_PCT) {
            self.spawn_drawn(i);
        }
        if self.fault_drawn(CUT_PERMILLE) {
            self.set_cut(i, true);
        }
        if self.fault_drawn(CRASH_PERMILLE) {
            self.die(i);
        }
        self.switch(i);
    }

    /// Node `i`'s process crashes in the middle of an operation (its media lost with the usual chance): the operation
    /// ends here.
    fn die(&self, i: usize) -> ! {
        let lost = self.chance(15);
        if self.crash(i, lost) {
            self.cov(i, Cov::MidOpCrash);
        }
        resume_unwind(Box::new(Crashed))
    }

    fn spawn_drawn(&self, i: usize) {
        let j = usize::try_from(self.below(SLOTS as u64)).unwrap();
        let key = u8::try_from(self.below(u64::from(NK))).unwrap();
        let kind = self.below(100);
        if j == i || self.proc_of(j).is_none() {
            return;
        }
        let t: Task = match kind {
            0..=59 => Box::new(move |w| w.bg_round(j)),
            60..=79 => Box::new(move |w| w.put(j, key)),
            80..=94 => Box::new(move |w| w.read(j, key, false)),
            _ => Box::new(move |w| w.delete_bucket(j, bucket_of(key))),
        };
        self.spawn(j, t);
    }

    /// A sleep of node `i`: the time advances, every idle lane with a process starts a background round (a busy one may
    /// publish: its publisher is another thread), then the baton may pass.
    fn sleep(&self, i: usize, d: Duration) {
        let rate = self.nodes[i].rate;
        self.now_us
            .fetch_add((us(d) * 1000).div_ceil(rate), Ordering::AcqRel);
        for j in 0..SLOTS {
            if self.proc_of(j).is_some()
                && !self.spawn(j, Box::new(move |w| w.bg_round(j)))
                && self.chance(30)
            {
                let _ = self.publish_one(j);
            }
        }
        self.switch(i);
    }

    fn proc_of(&self, i: usize) -> Option<Proc> {
        self.nodes[i]
            .proc_
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn cut(&self, i: usize) -> bool {
        self.nodes[i].cut.load(Ordering::Acquire)
    }

    /// One step of node `j`'s background threads, each drawn: a publication, a tick and a refresh (at most one per
    /// `ROW_PERIOD` and per `REFRESH` on the node's clock, the tick thread's pace; a late one is drawn), a renewal.
    fn bg_round(&self, j: usize) {
        let Some(p) = self.proc_of(j) else { return };
        if self.chance(30) {
            self.publish_one(j);
        }
        let now = us(self.node_now(j));
        let ticked = &self.nodes[j].ticked_us;
        if now >= ticked.load(Ordering::Acquire) + us(ROW_PERIOD) && self.chance(80) {
            ticked.store(now, Ordering::Release);
            p.win.tick(&*self.nodes[j].pool, due());
        }
        let last = &self.nodes[j].refreshed_us;
        if now >= last.load(Ordering::Acquire) + us(REFRESH) && self.chance(80) {
            last.store(now, Ordering::Release);
            p.win.refresh(&scope(), &*self.nodes[j].pool);
        }
        // S6.23 M6a: a scenario paces renewals on the node's clock as the product does (a starved renewal is a
        // silent member, released after T)
        let renewed = &self.nodes[j].renewed_us;
        let paced = self.cfg.scenario != Scenario::Random
            && now >= renewed.load(Ordering::Acquire) + u64::from(self.lease_ms.1) * 1000;
        if paced || self.chance(3) {
            renewed.store(now, Ordering::Release);
            self.renew(j);
        }
    }

    /// Starts (first join, or restart after a crash or stop) node `i`: a new process, its replay (the pool's stamped
    /// places publish; unstamped ones were never answered), then `ready` and the settle, then the lease and the join.
    fn start(&self, i: usize) {
        let s = &self.nodes[i];
        let inc = s.incarnation.fetch_add(1, Ordering::AcqRel) + 1;
        let port = Arc::new(Port {
            w: self.me.clone(),
            i,
            took_over: AtomicBool::new(false),
            renewed_ms: AtomicU64::new(0),
        });
        let clock: Arc<dyn WindowClock> = Arc::new(Clock {
            w: self.me.clone(),
            i,
        });
        let win = Arc::new(NodeWindows::with_clock(
            s.id,
            port.clone(),
            Arc::clone(&clock),
        ));
        let mut instance = [0u8; 16];
        instance[0] = 0x40 + u8::try_from(i).unwrap();
        instance[8..].copy_from_slice(&inc.to_be_bytes());
        let lease = Arc::new(
            WriterLease::with_clock(
                true,
                s.id,
                instance,
                self.lease_ms.0,
                self.lease_ms.1,
                clock,
            )
            .require_join(),
        );
        let join = Join {
            port: port.clone(),
            holders: self.holders.clone(),
            empty: self.cfg.created_on_empty,
            create: true,
            // the sim's own T (harness hook, never product config): twice the TTL, above the TTL stretched by the
            // slowest clock (900 per mille), the B2 rule at the sim's drift
            release_after: Duration::from_millis(2 * u64::from(self.lease_ms.0)),
            // q163 = B: the sim keeps no pending bucket list, so nothing is ever due; its own (never product) timeout
            unblock_after: Duration::MAX,
            // the sim drains nobody
            pending: None,
            windowless: None,
            demote: None,
        };
        // S6.23 M4: the window's barrier waits on the membership while this process is Joining
        if self.cfg.m4_gate {
            win.gate_on(Arc::clone(&lease));
        }
        s.seen.store(0, Ordering::Release);
        s.listing.store(false, Ordering::Release);
        s.pool.lock().retain(|p| p.t != 0);
        // a new process tries every kept place again
        for p in s.pool.lock().iter_mut() {
            p.fenced = false;
        }
        while self.publish_one(i) {}
        // S6.23 M6b-2 (option R-a): a place the membership fence refused is withdrawn (its Abandoned marker, which the
        // fence admits), never published late; one cut off from the store stays fenced (the withdrawal failed)
        let mut withdrew = 0u64;
        if !self.cut(i) {
            let fenced: Vec<u64> = s
                .pool
                .lock()
                .iter()
                .filter(|p| p.fenced)
                .map(|p| p.vid)
                .collect();
            for vid in fenced {
                s.pool.lock().retain(|q| q.vid != vid);
                s.withdrawn
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(vid);
                self.push(Ev::Withdraw { node: i, vid });
                withdrew += 1;
            }
        }
        // a place the replay could not publish keeps its bucket listed for a later start (`hold_replayed`); S6.23 M6a: a
        // place still fenced is kept but not listed, and the start does not rejoin
        let (fenced, held): (Vec<Place>, Vec<Place>) =
            s.pool.lock().iter().cloned().partition(|p| p.fenced);
        let held: BTreeSet<BucketId> = held.iter().map(|p| bid(bucket_of(p.key))).collect();
        if !fenced.is_empty() {
            self.cov(i, Cov::FencedLeft);
        }
        // S6.23 M6b-2: what the replay dropped (withdrawn now, or still above the floor from an earlier start)
        let dropped = {
            let mut w = s.withdrawn.lock().unwrap_or_else(PoisonError::into_inner);
            let n = w.len() as u64;
            // the replay floor advances at a start that withdrew nothing and left nothing unpublished
            if withdrew == 0 && held.is_empty() && fenced.is_empty() {
                w.clear();
            }
            n
        };
        if !held.is_empty() {
            self.cov(i, Cov::HoldReplayed);
        } else if fenced.is_empty() {
            // S6.23 M6a: a replay that left nothing unpublished may rejoin over a fenced row (M6b-2: with its FINAL)
            lease.allow_rejoin(crate::exec::bench_replay::FinalCounts {
                dropped,
                ..Default::default()
            });
        }
        win.hold_replayed(held);
        win.ready();
        win.settle(&[scope()], &*s.pool);
        *s.proc_.lock().unwrap_or_else(PoisonError::into_inner) = Some(Proc {
            win,
            lease,
            join,
            port,
        });
        s.started.store(true, Ordering::Release);
        self.push(Ev::Start { node: i });
        self.renew(i);
    }

    fn renew(&self, i: usize) {
        if let Some(p) = self.proc_of(i) {
            renew_and_join(&p.lease, &*p.port, Some(&p.join));
            p.lease.note_lapse();
        }
    }

    /// Publishes node `i`'s oldest stamped place; `false` when there is none or it cannot publish now.
    fn publish_one(&self, i: usize) -> bool {
        let s = &self.nodes[i];
        let Some(p) = s
            .pool
            .lock()
            .iter()
            .filter(|p| p.t != 0 && !p.fenced)
            .min_by_key(|p| p.t)
            .cloned()
        else {
            return false;
        };
        if !self.publish(i, p.key, p.t, p.vid) {
            // S6.23 M6a: the membership fence's refusal keeps the place, never retried by this process (no yield since
            // the publication's step, so the fence reads what it read)
            let renewed_ms = self.renewed_ms(i);
            if self.fenced_now(i, renewed_ms, &self.db()) {
                if let Some(q) = s.pool.lock().iter_mut().find(|q| q.vid == p.vid) {
                    q.fenced = true;
                }
                return true;
            }
            return false;
        }
        s.pool.lock().retain(|q| q.vid != p.vid);
        if let Some(pr) = self.proc_of(i) {
            pr.win.finished();
        }
        true
    }

    /// Last writer wins on `t`; refused while the node is cut off or the bucket is Deleting.
    fn publish(&self, i: usize, key: u8, t: u64, vid: u64) -> bool {
        if self.cut(i) {
            return false;
        }
        // S6.23 M6a (review HIGH-2): CP-019's membership fence on the commit, on TiKV time (the global time): no read
        // within L of this process's own last lease write, else its own lease row; fenced (released) refuses. A start's
        // replay runs before its lease (no anchor): it always reads
        let renewed_ms = self.renewed_ms(i);
        {
            let mut db = self.db();
            if db.deleting[usize::from(bucket_of(key))] {
                return false;
            }
            if self.fenced_now(i, renewed_ms, &db) {
                drop(db);
                self.cov(i, Cov::FenceRefused);
                return false;
            }
            if db.objects.get(&key).is_none_or(|(old, _)| *old < t) {
                db.objects.insert(key, (t, vid));
            }
        }
        self.push(Ev::Publish {
            node: i,
            key,
            t,
            vid,
        });
        true
    }

    /// S6.23 M6a: the TiKV time (ms) of node `i`'s running process's own last lease write (0: none, or no process: a
    /// start's replay runs before its lease).
    fn renewed_ms(&self, i: usize) -> u64 {
        self.proc_of(i)
            .map_or(0, |p| p.port.renewed_ms.load(Ordering::Acquire))
    }

    /// S6.23 M6a (review HIGH-2): CP-019's membership fence over `db` for node `i` whose process's anchor is
    /// `renewed_ms`: fresh (within L of it, TiKV time) admits with no read; else its own lease row fenced refuses.
    fn fenced_now(&self, i: usize, renewed_ms: u64, db: &Tikv) -> bool {
        let fresh_ms = super::super::membership::self_fence_bound_ms(self.lease_ms.0);
        let now_ms = self.now_us.load(Ordering::Acquire) / 1000;
        !self.cfg.no_member_fence
            && (renewed_ms == 0 || now_ms.saturating_sub(renewed_ms) >= fresh_ms)
            && db
                .leases
                .get(self.nodes[i].id.as_bytes())
                .is_some_and(|(r, _)| r.fenced_at_generation != 0)
    }

    fn tso_of(&self, p: &Proc) -> Option<u64> {
        WindowPort::tso(&*p.port).ok()
    }

    /// A two-sync write: stamped, published, then answered.
    fn two_sync(&self, i: usize, p: &Proc, key: u8, vid: u64, del: bool) {
        let Some(t) = self.tso_of(p) else { return };
        if self.publish(i, key, t, vid) {
            self.push(Ev::Ack {
                node: i,
                key,
                t,
                vid,
                del,
                one_sync: false,
            });
        }
    }

    /// A PUT: lease held and joined, then the place, the listing (`ensure_listed`), the stamp, the ack check; a
    /// failed listing or no lease takes two-sync.
    fn put(&self, i: usize, key: u8) {
        let Some(p) = self.proc_of(i) else { return };
        let b = bucket_of(key);
        // the admission reads the bucket record (Active), so a cut-off node answers nothing
        if self.cut(i) || self.db().deleting[usize::from(b)] {
            return;
        }
        let vid = self.next_vid.fetch_add(1, Ordering::AcqRel);
        let s = &self.nodes[i];
        let pool = &s.pool;
        if !p.lease.held_for_ack() {
            return self.two_sync(i, &p, key, vid, false);
        }
        let floor = s.seen.load(Ordering::Acquire);
        pool.lock().push(Place {
            key,
            floor,
            t: 0,
            vid,
            fenced: false,
        });
        s.list_s.store(0, Ordering::Release);
        s.hs_l.store(0, Ordering::Release);
        s.listing.store(true, Ordering::Release);
        let listed = self.cfg.skip_listing || p.win.ensure_listed(&scope(), bid(b), &**pool);
        s.listing.store(false, Ordering::Release);
        if s.hs_l.load(Ordering::Acquire) != 0
            && us(self.node_now(i)) >= s.hs_at_us.load(Ordering::Acquire) + us(LEASE + MARGIN)
        {
            self.cov(i, Cov::HandshakeLapsed);
        }
        if !listed {
            pool.lock().retain(|q| q.vid != vid);
            return self.two_sync(i, &p, key, vid, false);
        }
        let Some(t) = self.tso_of(&p) else {
            pool.lock().retain(|q| q.vid != vid);
            return;
        };
        if let Some(q) = pool.lock().iter_mut().find(|q| q.vid == vid) {
            q.t = t;
        }
        if !p.lease.held_for_ack() {
            // answered outcome unknown (no ack); the record still publishes
            p.lease.note_ack_lapse();
            return;
        }
        self.push(Ev::Ack {
            node: i,
            key,
            t,
            vid,
            del: false,
            one_sync: true,
        });
        if p.port.took_over.load(Ordering::Acquire) {
            self.cov(i, Cov::AckAfterTakeover);
        }
        // the client reads its write back through another node (the cross-node read S1 is about)
        let j = (i + 1 + usize::try_from(self.below(SLOTS as u64 - 1)).unwrap()) % SLOTS;
        if self.proc_of(j).is_some() {
            self.spawn(j, Box::new(move |w| w.read(j, key, false)));
        }
    }

    /// A DELETE of `key`: the cross-node barrier, then a two-sync delete marker.
    fn delete_object(&self, i: usize, key: u8) {
        let Some(p) = self.proc_of(i) else { return };
        if self.cut(i) || !self.barrier(i, &p, bucket_of(key)) {
            return;
        }
        let vid = self.next_vid.fetch_add(1, Ordering::AcqRel);
        self.two_sync(i, &p, key, vid, true);
    }

    /// The real cross-node barrier (`hold_for`, which tries `fast_pass` first: asked here too, with no yield between,
    /// to mark a cache pass).
    fn barrier(&self, i: usize, p: &Proc, b: u8) -> bool {
        if p.lease.serving_refusal().is_some_and(|n| !n.is_empty()) {
            self.cov(i, Cov::UnknownRefused);
        }
        if p.win.fast_pass(&scope(), bid(b)) {
            self.cov(i, Cov::FastPass);
        }
        p.win
            .hold_for(&scope(), bid(b), READ_BOUND, &|d| self.sleep(i, d))
    }

    /// A GET of `key`: this node's own earlier pending writes of the key first (the sim's stand-in for
    /// `wait_read_async`), then the real cross-node barrier, then the published table.
    pub(super) fn read(&self, i: usize, key: u8, last: bool) {
        let Some(p) = self.proc_of(i) else { return };
        let admitted = self.log_len();
        let got = self.read_inner(i, &p, key);
        self.push(Ev::Read {
            node: i,
            key,
            admitted,
            got,
            last,
        });
    }

    fn read_inner(&self, i: usize, p: &Proc, key: u8) -> Got {
        let pool = &self.nodes[i].pool;
        let mine: Vec<u64> = pool
            .lock()
            .iter()
            .filter(|q| q.key == key && q.t != 0)
            .map(|q| q.vid)
            .collect();
        let mut waited = Duration::ZERO;
        while pool.lock().iter().any(|q| mine.contains(&q.vid)) {
            if waited >= READ_BOUND {
                return Got::Unavailable;
            }
            self.sleep(i, ROW_PERIOD);
            waited += ROW_PERIOD;
        }
        let b = bucket_of(key);
        if !self.barrier(i, p, b) || self.cut(i) {
            return Got::Unavailable;
        }
        let db = self.db();
        if db.deleting[usize::from(b)] {
            return Got::NoBucket;
        }
        db.objects
            .get(&key)
            .map_or(Got::Absent, |(t, vid)| Got::Value { t: *t, vid: *vid })
    }

    /// DeleteBucket as J1b: this node's own gate (no pending place of the bucket), then, in one serial step, the
    /// bucket locked, every other node's row scanned fresh, refused if one lists it, else Deleting.
    fn delete_bucket(&self, i: usize, b: u8) {
        if self.proc_of(i).is_none() || self.cut(i) {
            return;
        }
        if self.nodes[i]
            .pool
            .lock()
            .iter()
            .any(|q| bucket_of(q.key) == b)
        {
            return;
        }
        {
            let mut db = self.db();
            let own = self.nodes[i].id.as_bytes().to_vec();
            let key = *bid(b).as_bytes();
            if db.deleting[usize::from(b)]
                || db
                    .windows
                    .values()
                    .any(|(r, _)| r.node != own && r.lists(&key))
            {
                return;
            }
            db.deleting[usize::from(b)] = true;
        }
        self.push(Ev::DeleteBucket { node: i, bucket: b });
    }

    /// The process of node `i` dies; `true` when one was running.
    fn crash(&self, i: usize, media_lost: bool) -> bool {
        let s = &self.nodes[i];
        s.listing.store(false, Ordering::Release);
        if s.proc_
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .is_none()
        {
            return false;
        }
        if media_lost {
            s.pool.lock().clear();
            s.withdrawn
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
        }
        self.push(Ev::Crash {
            node: i,
            media_lost,
        });
        true
    }

    /// A planned stop: the real leave (it waits up to `LEAVE_BOUND` for pending places), then the process ends.
    fn leave(&self, i: usize) {
        let Some(p) = self.proc_of(i) else { return };
        p.win.leave(&*self.nodes[i].pool, LEAVE_BOUND);
        *self.nodes[i]
            .proc_
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.push(Ev::Stop { node: i });
    }

    fn set_cut(&self, i: usize, cut: bool) {
        if self.nodes[i].cut.swap(cut, Ordering::AcqRel) != cut {
            self.push(if cut {
                Ev::Partition { node: i }
            } else {
                Ev::Heal { node: i }
            });
        }
    }

    /// One drawn event (time first advances 0..120 ms), run on its node's lane; operations other lanes start at its
    /// yield points finish before the next event.
    fn step(&self) {
        self.now_us.fetch_add(self.below(120_000), Ordering::AcqRel);
        let i = usize::try_from(self.below(SLOTS as u64)).unwrap();
        let key = u8::try_from(self.below(u64::from(NK))).unwrap();
        let f = self.cfg.faults;
        let live = self.proc_of(i).is_some();
        match self.below(100) {
            0..=21 => self.on_lane(i, move |w| w.put(i, key)),
            22..=31 => self.on_lane(i, move |w| {
                let _ = w.publish_one(i);
            }),
            32..=51 => self.on_lane(i, move |w| w.read(i, key, false)),
            52..=56 => self.on_lane(i, move |w| w.delete_object(i, key)),
            57..=64 => self.on_lane(i, move |w| {
                if let Some(p) = w.proc_of(i) {
                    p.win.tick(&*w.nodes[i].pool, due());
                }
            }),
            65..=72 => self.on_lane(i, move |w| {
                if let Some(p) = w.proc_of(i) {
                    p.win.refresh(&scope(), &*w.nodes[i].pool);
                }
            }),
            73..=80 => self.on_lane(i, move |w| w.renew(i)),
            81 => self.on_lane(i, move |w| w.delete_bucket(i, bucket_of(key))),
            82..=84 if f => {
                let lost = self.chance(15);
                self.crash(i, lost);
            }
            // a restart may begin while the node is cut off (its replay then cannot publish: `hold_replayed`)
            85..=88 if !live && !self.held_down(i, false) => self.on_lane(i, move |w| w.start(i)),
            89..=90 if f => self.set_cut(i, true),
            91..=94 if !self.held_down(i, false) => self.set_cut(i, false),
            95 if f => self.on_lane(i, move |w| w.leave(i)),
            _ => self.background(),
        }
    }

    /// A background round on every lane with a process.
    fn background(&self) {
        let tasks: Vec<(usize, Task)> = (0..SLOTS)
            .filter(|j| self.proc_of(*j).is_some())
            .map(|j| -> (usize, Task) { (j, Box::new(move |w: &World| w.bg_round(j))) })
            .collect();
        self.on_lanes(tasks);
    }

    fn failed(&self) -> bool {
        self.sched().quit
    }

    /// S6.23 M6a: whether node `i` is kept down (not started, not healed) by the scenario, in the run (`drain` false)
    /// or the end's drain.
    fn held_down(&self, i: usize, drain: bool) -> bool {
        i == VICTIM
            && match self.cfg.scenario {
                Scenario::Random => false,
                Scenario::NeverBoots | Scenario::CrashForever => true,
                Scenario::Returns | Scenario::Partitioned => !drain,
            }
    }

    /// S6.23 M6a: the scenario's scripted event before drawn event `n`.
    fn script(&self, n: usize) {
        match (self.cfg.scenario, n) {
            (Scenario::CrashForever | Scenario::Returns, SCRIPT_AT) => {
                self.crash(VICTIM, false);
            }
            (Scenario::Partitioned, SCRIPT_AT) => self.set_cut(VICTIM, true),
            (Scenario::Partitioned, HEAL_AT) => {
                self.set_cut(VICTIM, false);
                self.on_lane(VICTIM, move |w| w.renew(VICTIM));
            }
            _ => {}
        }
    }

    /// The run: one thread per lane, the first nodes start, `events` drawn events, then the end (no fault and no new
    /// client operation at a yield): every node healed and (re)started, every pool drained, leases renewed and rows
    /// refreshed; with no faults, a last read of every live key on every node. A panic on a lane fails the run.
    pub(super) fn run(&self) {
        struct Quit<'a>(&'a World);
        impl Drop for Quit<'_> {
            fn drop(&mut self) {
                self.0.sched().quit = true;
                self.0.wake.iter().for_each(Condvar::notify_all);
            }
        }
        std::thread::scope(|sc| {
            for k in 0..SLOTS {
                sc.spawn(move || self.worker(k));
            }
            let _quit = Quit(self);
            self.drive();
        });
        if let Some(f) = self.sched().failed.take() {
            panic!("seed {:#x}: {f}", self.cfg.seed);
        }
        // S6.23 M6b-1: the store's audit stream, for the checker's P1
        let rows = self
            .db()
            .audit
            .iter()
            .enumerate()
            .map(|(i, &(m, by, e, n, st, d))| (i as u64 + 1, m, by, e, n, st, d))
            .collect();
        self.push(Ev::AuditStream { rows });
    }

    fn drive(&self) {
        for i in 0..FIRST {
            if !(self.cfg.scenario == Scenario::NeverBoots && i == VICTIM) {
                self.on_lane(i, move |w| w.start(i));
            }
        }
        for n in 0..self.cfg.events {
            if self.failed() {
                return;
            }
            self.script(n);
            self.step();
        }
        self.draining.store(true, Ordering::Release);
        for i in 0..SLOTS {
            self.set_cut(i, false);
            let started = self.nodes[i].started.load(Ordering::Acquire);
            if (started || !self.cfg.faults)
                && self.proc_of(i).is_none()
                && !self.held_down(i, true)
            {
                self.on_lane(i, move |w| w.start(i));
            }
        }
        for _ in 0..4 {
            self.now_us.fetch_add(200_000, Ordering::AcqRel);
            for i in 0..SLOTS {
                self.on_lane(i, move |w| {
                    while w.publish_one(i) {}
                    w.renew(i);
                    if let Some(p) = w.proc_of(i) {
                        p.win.tick(&*w.nodes[i].pool, due());
                        p.win.refresh(&scope(), &*w.nodes[i].pool);
                    }
                });
            }
        }
        if !self.cfg.faults {
            for i in 0..SLOTS {
                for key in 0..NK {
                    self.on_lane(i, move |w| w.read(i, key, true));
                }
            }
        }
    }
}

/// A tick's `now` far past any real `written` instant: every row that lists buckets is due (the product's
/// `ROW_PERIOD`/`ROW_HEARTBEAT` pacing is real-time `Instant`, so the sim draws ticks instead of pacing them).
fn due() -> Instant {
    Instant::now() + Duration::from_secs(3600)
}
