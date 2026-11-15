//! S6.23 P1, the simulated world: a serial TiKV stand-in, one clock per node with bounded rate drift, and the sim nodes
//! that drive the real `NodeWindows`, `WriterLease` and membership join through their ports. Every outcome a client
//! could observe goes to the event log ([`Ev`]); the checker reads only that log.
//!
//! Serial model (stated): each port call is one atomic step of the store, so the interleavings inside one TiKV
//! transaction (a listing racing DeleteBucket's scan) are not explored here; CP-019's real-TiKV scenarios S42 and S43
//! cover those. What does interleave: every `sleep` of the real code (the listing handshake, the read barrier's
//! re-reads, a planned leave, a join's back-off) runs background steps of every live node (publications, ticks,
//! refreshes, lease renewals) before the caller resumes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::records::cluster_membership::{ClusterMembership, check_own_change};
use nv_stx_metadata::records::member_lease::{LeaseStep, MemberLease, acquire_step, renew_step};
use nv_stx_metadata::records::node_window::NodeWindow;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, NamespaceId, NodeId, TenantId};

use super::super::membership::{Join, MembershipPort};
use super::super::node_window::{
    LEAVE_BOUND, NodeWindows, PendingPlaces, ROW_PERIOD, WindowClock, WindowPort,
};
use super::super::writer_lease::{
    DEFAULT_RENEW_MS, DEFAULT_TTL_MS, LeaseCas, LeasePort, WriterLease, renew_and_join,
};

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
}

#[derive(Clone, Debug)]
struct Place {
    key: u8,
    floor: u64,
    /// The order TSO; 0 until stamped.
    t: u64,
    vid: u64,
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
        for p in self.lock().iter() {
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
}

/// How a run is set up.
#[derive(Clone, Copy, Debug)]
pub(super) struct Cfg {
    pub(super) seed: u64,
    pub(super) events: usize,
    /// Crash, media loss, partition and planned leave are drawn.
    pub(super) faults: bool,
    /// Bite switch (sim driver only): a one-sync PUT skips the listing before its stamp.
    pub(super) skip_listing: bool,
}

pub(super) struct World {
    me: Weak<World>,
    cfg: Cfg,
    db: Mutex<Tikv>,
    now_us: AtomicU64,
    rng: Mutex<Rng>,
    log: Mutex<Vec<Ev>>,
    in_bg: AtomicBool,
    nodes: Vec<Slot>,
    holders: Vec<NodeId>,
    next_vid: AtomicU64,
}

/// A node's ports onto the store; every call fails while the node is cut off.
struct Port {
    w: Weak<World>,
    i: usize,
}

impl Port {
    fn world(&self) -> Result<Arc<World>, NvStxError> {
        let w = self.w.upgrade().expect("world");
        if w.nodes[self.i].cut.load(Ordering::Acquire) {
            return Err(md_err(md::MD_AUTHORITY_UNAVAILABLE));
        }
        Ok(w)
    }
}

impl WindowPort for Port {
    fn tso(&self) -> Result<u64, NvStxError> {
        let w = self.world()?;
        let t = w.next_tso();
        w.nodes[self.i].seen.fetch_max(t, Ordering::AcqRel);
        Ok(t)
    }
    fn read(
        &self,
        _: &NamespaceScope,
        node: NodeId,
    ) -> Result<Option<(NodeWindow, u64)>, NvStxError> {
        Ok(self
            .world()?
            .db()
            .windows
            .get(node.as_bytes().as_slice())
            .cloned())
    }
    fn rows(&self, _: &NamespaceScope) -> Result<(u64, Vec<NodeWindow>), NvStxError> {
        let w = self.world()?;
        let ts = w.next_tso();
        let rows = w.db().windows.values().map(|(r, _)| r.clone()).collect();
        Ok((ts, rows))
    }
    fn write(
        &self,
        _: &NamespaceScope,
        row: &NodeWindow,
        expected: Option<u64>,
    ) -> Result<u64, NvStxError> {
        let w = self.world()?;
        let mut db = w.db();
        let stored = db.windows.get(&row.node).cloned();
        if stored.as_ref().map(|(_, r)| *r) != expected {
            return Err(md_err(md::MD_CONFLICT));
        }
        // J1a: a write that adds a bucket admits it only while the bucket is Active (atomic in this serial order)
        for b in 0..NB {
            let key = *bid(b).as_bytes();
            if db.deleting[usize::from(b)]
                && row.lists(&key)
                && !stored.as_ref().is_some_and(|(s, _)| s.lists(&key))
            {
                return Err(md_err(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND));
            }
        }
        let rev = expected.unwrap_or(0) + 1;
        db.windows.insert(row.node.clone(), (row.clone(), rev));
        Ok(rev)
    }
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
        let w = self.world()?;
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
        Ok(lease_answer(&mut db, node, step))
    }
    fn renew(
        &self,
        node: NodeId,
        instance: [u8; 16],
        generation: u64,
        expected: Option<u64>,
    ) -> Result<LeaseCas, NvStxError> {
        let w = self.world()?;
        let mut db = w.db();
        let stored = db.leases.get(node.as_bytes()).cloned();
        let step = renew_step(
            stored.as_ref().map(|(r, v)| (r, *v)),
            &instance,
            generation,
            expected,
        )
        .map_err(|_| md_err(md::MD_VALUE_MALFORMED))?;
        Ok(lease_answer(&mut db, node, step))
    }
}

impl MembershipPort for Port {
    fn read(&self) -> Result<Option<(ClusterMembership, u64)>, NvStxError> {
        Ok(self.world()?.db().members.clone())
    }
    fn put(
        &self,
        writer: NodeId,
        expected: Option<u64>,
        new: &ClusterMembership,
    ) -> Result<u64, NvStxError> {
        let w = self.world()?;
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
            })
            .collect();
        // the bed's holders: the first nodes, and a late node seeded or not (it then adds its own entry)
        let holders = (0..SLOTS)
            .filter(|i| *i < FIRST || rng.below(2) == 0)
            .map(node_id)
            .collect();
        Arc::new_cyclic(|me| Self {
            me: me.clone(),
            cfg,
            db: Mutex::new(Tikv::default()),
            now_us: AtomicU64::new(0),
            rng: Mutex::new(rng),
            log: Mutex::new(Vec::new()),
            in_bg: AtomicBool::new(false),
            nodes,
            holders,
            next_vid: AtomicU64::new(1),
        })
    }

    fn db(&self) -> MutexGuard<'_, Tikv> {
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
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

    fn sleep(&self, i: usize, d: Duration) {
        let us = u64::try_from(d.as_micros()).unwrap();
        let rate = self.nodes[i].rate;
        self.now_us
            .fetch_add((us * 1000).div_ceil(rate), Ordering::AcqRel);
        self.background();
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

    /// One step of every live node's background threads, each drawn: a publication, a tick, a refresh, a renewal. Not
    /// re-entered: a sleep inside it (a join's back-off) only advances the time.
    fn background(&self) {
        if self.in_bg.swap(true, Ordering::AcqRel) {
            return;
        }
        for j in 0..SLOTS {
            let Some(p) = self.proc_of(j) else { continue };
            if self.chance(30) {
                self.publish_one(j);
            }
            if self.chance(50) {
                p.win.tick(&*self.nodes[j].pool, due());
            }
            if self.chance(50) {
                p.win.refresh(&scope(), &*self.nodes[j].pool);
            }
            if self.chance(3) {
                self.renew(j);
            }
        }
        self.in_bg.store(false, Ordering::Release);
    }

    /// Starts (first join, or restart after a crash or stop) node `i`: a new process, its replay (the pool's stamped
    /// places publish; unstamped ones were never answered), then `ready` and the settle, then the lease and the join.
    fn start(&self, i: usize) {
        let s = &self.nodes[i];
        let inc = s.incarnation.fetch_add(1, Ordering::AcqRel) + 1;
        let port = Arc::new(Port {
            w: self.me.clone(),
            i,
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
                DEFAULT_TTL_MS,
                DEFAULT_RENEW_MS,
                clock,
            )
            .require_join(),
        );
        let join = Join {
            port: port.clone(),
            holders: self.holders.clone(),
            empty: true,
        };
        s.seen.store(0, Ordering::Release);
        s.pool.lock().retain(|p| p.t != 0);
        while self.publish_one(i) {}
        // a place the replay could not publish keeps its bucket listed for a later start (`hold_replayed`)
        let held: BTreeSet<BucketId> = s
            .pool
            .lock()
            .iter()
            .map(|p| bid(bucket_of(p.key)))
            .collect();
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
            .filter(|p| p.t != 0)
            .min_by_key(|p| p.t)
            .cloned()
        else {
            return false;
        };
        if !self.publish(i, p.key, p.t, p.vid) {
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
        {
            let mut db = self.db();
            if db.deleting[usize::from(bucket_of(key))] {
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

    fn tso_of(&self, i: usize) -> Option<u64> {
        let p = self.proc_of(i)?;
        WindowPort::tso(&*p.port).ok()
    }

    /// A two-sync write: stamped, published, then answered.
    fn two_sync(&self, i: usize, key: u8, vid: u64, del: bool) {
        let Some(t) = self.tso_of(i) else { return };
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
        let pool = &self.nodes[i].pool;
        if !p.lease.held_for_ack() {
            return self.two_sync(i, key, vid, false);
        }
        let floor = self.nodes[i].seen.load(Ordering::Acquire);
        pool.lock().push(Place {
            key,
            floor,
            t: 0,
            vid,
        });
        let listed = self.cfg.skip_listing || p.win.ensure_listed(&scope(), bid(b), &**pool);
        if !listed {
            pool.lock().retain(|q| q.vid != vid);
            return self.two_sync(i, key, vid, false);
        }
        let Some(t) = self.tso_of(i) else {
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
    }

    /// A DELETE of `key`: the cross-node barrier, then a two-sync delete marker.
    fn delete_object(&self, i: usize, key: u8) {
        let Some(p) = self.proc_of(i) else { return };
        if self.cut(i)
            || !p
                .win
                .hold_for(&scope(), bid(bucket_of(key)), READ_BOUND, &|d| {
                    self.sleep(i, d)
                })
        {
            return;
        }
        let vid = self.next_vid.fetch_add(1, Ordering::AcqRel);
        self.two_sync(i, key, vid, true);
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
        if !p
            .win
            .hold_for(&scope(), bid(b), READ_BOUND, &|d| self.sleep(i, d))
            || self.cut(i)
        {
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

    fn crash(&self, i: usize, media_lost: bool) {
        if self.nodes[i]
            .proc_
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .is_none()
        {
            return;
        }
        if media_lost {
            self.nodes[i].pool.lock().clear();
        }
        self.push(Ev::Crash {
            node: i,
            media_lost,
        });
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

    /// One drawn event (time first advances 0..120 ms).
    fn step(&self) {
        self.now_us.fetch_add(self.below(120_000), Ordering::AcqRel);
        let i = usize::try_from(self.below(SLOTS as u64)).unwrap();
        let key = u8::try_from(self.below(u64::from(NK))).unwrap();
        let f = self.cfg.faults;
        let live = self.proc_of(i).is_some();
        match self.below(100) {
            0..=21 => self.put(i, key),
            22..=31 => {
                let _ = self.publish_one(i);
            }
            32..=51 => self.read(i, key, false),
            52..=56 => self.delete_object(i, key),
            57..=64 => {
                if let Some(p) = self.proc_of(i) {
                    p.win.tick(&*self.nodes[i].pool, due());
                }
            }
            65..=72 => {
                if let Some(p) = self.proc_of(i) {
                    p.win.refresh(&scope(), &*self.nodes[i].pool);
                }
            }
            73..=80 => self.renew(i),
            81 => self.delete_bucket(i, bucket_of(key)),
            82..=84 if f => {
                let lost = self.chance(15);
                self.crash(i, lost);
            }
            85..=88 if !live && !self.cut(i) => self.start(i),
            89..=90 if f => self.set_cut(i, true),
            91..=94 => self.set_cut(i, false),
            95 if f => self.leave(i),
            _ => self.background(),
        }
    }

    /// The run: the first nodes start, `events` drawn events, then the end: every node healed and (re)started, every
    /// pool drained, leases renewed and rows refreshed; with no faults, a last read of every live key on every node.
    pub(super) fn run(&self) {
        for i in 0..FIRST {
            self.start(i);
        }
        for _ in 0..self.cfg.events {
            self.step();
        }
        for i in 0..SLOTS {
            self.set_cut(i, false);
            let started = self.nodes[i].started.load(Ordering::Acquire);
            if (started || !self.cfg.faults) && self.proc_of(i).is_none() {
                self.start(i);
            }
        }
        for _ in 0..4 {
            self.now_us.fetch_add(200_000, Ordering::AcqRel);
            for i in 0..SLOTS {
                while self.publish_one(i) {}
                self.renew(i);
                if let Some(p) = self.proc_of(i) {
                    p.win.tick(&*self.nodes[i].pool, due());
                    p.win.refresh(&scope(), &*self.nodes[i].pool);
                }
            }
        }
        if !self.cfg.faults {
            for i in 0..SLOTS {
                for key in 0..NK {
                    self.read(i, key, true);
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
