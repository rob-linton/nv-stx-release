//! q90 Q4: the read cache, its lease and the writer's handshake (`node_window`, I-Q4), on two or three nodes over one
//! metadata map keyed by (namespace, node), with a manual CLOCK_BOOTTIME. Every DENY test is the race the XO
//! plan-check named; each goes red with its check removed (named on the test).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::records::node_window::NodeWindow;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, NamespaceId, NodeId, TenantId};

use super::node_window::{LEASE, MARGIN, NodeWindows, PendingPlaces, WindowClock, WindowPort};

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
}

fn bucket(n: u8) -> BucketId {
    BucketId::from_bytes([n; 16]).unwrap()
}

#[derive(Default)]
struct Inner {
    tso: u64,
    rows: BTreeMap<[u8; 16], (NodeWindow, u64)>,
}

/// Every node's row of one namespace, with TiKV's revision rule; TSOs count up by 10 from 100. A node's writes can be
/// held at a gate (a commit in flight) until the test opens it.
#[derive(Default)]
struct SharedPort {
    inner: Mutex<Inner>,
    calls: AtomicUsize,
    /// Nodes whose next write waits, and whether one is waiting there now.
    gate: Mutex<(HashSet<[u8; 16]>, bool)>,
    gate_cv: Condvar,
    /// Runs once, inside the `n`-th TSO read from now (another thread's step at that exact point).
    tso_hook: Mutex<Option<(usize, TsoHook)>>,
}

/// A step run inside one TSO read.
type TsoHook = Box<dyn FnOnce() + Send>;

impl SharedPort {
    fn new() -> Arc<Self> {
        let p = Self::default();
        p.inner.lock().unwrap().tso = 100;
        Arc::new(p)
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
    fn row(&self, node: u8) -> Option<NodeWindow> {
        self.inner
            .lock()
            .unwrap()
            .rows
            .get(&[node; 16])
            .map(|(w, _)| w.clone())
    }
    fn hold_writes_of(&self, node: u8) {
        self.gate.lock().unwrap().0.insert([node; 16]);
    }
    /// Blocks until a held write is waiting at the gate.
    fn await_held(&self) {
        let mut g = self.gate.lock().unwrap();
        while !g.1 {
            g = self.gate_cv.wait(g).unwrap();
        }
    }
    fn open(&self) {
        self.gate.lock().unwrap().0.clear();
        self.gate_cv.notify_all();
    }
}

impl WindowPort for SharedPort {
    fn tso(&self) -> Result<u64, NvStxError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let due = {
            let mut h = self.tso_hook.lock().unwrap();
            match h.as_mut() {
                Some((n, _)) if *n > 1 => {
                    *n -= 1;
                    None
                }
                Some(_) => h.take().map(|(_, f)| f),
                None => None,
            }
        };
        if let Some(f) = due {
            f();
        }
        let mut i = self.inner.lock().unwrap();
        i.tso += 10;
        Ok(i.tso)
    }
    fn read(
        &self,
        _ns: &NamespaceScope,
        node: NodeId,
    ) -> Result<Option<(NodeWindow, u64)>, NvStxError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .inner
            .lock()
            .unwrap()
            .rows
            .get(node.as_bytes())
            .cloned())
    }
    fn rows(&self, _ns: &NamespaceScope) -> Result<(u64, Vec<NodeWindow>), NvStxError> {
        let t = self.tso()?;
        let i = self.inner.lock().unwrap();
        Ok((t, i.rows.values().map(|(w, _)| w.clone()).collect()))
    }
    fn write(
        &self,
        _ns: &NamespaceScope,
        row: &NodeWindow,
        expected: Option<u64>,
    ) -> Result<u64, NvStxError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let key: [u8; 16] = row.node.as_slice().try_into().unwrap();
        {
            let mut g = self.gate.lock().unwrap();
            if g.0.contains(&key) {
                g.1 = true;
                self.gate_cv.notify_all();
                while g.0.contains(&key) {
                    g = self.gate_cv.wait(g).unwrap();
                }
                g.1 = false;
            }
        }
        let mut i = self.inner.lock().unwrap();
        let current = i.rows.get(&key).map(|(_, r)| *r);
        if current != expected {
            return Err(NvStxError::builder(md::MD_CONFLICT).build());
        }
        nv_stx_metadata::records::publication::encode_body(row).expect("a valid row");
        let revision = current.unwrap_or(0) + 1;
        i.rows.insert(key, (row.clone(), revision));
        Ok(revision)
    }
}

/// A step another node takes while this one sleeps (the sleep's ordinal).
type Hook = Box<dyn FnMut(usize) + Send>;

/// A manual CLOCK_BOOTTIME: `sleep` moves it and then runs the test's hook (another node's step while this one waits).
#[derive(Default)]
struct Clock {
    now: Mutex<Duration>,
    sleeps: AtomicUsize,
    hook: Mutex<Option<Hook>>,
}

impl Clock {
    fn advance(&self, d: Duration) {
        *self.now.lock().unwrap() += d;
    }
    fn on_sleep(&self, f: impl FnMut(usize) + Send + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(f));
    }
}

impl WindowClock for Clock {
    fn now(&self) -> Duration {
        *self.now.lock().unwrap()
    }
    fn sleep(&self, d: Duration) {
        self.advance(d);
        let n = self.sleeps.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(h) = self.hook.lock().unwrap().as_mut() {
            h(n);
        }
    }
}

/// Pending places: bucket → count.
#[derive(Default)]
struct Places(Mutex<BTreeMap<BucketId, usize>>);

impl Places {
    fn take(&self, b: BucketId) {
        *self.0.lock().unwrap().entry(b).or_default() += 1;
    }
    fn finish(&self, b: BucketId) {
        let mut m = self.0.lock().unwrap();
        let n = m.get_mut(&b).unwrap();
        *n -= 1;
        if *n == 0 {
            m.remove(&b);
        }
    }
}

impl PendingPlaces for Places {
    fn pending_in(&self, buckets: &BTreeSet<BucketId>) -> (BTreeSet<BucketId>, Option<u64>) {
        let m = self.0.lock().unwrap();
        let busy: BTreeSet<BucketId> = m.keys().filter(|b| buckets.contains(b)).copied().collect();
        // a floor below every TSO the port issues: the mark rule is Q2's, not under test here
        let floor = (!busy.is_empty()).then_some(1);
        (busy, floor)
    }
}

/// S6.23 M1: another node's live row that lists nothing and has seen everything, so `a` is not alone in the namespace
/// (its refresh publishes and drops at once, as on any cluster) and no handshake waits on it.
fn peer(port: &Arc<SharedPort>) {
    const P: u8 = 0x0E;
    let s = 1 << 60;
    port.inner.lock().unwrap().rows.insert(
        [P; 16],
        (
            NodeWindow {
                node: vec![P; 16],
                s,
                mark: s,
                buckets: Vec::new(),
                epoch: 1,
                seen: s,
                features: nv_stx_metadata::records::node_window::NODE_WINDOW_UPLOAD_BARRIER,
            },
            1,
        ),
    );
}

fn node(port: &Arc<SharedPort>, clock: &Arc<Clock>, n: u8) -> Arc<NodeWindows> {
    let w = NodeWindows::with_clock(
        NodeId::from_bytes([n; 16]).unwrap(),
        Arc::clone(port) as _,
        Arc::clone(clock) as _,
    );
    w.ready();
    Arc::new(w)
}

const A: u8 = 0x0A;
const B: u8 = 0x0B;

/// ALLOW: a read of a bucket no other node lists, under a live lease, makes no metadata call at all (no TSO, no
/// 0x1B scan); a confirmed bucket's next listing makes no call either. The published row carries `seen`.
#[test]
fn q90_q4_an_unlisted_buckets_read_makes_no_metadata_call() {
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let (a, b) = (node(&port, &clock, A), node(&port, &clock, B));
    let places = Places::default();
    // B refreshes twice: the first creates its row (no lease yet, F2), the second leases
    b.refresh(&ns(), &places);
    assert!(!b.fast_pass(&ns(), bucket(1)));
    b.refresh(&ns(), &places);
    let seen = port.row(B).unwrap().seen;
    assert!(seen > 0 && seen <= port.row(B).unwrap().s);
    let before = port.calls();
    assert!(b.hold_for(&ns(), bucket(1), Duration::from_millis(500), &|_| {}));
    assert_eq!(port.calls(), before, "the fast path made a metadata call");
    // A lists bucket 2; B's tick refreshes while A waits, so the handshake ends on B's seen
    places.take(bucket(2));
    clock.on_sleep({
        let (b, p) = (Arc::clone(&b), Places::default());
        move |_| b.refresh(&ns(), &p)
    });
    assert!(a.ensure_listed(&ns(), bucket(2), &places));
    // confirmed: the same bucket again costs no call
    let before = port.calls();
    assert!(a.ensure_listed(&ns(), bucket(2), &places));
    assert_eq!(port.calls(), before);
    assert_eq!(a.two_sync_count(), 0);
}

/// DENY (the cross-node race): B's cache is current and leased when A lists bucket 1. A's listing does not return
/// until B's refresh has published `seen >= L′`, and from then on B's read of bucket 1 takes the barrier (metadata
/// calls) and is held by A's unsettled row, never passed from the cache. Red with the handshake removed
/// (`Listing::Unconfirmed => true`): B still holds a live lease over a cache without bucket 1.
#[test]
fn q90_q4_a_new_listing_waits_until_the_other_nodes_cache_holds_it() {
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let (a, b) = (node(&port, &clock, A), node(&port, &clock, B));
    let (pa, pb) = (Places::default(), Arc::new(Places::default()));
    b.refresh(&ns(), &*pb);
    b.refresh(&ns(), &*pb);
    a.refresh(&ns(), &pa);
    assert!(b.fast_pass(&ns(), bucket(1)));
    // B's tick thread refreshes once while A waits (A's first poll interval)
    clock.on_sleep({
        let (b, pb) = (Arc::clone(&b), Arc::clone(&pb));
        move |n| {
            if n == 1 {
                b.refresh(&ns(), &*pb);
            }
        }
    });
    pa.take(bucket(1));
    let start = clock.now();
    assert!(a.ensure_listed(&ns(), bucket(1), &pa));
    // the handshake ended on B's seen, about one poll, not on the lapse
    assert!(clock.now() - start < LEASE);
    // B's lease is live, but its cache lists bucket 1: the read takes the barrier and A's row holds it
    assert!(!b.fast_pass(&ns(), bucket(1)));
    let before = port.calls();
    assert!(!b.hold_for(&ns(), bucket(1), Duration::ZERO, &|_| {}));
    assert!(port.calls() > before);
    // ALLOW: another bucket still passes from the cache
    assert!(b.fast_pass(&ns(), bucket(2)));
    // A's write publishes and drains; A's next refresh drops the bucket and B's next refresh frees it
    pa.finish(bucket(1));
    a.refresh(&ns(), &pa);
    b.refresh(&ns(), &*pb);
    assert!(b.fast_pass(&ns(), bucket(1)));
}

/// DENY (XO plan-check F1, a publish in flight): B read the rows at C < L′ and its publish of `seen = C` commits only
/// after A's first re-read. A still waits LEASE + MARGIN on its own clock from L′, so B's lease from that publish
/// (t0 + LEASE) has lapsed when A's write can be acknowledged, and B's read takes the barrier. Red with the lapse
/// wait removed (A proceeds on B's old `seen`, `lapse = 0`): B serves bucket 1 from a cache that lacks it.
#[test]
fn q90_q4_a_publish_in_flight_below_the_listing_never_leases_past_the_wait() {
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let (a, b) = (node(&port, &clock, A), node(&port, &clock, B));
    let (pa, pb) = (Places::default(), Arc::new(Places::default()));
    b.refresh(&ns(), &*pb);
    b.refresh(&ns(), &*pb);
    a.refresh(&ns(), &pa);
    // B's old lease lapses; its next refresh reads the rows (before A lists) and its publish is held in flight
    clock.advance(Duration::from_secs(2));
    port.hold_writes_of(B);
    let refresh = std::thread::spawn({
        let (b, pb) = (Arc::clone(&b), Arc::clone(&pb));
        move || b.refresh(&ns(), &*pb)
    });
    port.await_held();
    // the publish lands after A's first re-read
    let landed = Arc::new(Mutex::new(Some(refresh)));
    clock.on_sleep({
        let (port, landed) = (Arc::clone(&port), Arc::clone(&landed));
        move |_| {
            if let Some(t) = landed.lock().unwrap().take() {
                port.open();
                t.join().unwrap();
            }
        }
    });
    pa.take(bucket(1));
    let start = clock.now();
    assert!(a.ensure_listed(&ns(), bucket(1), &pa));
    if let Some(t) = landed.lock().unwrap().take() {
        port.open();
        t.join().unwrap();
    }
    // B's publish committed with a seen below A's listing
    assert!(port.row(B).unwrap().seen < port.row(A).unwrap().s);
    assert!(clock.now() - start >= LEASE + MARGIN);
    // when A may acknowledge, B's lease from the in-flight publish is gone: no read of bucket 1 from the cache
    assert!(!b.fast_pass(&ns(), bucket(1)));
    assert!(!b.hold_for(&ns(), bucket(1), Duration::ZERO, &|_| {}));
}

/// DENY (XO plan-check F2, a node starting): fresh B read the rows (no row of its own yet) and its first publish, the
/// row's create, is in flight while A lists bucket 1. A's re-read sees no B and proceeds; B's create then lands, and
/// B takes no lease from it, because its snapshot did not hold B's own row. Only its next refresh (which lists bucket
/// 1) leases. Red with the own-row rule removed (`if present` → always): B leases a cache without bucket 1.
#[test]
fn q90_q4_a_starting_node_leases_only_from_a_snapshot_holding_its_own_row() {
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let (a, b) = (node(&port, &clock, A), node(&port, &clock, B));
    let (pa, pb) = (Places::default(), Arc::new(Places::default()));
    a.refresh(&ns(), &pa);
    port.hold_writes_of(B);
    let refresh = std::thread::spawn({
        let (b, pb) = (Arc::clone(&b), Arc::clone(&pb));
        move || b.refresh(&ns(), &*pb)
    });
    port.await_held();
    pa.take(bucket(1));
    let start = clock.now();
    assert!(a.ensure_listed(&ns(), bucket(1), &pa));
    // no other row was visible at A's re-read: no wait
    assert_eq!(clock.now(), start);
    port.open();
    refresh.join().unwrap();
    assert!(port.row(B).is_some());
    // DENY: B's first publish gave no lease
    assert!(!b.fast_pass(&ns(), bucket(1)));
    assert!(!b.fast_pass(&ns(), bucket(2)));
    // ALLOW: the next refresh holds B's row, leases, and lists bucket 1
    b.refresh(&ns(), &*pb);
    assert!(!b.fast_pass(&ns(), bucket(1)));
    assert!(b.fast_pass(&ns(), bucket(2)));
}

/// DENY (a stalled or down node, and a lapsed lease): B refreshed once and then stopped. A's new listing waits LEASE +
/// MARGIN and is then acknowledged one-sync (never two-sync); B's lease has lapsed by then, so B's read takes the
/// barrier. And a lease is only LEASE long: with no refresh, an unlisted bucket's read goes to the metadata store. Red
/// with the lease check removed (`now < u`): B passes bucket 1 from its stale cache.
#[test]
fn q90_q4_a_stalled_nodes_lease_lapses_and_its_reads_take_the_barrier() {
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let (a, b) = (node(&port, &clock, A), node(&port, &clock, B));
    let (pa, pb) = (Places::default(), Places::default());
    b.refresh(&ns(), &pb);
    b.refresh(&ns(), &pb);
    assert!(b.fast_pass(&ns(), bucket(1)));
    pa.take(bucket(1));
    let start = clock.now();
    assert!(a.ensure_listed(&ns(), bucket(1), &pa));
    assert!(clock.now() - start >= LEASE + MARGIN);
    assert_eq!(a.two_sync_count(), 0);
    assert!(!b.fast_pass(&ns(), bucket(1)));
    assert!(!b.hold_for(&ns(), bucket(1), Duration::ZERO, &|_| {}));
    // the lease alone: an unlisted bucket, LEASE after the last refresh, costs metadata calls
    assert!(!b.fast_pass(&ns(), bucket(2)));
    let before = port.calls();
    assert!(b.hold_for(&ns(), bucket(2), Duration::ZERO, &|_| {}));
    assert!(port.calls() > before);
}

/// A bucket dropped from the row loses its confirmation: listing it again runs the handshake again, and B, whose
/// `seen` predates the new listing, costs the lapse wait.
#[test]
fn q90_q4_a_dropped_bucket_is_handshaken_again_when_listed_again() {
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let (a, b) = (node(&port, &clock, A), node(&port, &clock, B));
    let (pa, pb) = (Places::default(), Places::default());
    b.refresh(&ns(), &pb);
    pa.take(bucket(1));
    assert!(a.ensure_listed(&ns(), bucket(1), &pa));
    pa.finish(bucket(1));
    a.refresh(&ns(), &pa);
    assert!(port.row(A).unwrap().buckets.is_empty());
    // B's row has a seen below any new L′: listing again waits out the lapse
    pa.take(bucket(1));
    let start = clock.now();
    assert!(a.ensure_listed(&ns(), bucket(1), &pa));
    assert!(clock.now() - start >= LEASE + MARGIN);
}

/// DENY (XO ruling on review L3, mixed versions): a peer row that never published `seen` (a pre-Q4 writer, which
/// stamps without the handshake) turns the fast path off for the namespace: B's reads, even of buckets no row lists,
/// take the barrier's metadata calls. ALLOW: once that peer publishes (it runs Q4 and refreshes), B's next refresh
/// turns it back on. Red without the rule (`!c.unpublished_peer`): B passes from a cache a pre-Q4 writer never waits on.
#[test]
fn q90_q4_a_pre_q4_peer_row_forces_the_slow_path() {
    const C: u8 = 0x0C;
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let b = node(&port, &clock, B);
    let pb = Places::default();
    // a Q3 writer's row: no field 6
    port.inner.lock().unwrap().rows.insert(
        [C; 16],
        (
            NodeWindow {
                node: vec![C; 16],
                s: 105,
                mark: 105,
                buckets: Vec::new(),
                epoch: 1,
                seen: 0,
                features: 0,
            },
            1,
        ),
    );
    b.refresh(&ns(), &pb);
    b.refresh(&ns(), &pb);
    assert!(!b.fast_pass(&ns(), bucket(1)));
    let before = port.calls();
    assert!(b.hold_for(&ns(), bucket(1), Duration::ZERO, &|_| {}));
    assert!(port.calls() > before);
    // the peer upgrades and publishes: the fast path returns at B's next refresh
    let c = node(&port, &clock, C);
    c.refresh(&ns(), &pb);
    assert!(port.row(C).unwrap().seen > 0);
    b.refresh(&ns(), &pb);
    assert!(b.fast_pass(&ns(), bucket(1)));
}

/// Runs `a.ensure_listed(bucket)` on its own thread; its answer arrives on the returned channel.
fn list_on_thread(
    a: &Arc<NodeWindows>,
    places: &Arc<Places>,
    b: u8,
) -> (std::sync::mpsc::Receiver<bool>, std::thread::JoinHandle<()>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let (a, places) = (Arc::clone(a), Arc::clone(places));
    let t = std::thread::spawn(move || {
        let _ = tx.send(a.ensure_listed(&ns(), bucket(b), &*places));
    });
    (rx, t)
}

/// q90 Q4b ALLOW (the bed's PUT c32 cost: a listing check waited on the rows' mutex while a refresh held it across its
/// TiKV write): a confirmed bucket's listing check passes while a refresh write is in flight. Red when every check
/// takes the rows' mutex (`listed_fast` removed).
#[test]
fn q90_q4b_a_confirmed_buckets_listing_never_waits_on_a_refresh_write() {
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let a = node(&port, &clock, A);
    // S6.23 M1: on a cluster (a lone node's refresh writes nothing; its drop is the tick's)
    peer(&port);
    let places = Arc::new(Places::default());
    places.take(bucket(1));
    assert!(a.ensure_listed(&ns(), bucket(1), &*places));
    port.hold_writes_of(A);
    let refresh = std::thread::spawn({
        let (a, places) = (Arc::clone(&a), Arc::clone(&places));
        move || a.refresh(&ns(), &*places)
    });
    port.await_held();
    places.take(bucket(1));
    let (rx, t) = list_on_thread(&a, &places, 1);
    let passed = rx.recv_timeout(Duration::from_secs(5));
    port.open();
    refresh.join().unwrap();
    t.join().unwrap();
    assert_eq!(passed, Ok(true), "the check waited for the refresh's write");
    assert_eq!(port.row(A).unwrap().buckets, vec![vec![1; 16]]);
}

/// q90 Q4b DENY (the drop race): bucket 1 is confirmed, its PUT finishes, and a refresh that drops the drained bucket
/// is in flight when a new PUT of it takes its place. The new PUT's listing check must not pass from the fast set: it
/// waits for the drop, lists the bucket again in a committed row and handshakes, so its stamp is never unlisted. Red
/// without the drop's removal from the fast set before it reads the pending places.
#[test]
fn q90_q4b_a_put_racing_a_drop_of_its_bucket_lists_it_again() {
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let a = node(&port, &clock, A);
    // S6.23 M1: on a cluster (a lone node's refresh writes nothing; its drop is the tick's)
    peer(&port);
    let places = Arc::new(Places::default());
    places.take(bucket(1));
    assert!(a.ensure_listed(&ns(), bucket(1), &*places));
    places.finish(bucket(1));
    port.hold_writes_of(A);
    let refresh = std::thread::spawn({
        let (a, places) = (Arc::clone(&a), Arc::clone(&places));
        move || a.refresh(&ns(), &*places)
    });
    port.await_held();
    // the drop is decided (bucket 1 drained) and its write is in flight: a new PUT of bucket 1 takes its place now
    places.take(bucket(1));
    let (rx, t) = list_on_thread(&a, &places, 1);
    assert!(
        rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "the listing check passed while the drop of its bucket was in flight"
    );
    port.open();
    refresh.join().unwrap();
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(true));
    t.join().unwrap();
    // the new PUT's bucket is listed in the committed row its stamp follows
    assert_eq!(port.row(A).unwrap().buckets, vec![vec![1; 16]]);
}

/// q90 Q4b DENY (pilot review HIGH): bucket 1 is kept busy by another place P′ when a drop write starts; P′ finishes
/// inside the write's TSO `S`, so the pending places the write decides on show the bucket drained and the row is
/// written without it. A new PUT of bucket 1 that takes its place while that write is in flight must not pass from the
/// fast set. Red when the fast set is filtered by an earlier read of the pending places than the one the drop decides
/// on.
#[test]
fn q90_q4b_a_put_racing_a_drop_decided_after_another_place_finished_lists_it_again() {
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let a = node(&port, &clock, A);
    // S6.23 M1: on a cluster (a lone node's refresh writes nothing; its drop is the tick's)
    peer(&port);
    let places = Arc::new(Places::default());
    // P′: pending until the drop's S
    places.take(bucket(1));
    assert!(a.ensure_listed(&ns(), bucket(1), &*places));
    // the refresh reads the rows (TSO 1), then the write takes S (TSO 2): P′ finishes inside S
    *port.tso_hook.lock().unwrap() = Some((2, {
        let places = Arc::clone(&places);
        Box::new(move || places.finish(bucket(1)))
    }));
    port.hold_writes_of(A);
    let refresh = std::thread::spawn({
        let (a, places) = (Arc::clone(&a), Arc::clone(&places));
        move || a.refresh(&ns(), &*places)
    });
    port.await_held();
    // the drop of bucket 1 is in flight: C takes its place now
    places.take(bucket(1));
    let (rx, t) = list_on_thread(&a, &places, 1);
    assert!(
        rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "the listing check passed while the drop of its bucket was in flight"
    );
    port.open();
    refresh.join().unwrap();
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(true));
    t.join().unwrap();
    assert_eq!(port.row(A).unwrap().buckets, vec![vec![1; 16]]);
}

/// q79 C10 (XO must-fix (1), mixed versions): a multi-node one-sync Complete needs every holder's row to advertise
/// CP-017's cross-node barrier (NodeWindow field 7) and to be fresh. DENY: before any lease; a peer with no row yet
/// (fewer advertising rows than holders); a peer row from a build before field 7; a row its writer stopped rewriting
/// (older than LEASE at the snapshot, as when a node is rolled back to a build that cannot decode its own row); a lapsed
/// lease. ALLOW: both nodes' rows fresh and advertising. S6.23 S2c MAJOR 1(a): the holders are the members {A, B} by
/// NodeId (`members_advertise`, which replaced the row count `holders_advertise`), so a third node's advertising row
/// makes up for nothing.
#[test]
fn c10_a_multi_node_complete_needs_every_holders_fresh_row_to_advertise_the_barrier() {
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let (a, b) = (node(&port, &clock, A), node(&port, &clock, B));
    let p = Places::default();
    let both = [[A; 16], [B; 16]];
    assert!(!a.members_advertise(&ns(), &both), "no refresh, no lease");
    // A's first refresh creates its row, the second leases from a snapshot holding it
    a.refresh(&ns(), &p);
    a.refresh(&ns(), &p);
    assert!(
        port.row(A).unwrap().features
            & nv_stx_metadata::records::node_window::NODE_WINDOW_UPLOAD_BARRIER
            != 0,
        "this build's rows advertise the barrier"
    );
    assert!(a.members_advertise(&ns(), &[[A; 16]]));
    assert!(!a.members_advertise(&ns(), &both), "B has no row yet");
    // B on a build before field 7
    {
        let mut i = port.inner.lock().unwrap();
        let s = i.tso;
        i.rows.insert(
            [B; 16],
            (
                NodeWindow {
                    node: vec![B; 16],
                    s,
                    mark: s,
                    buckets: Vec::new(),
                    epoch: 1,
                    seen: s,
                    features: 0,
                },
                1,
            ),
        );
    }
    a.refresh(&ns(), &p);
    assert!(!a.members_advertise(&ns(), &both), "an older build's row");
    // a third node's advertising row does not make up for B's: every member's row must advertise
    let c = node(&port, &clock, 0x0C);
    c.refresh(&ns(), &p);
    a.refresh(&ns(), &p);
    assert!(
        !a.members_advertise(&ns(), &both),
        "two advertising rows beside a member's older build's"
    );
    // B upgrades: its own refresh rewrites its row with the bit
    b.refresh(&ns(), &p);
    a.refresh(&ns(), &p);
    assert!(a.members_advertise(&ns(), &both));
    // the lease lapses (A's tick thread stalled): fail closed
    clock.advance(LEASE + Duration::from_millis(1));
    assert!(!a.members_advertise(&ns(), &both), "a lapsed lease");
    a.refresh(&ns(), &p);
    assert!(a.members_advertise(&ns(), &both));
    // B rolled back: its row stays as written, never rewritten; past LEASE of TSO time it no longer counts
    port.inner.lock().unwrap().tso += u64::try_from(LEASE.as_millis()).unwrap() << 18;
    a.refresh(&ns(), &p);
    assert!(
        !a.members_advertise(&ns(), &both),
        "a row its writer stopped rewriting"
    );
}

/// The stored revision of `n`'s row.
fn revision(port: &SharedPort, n: u8) -> Option<u64> {
    port.inner
        .lock()
        .unwrap()
        .rows
        .get(&[n; 16])
        .map(|(_, r)| *r)
}

/// S6.23 M1, a lone node (its refresh sees no other non-departed row). ALLOW: its first refresh creates its row and its
/// next leases from it with NO write (no `seen` published, the revision unchanged), so its reads still pass from the
/// cache. A drained bucket lingers listed at the next rewrite while it has been idle less than `ALONE_LINGER`, its mark
/// the row's fresh `S` (no floor), and is dropped by the first rewrite after. DENY (no linger once a peer is there): with
/// another node's row in the snapshot, the refresh publishes `seen` and a drained bucket is dropped at once. Red with
/// the linger removed (bucket 1 dropped at the first rewrite) or with the alone refresh writing (revision moves).
#[test]
fn s623_m1_a_lone_node_lingers_its_listings_and_publishes_no_seen() {
    use super::node_window::ALONE_LINGER;
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let a = node(&port, &clock, A);
    let places = Places::default();
    a.refresh(&ns(), &places);
    let (created, seen) = (revision(&port, A), port.row(A).unwrap().seen);
    assert_eq!(created, Some(1), "the first refresh creates the row");
    a.refresh(&ns(), &places);
    a.refresh(&ns(), &places);
    assert_eq!(
        revision(&port, A),
        created,
        "a refresh alone writes nothing"
    );
    assert_eq!(port.row(A).unwrap().seen, seen, "no seen published alone");
    assert!(a.fast_pass(&ns(), bucket(9)), "leased alone");
    // bucket 1: listed, written, drained
    places.take(bucket(1));
    assert!(a.ensure_listed(&ns(), bucket(1), &places));
    places.finish(bucket(1));
    a.refresh(&ns(), &places);
    let later = std::time::Instant::now() + Duration::from_secs(3600);
    a.tick(&places, later);
    let row = port.row(A).unwrap();
    assert_eq!(
        row.buckets,
        vec![vec![1; 16]],
        "lingers while idle < ALONE_LINGER"
    );
    // arm C: alone under a live lease, the listed set unchanged: the due tick does not rewrite the row
    let listed_at = revision(&port, A);
    assert_eq!(listed_at, Some(2), "arm C: no rewrite alone");
    // no refresh since: the lease lapses, so the next due tick rewrites by the normal rule, the linger still applying
    clock.advance(ALONE_LINGER - Duration::from_millis(1));
    a.tick(&places, later + Duration::from_secs(3600));
    let row = port.row(A).unwrap();
    assert_eq!(row.buckets.len(), 1, "still within the linger");
    assert!(revision(&port, A) > listed_at, "a lapsed lease: rewritten");
    assert_eq!(row.mark, row.s, "a lingering bucket adds no floor");
    clock.advance(Duration::from_millis(1));
    a.tick(&places, later + Duration::from_secs(7200));
    assert!(
        port.row(A).unwrap().buckets.is_empty(),
        "dropped once idle ALONE_LINGER"
    );
    // bucket 2 drained while a peer row appears: the next refresh publishes seen and drops it at once
    places.take(bucket(2));
    assert!(a.ensure_listed(&ns(), bucket(2), &places));
    places.finish(bucket(2));
    let before = revision(&port, A).unwrap();
    peer(&port);
    a.refresh(&ns(), &places);
    let row = port.row(A).unwrap();
    assert!(
        revision(&port, A).unwrap() > before,
        "not alone: the refresh writes"
    );
    assert!(row.seen > seen, "not alone: seen published");
    assert!(row.buckets.is_empty(), "not alone: no linger");
}

/// S6.23 M3 (b) and (c): a Complete's one-sync gate (`complete_sync::one_sync_membership` over
/// `bench_ack::holders_advertise_barrier`, as `SessionExec::complete_one_sync` calls it with the barrier installed on
/// every bed start) follows the ClusterMembership record's ack-capable members, never `holders[]` (none is given here).
/// ALLOW: a lone node (record: itself Joining) takes one-sync, still after its unrewritten own row has aged past
/// `LEASE` of TSO time (red without the own-row rule: the lone node's Complete falls back to two-sync); two nodes, both
/// in the record and both rows fresh, take one-sync. DENY: no record snapshot yet; a Declared-seeded member that never
/// ran (no row) keeps advertise off; the record unreadable (snapshot cleared); no barrier installed.
#[test]
fn s623_m3_a_completes_one_sync_follows_the_membership_record() {
    use super::complete_sync::one_sync_membership;
    use super::writer_lease::{DEFAULT_RENEW_MS, DEFAULT_TTL_MS, WriterLease};
    use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let a = node(&port, &clock, A);
    let p = Places::default();
    let ack = super::bench_ack::object_meta_gate(None, true).unwrap();
    ack.set_window(Arc::clone(&a));
    let lease = Arc::new(WriterLease::new(
        true,
        NodeId::from_bytes([A; 16]).unwrap(),
        [0xA1; 16],
        DEFAULT_TTL_MS,
        DEFAULT_RENEW_MS,
    ));
    ack.set_lease(Arc::clone(&lease));
    let joining = |n: u8| Member {
        node: vec![n; 16],
        state: MemberState::Joining as i32,
        instance_generation: 1,
        protocol: 1,
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
        fenced_at_generation: 0,
    };
    let record = |members: Vec<Member>| ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        created_on_empty: false,
        members,
    };
    let gate = |barrier: bool| {
        one_sync_membership(
            true,
            barrier && super::bench_ack::holders_advertise_barrier(&ack, &ns()),
        )
    };
    a.refresh(&ns(), &p);
    a.refresh(&ns(), &p);
    assert!(!gate(true), "DENY: no membership snapshot yet");
    lease.note_members(Some(&record(vec![joining(A)])));
    assert!(gate(true), "ALLOW: a lone node is one-sync");
    assert!(!gate(false), "DENY: no barrier installed");
    // the lone node's own row is never rewritten while it lists nothing: it ages past LEASE of TSO time
    port.inner.lock().unwrap().tso += u64::try_from(LEASE.as_millis()).unwrap() << 18;
    a.refresh(&ns(), &p);
    assert!(
        gate(true),
        "ALLOW: a lone node stays one-sync (no regression)"
    );
    // a seeded member that never ran: in the record, no row
    lease.note_members(Some(&record(vec![joining(A), Member::seeded([B; 16])])));
    a.refresh(&ns(), &p);
    assert!(!gate(true), "DENY: a seeded member that never ran");
    // B runs: its row is fresh and advertises the barrier, and the record has it Joining
    let b = node(&port, &clock, B);
    b.refresh(&ns(), &p);
    a.refresh(&ns(), &p);
    lease.note_members(Some(&record(vec![joining(A), joining(B)])));
    assert!(gate(true), "ALLOW: two nodes with the barrier");
    lease.note_members(None);
    assert!(!gate(true), "DENY: the record unreadable");
}

/// S6.23 S2c MAJOR 1(a) (the row-count hole in the Complete). A bed Complete's one-sync gate
/// (`complete_sync::one_sync_membership` over `bench_ack::holders_advertise_barrier`, as `SessionExec::complete_one_sync`
/// calls it) with members {A, B} in the record. DENY: B has no row and D, a node that is no member (released or fenced,
/// still alive and rewriting its row), has a fresh advertising row: the Complete is NOT one-sync (red on the row count:
/// A's and D's rows, 2 >= 2 members, no gap). ALLOW: B's row is there too, so it is.
#[test]
fn s623_s2c_a_completes_one_sync_needs_every_member_by_node() {
    use super::complete_sync::one_sync_membership;
    use super::writer_lease::{DEFAULT_RENEW_MS, DEFAULT_TTL_MS, WriterLease};
    use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};
    const D: u8 = 0xD4;
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let a = node(&port, &clock, A);
    let p = Places::default();
    let ack = super::bench_ack::object_meta_gate(None, true).unwrap();
    ack.set_window(Arc::clone(&a));
    let lease = Arc::new(WriterLease::new(
        true,
        NodeId::from_bytes([A; 16]).unwrap(),
        [0xA1; 16],
        DEFAULT_TTL_MS,
        DEFAULT_RENEW_MS,
    ));
    ack.set_lease(Arc::clone(&lease));
    let active = |n: u8| Member {
        node: vec![n; 16],
        state: MemberState::Active as i32,
        instance_generation: 1,
        protocol: 1,
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
        fenced_at_generation: 0,
    };
    lease.note_members(Some(&ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        created_on_empty: false,
        members: vec![active(A), active(B)],
    }));
    let gate = || {
        one_sync_membership(
            true,
            super::bench_ack::holders_advertise_barrier(&ack, &ns()),
        )
    };
    // D runs (its row fresh and advertising the barrier); B has no row
    let d = node(&port, &clock, D);
    d.refresh(&ns(), &p);
    a.refresh(&ns(), &p);
    a.refresh(&ns(), &p);
    assert!(
        port.row(D).unwrap().features
            & nv_stx_metadata::records::node_window::NODE_WINDOW_UPLOAD_BARRIER
            != 0,
        "harness: D's row advertises"
    );
    assert!(port.row(B).is_none(), "harness: B has no row");
    assert!(
        !gate(),
        "DENY: a non-member's fresh row stood in for member B's missing one"
    );
    // B runs: both members' rows fresh and advertising
    let b = node(&port, &clock, B);
    b.refresh(&ns(), &p);
    a.refresh(&ns(), &p);
    assert!(gate(), "ALLOW: every member has a fresh advertising row");
}

/// S6.23 M1 arm C. ALLOW (the saving): a lone node under steady listed traffic (a refresh before every tick, so its
/// lease stays live) rewrites nothing at due ticks, past `ALONE_LINGER` too, and a bucket that just went idle keeps
/// lingering (seen busy at the skipped ticks). DENY (the normal rule comes back): once a peer's row appears, the refresh
/// rewrites the row and the next due tick writes again. Red with the alone skip removed (the revision moves on the
/// first due tick) or with the skip kept after a peer appears (no tick write).
#[test]
fn s623_m1_c_a_lone_node_skips_periodic_rewrites_until_a_peer_appears() {
    use super::node_window::{ALONE_LINGER, ROW_HEARTBEAT, ROW_PERIOD};
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let a = node(&port, &clock, A);
    let places = Places::default();
    a.refresh(&ns(), &places);
    places.take(bucket(1));
    assert!(a.ensure_listed(&ns(), bucket(1), &places));
    let listed = revision(&port, A).unwrap();
    let t0 = std::time::Instant::now();
    // 100 s of steady traffic: a place taken, an older one published, every period and every heartbeat
    for i in 1..=50u32 {
        clock.advance(Duration::from_secs(2));
        places.take(bucket(1));
        places.finish(bucket(1));
        a.refresh(&ns(), &places);
        a.finished();
        a.tick(&places, t0 + ROW_PERIOD * (2 * i));
        a.tick(&places, t0 + ROW_HEARTBEAT * i + ROW_PERIOD);
    }
    assert!(clock.now() > ALONE_LINGER);
    assert_eq!(
        revision(&port, A),
        Some(listed),
        "alone: no periodic rewrite"
    );
    // the last place published: the bucket was seen busy at the last tick, so it lingers, still no write
    places.finish(bucket(1));
    a.refresh(&ns(), &places);
    a.finished();
    a.tick(&places, t0 + ROW_HEARTBEAT * 60);
    assert_eq!(revision(&port, A), Some(listed), "lingers: no drop write");
    assert_eq!(port.row(A).unwrap().buckets, vec![vec![1; 16]]);
    // a peer's row appears: the refresh rewrites (seen published, the idle bucket dropped: no linger with a peer)
    peer(&port);
    a.refresh(&ns(), &places);
    let after_refresh = revision(&port, A).unwrap();
    assert!(after_refresh > listed, "not alone: the refresh writes");
    // traffic again: the bucket is listed again, and the next due tick writes (the normal rule)
    places.take(bucket(1));
    assert!(a.ensure_listed(&ns(), bucket(1), &places));
    let relisted = revision(&port, A).unwrap();
    a.refresh(&ns(), &places);
    let refreshed = revision(&port, A).unwrap();
    assert!(refreshed > relisted);
    a.finished();
    a.tick(&places, std::time::Instant::now() + ROW_HEARTBEAT);
    assert!(
        revision(&port, A).unwrap() > refreshed,
        "a peer seen: the due tick writes"
    );
}

/// S6.23 M1 arm C, the joiner's read (XO step 1b). A lone node L lists bucket 1 with an acknowledged, unpublished write
/// and its ticks skip the rewrite (a sparse row). A joiner J's read of bucket 1 must not pass while that write is
/// unpublished, nor once it is published but L has not rewritten its row (its mark is stale, below J's `T_R`); it
/// passes only after L's refresh saw J's row and rewrote. DENY red with the barrier judging L's row as passed (e.g.
/// `w.holds(&key, w.mark.saturating_sub(1))` in `hold_for`); ALLOW: J passes once L rewrote after the publication.
#[test]
fn s623_m1_c_a_joiner_waits_for_a_lone_nodes_sparse_row() {
    use super::node_window::{ROW_HEARTBEAT, ROW_PERIOD};
    let (port, clock) = (SharedPort::new(), Arc::new(Clock::default()));
    let l = node(&port, &clock, A);
    let lp = Places::default();
    l.refresh(&ns(), &lp);
    lp.take(bucket(1));
    assert!(l.ensure_listed(&ns(), bucket(1), &lp));
    l.refresh(&ns(), &lp);
    let listed = revision(&port, A).unwrap();
    let t0 = std::time::Instant::now();
    l.finished();
    l.tick(&lp, t0 + ROW_HEARTBEAT * 2);
    assert_eq!(revision(&port, A), Some(listed), "L alone: a sparse row");
    // J joins: its first refresh creates its row; its read of bucket 1 takes the barrier
    let j = node(&port, &clock, B);
    let jp = Places::default();
    j.refresh(&ns(), &jp);
    let never = |_: Duration| {};
    assert!(
        !j.hold_for(&ns(), bucket(1), ROW_PERIOD * 3, &never),
        "an unpublished write on L: J refuses"
    );
    // L's write is published, but L has not refreshed since J joined: its row is still the sparse one
    lp.finish(bucket(1));
    l.finished();
    l.tick(&lp, t0 + ROW_HEARTBEAT * 4);
    assert_eq!(
        revision(&port, A),
        Some(listed),
        "L still believes it is alone"
    );
    assert!(
        !j.hold_for(&ns(), bucket(1), ROW_PERIOD * 3, &never),
        "a stale mark: J still refuses"
    );
    // L's next refresh sees J's row and rewrites: J's read now passes
    let (l2, lp2) = (Arc::clone(&l), Arc::new(lp));
    let step = move |_: Duration| l2.refresh(&ns(), &*lp2);
    assert!(
        j.hold_for(&ns(), bucket(1), ROW_PERIOD * 3, &step),
        "L rewrote after seeing J: J passes"
    );
    assert!(revision(&port, A).unwrap() > listed);
}
