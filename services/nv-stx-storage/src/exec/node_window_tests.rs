//! q90 Q2: the writer side of cluster one-sync over a map port (`node_window`). Listed before the stamp, the mark rule
//! H4, the drained-bucket drop, the counted two-sync fallback, the restart settle and the revision CAS.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::records::node_window::{
    NODE_WINDOW_DEPARTED, NODE_WINDOW_UPLOAD_BARRIER, NodeWindow,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, NamespaceId, NodeId, TenantId};

use super::node_window::{
    LEASE, LEAVE_BOUND, Left, MARGIN, NodeWindows, PendingPlaces, ROW_HEARTBEAT, ROW_PERIOD,
    WindowClock, WindowPort, floor_now, own_rows_clear, saw_tso, window_mark,
};

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn bucket(n: u8) -> BucketId {
    BucketId::from_bytes([n; 16]).unwrap()
}

fn node() -> NodeId {
    NodeId::from_bytes([0x5A; 16]).unwrap()
}

#[derive(Default)]
pub(crate) struct Inner {
    tso: u64,
    rows: HashMap<NamespaceScope, (NodeWindow, u64)>,
    /// "tso" and "write" in call order.
    log: Vec<&'static str>,
    fail_write: bool,
    fail_read: bool,
    /// The namespace read fails (a full page past the bound, or the store).
    fail_rows: bool,
    /// Other nodes' rows, by namespace.
    others: HashMap<NamespaceScope, Vec<NodeWindow>>,
    /// The next write commits, then answers a failure (an ambiguous commit).
    land_then_fail: bool,
}

/// The rows in a map, with TiKV's revision rule; TSOs count up by 10 from 100.
#[derive(Default)]
pub(crate) struct MapPort(Mutex<Inner>);

impl MapPort {
    pub(crate) fn with(f: impl FnOnce(&mut Inner)) -> Self {
        let p = Self::default();
        p.0.lock().unwrap().tso = 100;
        f(&mut p.0.lock().unwrap());
        p
    }
    pub(crate) fn row(&self, n: &NamespaceScope) -> Option<(NodeWindow, u64)> {
        self.0.lock().unwrap().rows.get(n).cloned()
    }
    fn writes(&self) -> usize {
        self.0
            .lock()
            .unwrap()
            .log
            .iter()
            .filter(|l| **l == "write")
            .count()
    }
}

impl WindowPort for MapPort {
    fn tso(&self) -> Result<u64, NvStxError> {
        let mut i = self.0.lock().unwrap();
        i.tso += 10;
        i.log.push("tso");
        Ok(i.tso)
    }
    fn read(
        &self,
        n: &NamespaceScope,
        _node: NodeId,
    ) -> Result<Option<(NodeWindow, u64)>, NvStxError> {
        if self.0.lock().unwrap().fail_read {
            return Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build());
        }
        Ok(self.row(n))
    }
    fn rows(&self, n: &NamespaceScope) -> Result<(u64, Vec<NodeWindow>), NvStxError> {
        let t = self.tso()?;
        let i = self.0.lock().unwrap();
        if i.fail_rows {
            return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
        }
        let mut out: Vec<NodeWindow> = i.rows.get(n).map(|(w, _)| w.clone()).into_iter().collect();
        out.extend(i.others.get(n).cloned().unwrap_or_default());
        Ok((t, out))
    }
    fn write(
        &self,
        n: &NamespaceScope,
        row: &NodeWindow,
        expected: Option<u64>,
    ) -> Result<u64, NvStxError> {
        let mut i = self.0.lock().unwrap();
        if i.fail_write {
            return Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build());
        }
        let current = i.rows.get(n).map(|(_, r)| *r);
        if current != expected {
            return Err(NvStxError::builder(md::MD_CONFLICT).build());
        }
        // the body rules hold for every row the writer produces
        nv_stx_metadata::records::publication::encode_body(row).expect("a valid row");
        let revision = current.unwrap_or(0) + 1;
        i.rows.insert(*n, (row.clone(), revision));
        i.log.push("write");
        if std::mem::take(&mut i.land_then_fail) {
            // a commit whose answer was lost (a timeout after it landed)
            return Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build());
        }
        Ok(revision)
    }
}

/// Pending places: bucket → floors.
#[derive(Default)]
pub(crate) struct Places(Mutex<BTreeMap<BucketId, Vec<u64>>>);

impl Places {
    pub(crate) fn take(&self, b: BucketId, floor: u64) {
        self.0.lock().unwrap().entry(b).or_default().push(floor);
    }
    fn finish(&self, b: BucketId, floor: u64) {
        let mut m = self.0.lock().unwrap();
        let v = m.get_mut(&b).unwrap();
        v.retain(|f| *f != floor);
        if v.is_empty() {
            m.remove(&b);
        }
    }
}

impl PendingPlaces for Places {
    fn pending_in(&self, buckets: &BTreeSet<BucketId>) -> (BTreeSet<BucketId>, Option<u64>) {
        let m = self.0.lock().unwrap();
        let busy: BTreeSet<BucketId> = m.keys().filter(|b| buckets.contains(b)).copied().collect();
        let floor = busy.iter().flat_map(|b| m[b].iter().copied()).min();
        (busy, floor)
    }
}

fn listed(w: &NodeWindow) -> Vec<u8> {
    w.buckets.iter().map(|b| b[0]).collect()
}

fn windows(port: &std::sync::Arc<MapPort>) -> NodeWindows {
    let w = NodeWindows::new(node(), std::sync::Arc::clone(port) as _);
    w.ready();
    w
}

/// Listed before the stamp: the bucket's row write commits before `ensure_listed` returns, so the write's order TSO
/// (read after it) is above the row's `s`; a bucket already listed costs no write.
#[test]
fn q90_a_bucket_is_listed_in_a_committed_row_before_its_writes_order_tso() {
    let port = std::sync::Arc::new(MapPort::with(|_| {}));
    let w = windows(&port);
    let places = Places::default();
    places.take(bucket(1), 95);
    assert!(w.ensure_listed(&ns(1), bucket(1), &places));
    let (row, revision) = port.row(&ns(1)).expect("a committed row");
    assert_eq!((listed(&row), revision, row.epoch), (vec![1], 1, 1));
    // the write's own order TSO, read now, lies above the row that lists its bucket
    let t = port.tso().unwrap();
    assert!(row.s < t);
    // the listing write, then q90 Q4's handshake (L′ and one re-read of the rows: no other node), then the order TSO
    assert_eq!(
        port.0.lock().unwrap().log,
        vec!["tso", "write", "tso", "tso", "tso"]
    );
    // the mark is the pending place's floor (95), below S (110)
    assert_eq!((row.s, row.mark), (110, 95));
    // ALLOW: the same bucket again, and the row is not written
    places.take(bucket(1), 120);
    assert!(w.ensure_listed(&ns(1), bucket(1), &places));
    assert_eq!(port.writes(), 1);
    // a second bucket is added to the same row, the first one kept
    places.take(bucket(2), 130);
    assert!(w.ensure_listed(&ns(1), bucket(2), &places));
    let (row, revision) = port.row(&ns(1)).unwrap();
    assert_eq!((listed(&row), revision), (vec![1, 2], 2));
    // another namespace has its own row
    places.take(bucket(3), 140);
    assert!(w.ensure_listed(&ns(2), bucket(3), &places));
    assert_eq!(listed(&port.row(&ns(2)).unwrap().0), vec![3]);
    assert_eq!(w.two_sync_count(), 0);
}

/// H4: the mark is the least floor of the row's pending places (never above any pending write's order), or `S` when
/// none; a drained bucket is dropped by the next rewrite, a busy one is kept.
#[test]
fn q90_the_mark_is_the_least_pending_floor_and_drained_buckets_are_dropped() {
    let port = std::sync::Arc::new(MapPort::with(|_| {}));
    let w = windows(&port);
    let places = Places::default();
    places.take(bucket(1), 50);
    places.take(bucket(2), 70);
    assert!(w.ensure_listed(&ns(1), bucket(1), &places));
    assert!(w.ensure_listed(&ns(1), bucket(2), &places));
    assert_eq!(port.row(&ns(1)).unwrap().0.mark, 50);
    // the floor-50 place finished: the next due rewrite drops bucket 1 and raises the mark to 70
    places.finish(bucket(1), 50);
    w.finished();
    w.tick(&places, Instant::now() + ROW_PERIOD);
    let (row, _) = port.row(&ns(1)).unwrap();
    assert_eq!((listed(&row), row.mark), (vec![2], 70));
    // every place finished: the bucket is dropped and the mark is S
    places.finish(bucket(2), 70);
    w.finished();
    w.tick(&places, Instant::now() + ROW_PERIOD);
    let (row, _) = port.row(&ns(1)).unwrap();
    assert!(row.buckets.is_empty());
    assert_eq!(row.mark, row.s);
    // an empty row is never rewritten again
    let n = port.writes();
    w.finished();
    w.tick(&places, Instant::now() + ROW_HEARTBEAT);
    assert_eq!(port.writes(), n);
    // the pure rule
    assert_eq!(window_mark(100, None), 100);
    assert_eq!(window_mark(100, Some(40)), 40);
    assert_eq!(window_mark(100, Some(400)), 100);
    assert_eq!(window_mark(100, Some(0)), 1);
}

/// The rate limit: a finished publication is reflected no sooner than [`ROW_PERIOD`] after the last write, and a busy
/// row is rewritten every [`ROW_HEARTBEAT`] even with nothing finished.
#[test]
fn q90_rewrites_wait_for_the_period_and_a_busy_row_heartbeats() {
    let port = std::sync::Arc::new(MapPort::with(|_| {}));
    let w = windows(&port);
    let places = Places::default();
    places.take(bucket(1), 90);
    assert!(w.ensure_listed(&ns(1), bucket(1), &places));
    let now = Instant::now();
    w.finished();
    w.tick(&places, now);
    assert_eq!(port.writes(), 1, "too soon after the listing");
    // the finished publication is still owed: the next due tick writes it
    w.tick(&places, now + ROW_PERIOD + Duration::from_millis(1));
    assert_eq!(port.writes(), 2);
    // nothing finished: no write until the heartbeat
    w.tick(&places, now + ROW_PERIOD * 3);
    assert_eq!(port.writes(), 2);
    w.tick(&places, now + ROW_HEARTBEAT * 2);
    assert_eq!(port.writes(), 3);
    // the busy bucket stays listed with its place's floor as the mark
    let (row, _) = port.row(&ns(1)).unwrap();
    assert_eq!((listed(&row), row.mark), (vec![1], 90));
}

/// DENY: a listing that cannot be committed (a store failure, or before the start's replay finished) is never taken
/// as listed: the write takes two-sync, counted; the row keeps what it last committed.
#[test]
fn q90_a_failed_listing_sends_the_write_to_two_sync_counted() {
    let port = std::sync::Arc::new(MapPort::with(|i| i.fail_write = true));
    let w = windows(&port);
    let places = Places::default();
    places.take(bucket(1), 90);
    assert!(!w.ensure_listed(&ns(1), bucket(1), &places));
    assert_eq!(w.two_sync_count(), 1);
    assert!(port.row(&ns(1)).is_none());
    // not ready (the replay has not finished): refused before any write
    let early = NodeWindows::new(node(), std::sync::Arc::new(MapPort::with(|_| {})) as _);
    assert!(!early.ensure_listed(&ns(1), bucket(1), &places));
    assert_eq!(early.two_sync_count(), 1);
    // ALLOW: the store back, the same bucket lists
    port.0.lock().unwrap().fail_write = false;
    assert!(w.ensure_listed(&ns(1), bucket(1), &places));
    assert_eq!(listed(&port.row(&ns(1)).unwrap().0), vec![1]);
}

/// The restart: the crashed process's row (epoch 3, bucket 7 listed, a low mark) holds until the start settles it;
/// then it is rewritten over its revision at epoch 4 without the drained bucket.
#[test]
fn q90_the_start_settles_the_crashed_processs_row_at_the_next_epoch() {
    let stale = NodeWindow {
        node: node().as_bytes().to_vec(),
        s: 60,
        mark: 40,
        buckets: vec![vec![7; 16]],
        epoch: 3,
        seen: 0,
        features: 0,
    };
    let port = std::sync::Arc::new(MapPort::with(|i| {
        i.rows.insert(ns(1), (stale.clone(), 9));
    }));
    let w = windows(&port);
    let places = Places::default();
    // a namespace with no row is left alone
    w.settle(&[ns(1), ns(2)], &places);
    let (row, revision) = port.row(&ns(1)).unwrap();
    assert_eq!((revision, row.epoch), (10, 4));
    assert!(row.buckets.is_empty());
    assert!(row.mark > stale.mark);
    assert!(port.row(&ns(2)).is_none());
    // a bucket still pending at the settle (a write admitted meanwhile) is kept, not dropped
    let port = std::sync::Arc::new(MapPort::with(|i| {
        i.rows.insert(ns(1), (stale.clone(), 9));
    }));
    let w = windows(&port);
    places.take(bucket(7), 70);
    w.settle(&[ns(1)], &places);
    let (row, _) = port.row(&ns(1)).unwrap();
    assert_eq!((listed(&row), row.mark), (vec![7], 70));
}

/// S6.23 restart replay DENY: the crashed process's row lists buckets 7 and 8; the start's replay left an answered PUT
/// of bucket 7 unpublished (and names bucket 9, which no row lists). The settle keeps 7 listed and drops the drained 8,
/// never adds 9, and holds the mark at `HELD_FLOOR`: the next epoch's row still holds bucket 7 for every reader. A
/// listing of another bucket and the heartbeat ticks keep 7 and the mark.
/// PRESERVE: the same start with nothing held drops both buckets and moves the mark past the old one (the q90 settle).
#[test]
fn s623_a_bucket_the_restart_replay_left_unpublished_stays_listed_with_its_mark_held() {
    use super::node_window::HELD_FLOOR;
    let stale = NodeWindow {
        node: node().as_bytes().to_vec(),
        s: 60,
        mark: 40,
        buckets: vec![vec![7; 16], vec![8; 16]],
        epoch: 3,
        seen: 0,
        features: NODE_WINDOW_UPLOAD_BARRIER,
    };
    let crashed = || {
        std::sync::Arc::new(MapPort::with(|i| {
            i.rows.insert(ns(1), (stale.clone(), 9));
        }))
    };
    let port = crashed();
    let w = NodeWindows::new(node(), std::sync::Arc::clone(&port) as _);
    w.hold_replayed(BTreeSet::from([bucket(7), bucket(9)]));
    w.ready();
    let places = Places::default();
    w.settle(&[ns(1)], &places);
    let (row, revision) = port.row(&ns(1)).unwrap();
    assert_eq!(
        (revision, row.epoch),
        (10, 4),
        "rewritten at the next epoch"
    );
    assert_eq!(listed(&row), vec![7], "7 kept, 8 dropped, 9 never added");
    assert_eq!(row.mark, HELD_FLOOR);
    assert!(row.holds(&[7; 16], row.s - 1), "every reader of 7 waits");
    assert!(!row.holds(&[8; 16], row.s - 1));
    // S6.23 (review M1): another bucket's new write is not listed under the held mark (it takes two-sync), and the
    // row is not rewritten for it
    places.take(bucket(5), 300);
    assert!(!w.ensure_listed(&ns(1), bucket(5), &places));
    places.finish(bucket(5), 300);
    assert_eq!(port.row(&ns(1)).unwrap().1, 10, "no row write");
    // the heartbeat: 7 and the mark kept
    w.finished();
    w.tick(&places, Instant::now() + ROW_HEARTBEAT);
    let (row, _) = port.row(&ns(1)).unwrap();
    assert_eq!((listed(&row), row.mark), (vec![7], HELD_FLOOR));
    // the held bucket's own writes are still listed (one-sync)
    places.take(bucket(7), 310);
    assert!(w.ensure_listed(&ns(1), bucket(7), &places));
    // PRESERVE: nothing held
    let port = crashed();
    let w = NodeWindows::new(node(), std::sync::Arc::clone(&port) as _);
    w.hold_replayed(BTreeSet::new());
    w.ready();
    w.settle(&[ns(1)], &Places::default());
    let (row, _) = port.row(&ns(1)).unwrap();
    assert!(row.buckets.is_empty());
    assert!(row.mark > stale.mark);
}

/// S6.23 (review M1, availability): a held bucket keeps its row's one mark at `HELD_FLOOR`, which holds every bucket the
/// row lists, so before this slice another bucket of the namespace under steady ingest (always a pending write) stayed
/// listed and every other node refused it until a restart. Now, once the row holds bucket 7 (a live writer-lock
/// refusal), a new write of bucket 5 is not listed (it takes two-sync, its place released); 5's earlier write
/// publishes, the next rewrite drops 5, and node Y serves 5 again while it still refuses 7. The held bucket's own writes
/// stay one-sync, and another namespace is untouched.
#[test]
fn s623_m1_another_bucket_of_a_held_namespace_settles_while_the_held_one_stays_held() {
    use super::node_window::HELD_FLOOR;
    let port = std::sync::Arc::new(MapPort::with(|_| {}));
    let w = windows(&port);
    let places = Places::default();
    places.take(bucket(7), 200);
    assert!(w.ensure_listed(&ns(1), bucket(7), &places));
    places.take(bucket(5), 210);
    assert!(w.ensure_listed(&ns(1), bucket(5), &places));
    places.take(bucket(9), 220);
    assert!(w.ensure_listed(&ns(2), bucket(9), &places));
    // a writer lock refuses 7's publication: held, then its place released
    w.hold_refused(bucket(7));
    places.finish(bucket(7), 200);
    w.finished();
    w.tick(&places, Instant::now() + ROW_HEARTBEAT);
    let (row, _) = port.row(&ns(1)).unwrap();
    assert_eq!((listed(&row), row.mark), (vec![5, 7], HELD_FLOOR));
    // steady ingest on 5: a new write while 5's earlier one is still pending
    places.take(bucket(5), 300);
    let listed_5 = w.ensure_listed(&ns(1), bucket(5), &places);
    if !listed_5 {
        // two-sync: `BenchPut::start` releases the place
        places.finish(bucket(5), 300);
    }
    // 5's earlier write publishes; the next rewrite
    places.finish(bucket(5), 210);
    w.finished();
    w.tick(&places, Instant::now() + 2 * ROW_HEARTBEAT);
    let (row, _) = port.row(&ns(1)).unwrap();
    let y = NodeWindows::new(
        NodeId::from_bytes([0x6B; 16]).unwrap(),
        std::sync::Arc::clone(&port) as _,
    );
    y.ready();
    assert!(
        y.hold_for(&ns(1), bucket(5), Duration::ZERO, &|_| {}),
        "Y serves bucket 5 again (row lists {:?}, mark {})",
        listed(&row),
        row.mark
    );
    assert!(!y.hold_for(&ns(1), bucket(7), Duration::ZERO, &|_| {}));
    assert!(!listed_5, "5's new write took two-sync");
    assert_eq!((listed(&row), row.mark), (vec![7], HELD_FLOOR));
    assert!(w.two_sync_count() >= 1);
    // the held bucket's own writes stay one-sync
    places.take(bucket(7), 320);
    assert!(w.ensure_listed(&ns(1), bucket(7), &places));
    // another namespace is untouched
    places.take(bucket(8), 330);
    assert!(w.ensure_listed(&ns(2), bucket(8), &places));
}

/// DENY: another process wrote this node's row (a second claimant of the node id): the CAS refuses the write, nothing is
/// overwritten, and the row is re-read before the next write.
#[test]
fn q90_a_row_another_process_moved_is_never_overwritten_blind() {
    let port = std::sync::Arc::new(MapPort::with(|_| {}));
    let w = windows(&port);
    let places = Places::default();
    places.take(bucket(1), 90);
    assert!(w.ensure_listed(&ns(1), bucket(1), &places));
    // the other process lists bucket 9 over revision 1
    let theirs = NodeWindow {
        node: node().as_bytes().to_vec(),
        s: 500,
        mark: 400,
        buckets: vec![vec![9; 16]],
        epoch: 8,
        seen: 0,
        features: 0,
    };
    port.0
        .lock()
        .unwrap()
        .rows
        .insert(ns(1), (theirs.clone(), 2));
    places.take(bucket(2), 95);
    assert!(!w.ensure_listed(&ns(1), bucket(2), &places));
    assert_eq!(port.row(&ns(1)).unwrap().0, theirs);
    // the next listing re-reads the stored row: its listing is kept (fail closed) and the epoch moves past it
    assert!(w.ensure_listed(&ns(1), bucket(2), &places));
    let (row, revision) = port.row(&ns(1)).unwrap();
    assert_eq!((listed(&row), revision, row.epoch), (vec![1, 2, 9], 3, 9));
}

/// The process's places (`BenchAck`) answer the window with a floor no lower than the newest TSO seen before the place
/// was taken, and drop it when the place finishes.
#[test]
fn q90_a_places_floor_is_the_newest_tso_seen_before_it() {
    let ack = super::bench_ack::BenchAck::default();
    saw_tso(1 << 40);
    let before = floor_now();
    let t = ack.admit(bucket(4), b"k").unwrap();
    let (busy, floor) = ack.pending_in(&BTreeSet::from([bucket(4), bucket(5)]));
    assert_eq!(busy, BTreeSet::from([bucket(4)]));
    assert!(floor.unwrap() >= before);
    ack.finish(&t);
    assert_eq!(
        ack.pending_in(&BTreeSet::from([bucket(4)])),
        (BTreeSet::new(), None)
    );
}

/// Review HIGH-2: a drop rewrite that landed but answered a failure (ambiguous) is never trusted from memory: the next
/// write of the bucket re-reads the stored row and lists it again before its stamp (DENY: acked while unlisted).
#[test]
fn q90_an_ambiguous_drop_is_reread_and_the_bucket_listed_again() {
    let port = std::sync::Arc::new(MapPort::with(|_| {}));
    let w = windows(&port);
    let places = Places::default();
    places.take(bucket(1), 50);
    places.take(bucket(2), 70);
    assert!(w.ensure_listed(&ns(1), bucket(1), &places));
    assert!(w.ensure_listed(&ns(1), bucket(2), &places));
    places.finish(bucket(1), 50);
    w.finished();
    port.0.lock().unwrap().land_then_fail = true;
    w.tick(&places, Instant::now() + ROW_PERIOD);
    // the drop landed: the stored row no longer lists bucket 1
    assert_eq!(listed(&port.row(&ns(1)).unwrap().0), vec![2]);
    // a new write of bucket 1 must list it again, never take the stale memory copy
    places.take(bucket(1), 80);
    let before = port.writes();
    assert!(w.ensure_listed(&ns(1), bucket(1), &places));
    assert_eq!(port.writes(), before + 1);
    assert_eq!(listed(&port.row(&ns(1)).unwrap().0), vec![1, 2]);
}

/// Review MED-1: a start settle whose read failed is retried by the ticks until the crashed process's row is rewritten.
#[test]
fn q90_a_failed_settle_is_retried_by_the_ticks() {
    let stale = NodeWindow {
        node: node().as_bytes().to_vec(),
        s: 60,
        mark: 40,
        buckets: vec![vec![7; 16]],
        epoch: 3,
        seen: 0,
        features: 0,
    };
    let port = std::sync::Arc::new(MapPort::with(|i| {
        i.rows.insert(ns(1), (stale.clone(), 9));
        i.fail_read = true;
    }));
    let w = windows(&port);
    let places = Places::default();
    w.settle(&[ns(1)], &places);
    assert_eq!(port.row(&ns(1)).unwrap().0, stale);
    port.0.lock().unwrap().fail_read = false;
    w.tick(&places, Instant::now());
    let (row, revision) = port.row(&ns(1)).unwrap();
    assert!(row.buckets.is_empty());
    assert_eq!((revision, row.epoch), (10, 4));
}

fn reader(port: &std::sync::Arc<MapPort>, n: u8) -> NodeWindows {
    let w = NodeWindows::new(
        NodeId::from_bytes([n; 16]).unwrap(),
        std::sync::Arc::clone(port) as _,
    );
    w.ready();
    w
}

/// q90 Q3 ALLOW (in-process two-node bed over one metadata map): node X lists bucket 1 and answers a write; node B's
/// read of bucket 1 waits until X published it and rewrote its row with a mark past B's arrival, then passes (a DELETE
/// commits only then, so X's replay can never undo it). A bucket X does not list never waits, and B's own row never
/// holds B.
#[test]
fn q90_another_nodes_read_waits_for_the_writers_mark_then_passes() {
    let port = std::sync::Arc::new(MapPort::with(|_| {}));
    let x = windows(&port);
    let places = Places::default();
    let floor = 105;
    places.take(bucket(1), floor);
    assert!(x.ensure_listed(&ns(1), bucket(1), &places));
    let b = reader(&port, 0x6B);
    // ALLOW: an unaffected bucket passes with no wait
    let slept = std::cell::Cell::new(0u32);
    let count = |_: Duration| slept.set(slept.get() + 1);
    assert!(b.hold_for(&ns(1), bucket(2), Duration::from_millis(500), &count));
    assert_eq!(slept.get(), 0);
    // the hot bucket waits; while B sleeps, X publishes and its next tick moves the mark past B's arrival
    let publish = |_: Duration| {
        slept.set(slept.get() + 1);
        if slept.get() == 2 {
            places.finish(bucket(1), floor);
            x.finished();
            x.tick(&places, Instant::now() + ROW_PERIOD);
        }
    };
    assert!(b.hold_for(&ns(1), bucket(1), Duration::from_millis(500), &publish));
    assert_eq!(slept.get(), 2);
    assert_eq!(b.refusal_count(), 0);
    // X's own reads never wait on X's row
    places.take(bucket(3), 400);
    assert!(x.ensure_listed(&ns(1), bucket(3), &places));
    assert!(x.hold_for(&ns(1), bucket(3), Duration::ZERO, &|_| {}));
}

/// q90 Q3 DENY (writer down): X's row lists bucket 1 and is never rewritten, so B's read (or DELETE) waits out its
/// bound and is refused as unavailable: never served the old version, never a 404 after X's 200.
#[test]
fn q90_a_down_writers_bucket_is_refused_on_other_nodes() {
    let port = std::sync::Arc::new(MapPort::with(|_| {}));
    let x = windows(&port);
    let places = Places::default();
    places.take(bucket(1), 105);
    assert!(x.ensure_listed(&ns(1), bucket(1), &places));
    let b = reader(&port, 0x6B);
    let slept = std::cell::Cell::new(0u32);
    let count = |_: Duration| slept.set(slept.get() + 1);
    assert!(!b.hold_for(&ns(1), bucket(1), Duration::from_millis(500), &count));
    assert_eq!((slept.get(), b.refusal_count()), (5, 1));
    // ALLOW: another bucket of the namespace still serves
    assert!(b.hold_for(&ns(1), bucket(2), Duration::from_millis(500), &count));
}

/// q90 Q3 DENY (Q1 review L3): a namespace whose rows cannot be read whole (a full page past the bound, or the store
/// down) fails the barrier closed, never passes it.
#[test]
fn q90_a_namespace_read_that_cannot_be_whole_fails_the_barrier_closed() {
    let port = std::sync::Arc::new(MapPort::with(|i| i.fail_rows = true));
    let b = reader(&port, 0x6B);
    assert!(!b.hold_for(&ns(1), bucket(1), Duration::from_millis(500), &|_| {}));
    assert_eq!(b.refusal_count(), 1);
    // a read that fails while waiting is refused too
    let port = std::sync::Arc::new(MapPort::with(|i| {
        i.others.insert(
            ns(1),
            vec![NodeWindow {
                node: vec![0x5A; 16],
                s: 100,
                mark: 90,
                buckets: vec![vec![1; 16]],
                epoch: 1,
                seen: 0,
                features: 0,
            }],
        );
    }));
    let b = reader(&port, 0x6B);
    let fail = |_: Duration| port.0.lock().unwrap().fail_rows = true;
    assert!(!b.hold_for(&ns(1), bucket(1), Duration::from_millis(500), &fail));
}

/// q90 Q3 DENY (given up): a place whose publication never settles (stalled, or given up until the restart's replay
/// settles or quarantines it) keeps its floor, so X's heartbeat rewrites never move the mark past it and every other
/// node keeps refusing the bucket: an answered write is never hidden behind a passed mark.
#[test]
fn q90_an_unsettled_place_holds_the_mark_and_other_nodes_keep_refusing() {
    let port = std::sync::Arc::new(MapPort::with(|_| {}));
    let x = windows(&port);
    let places = Places::default();
    places.take(bucket(1), 105);
    assert!(x.ensure_listed(&ns(1), bucket(1), &places));
    let b = reader(&port, 0x6B);
    let mut now = Instant::now();
    for _ in 0..5 {
        now += ROW_HEARTBEAT;
        x.tick(&places, now);
        let (row, _) = port.row(&ns(1)).unwrap();
        assert_eq!((listed(&row), row.mark), (vec![1], 105));
        assert!(row.s > 105);
        assert!(!b.hold_for(&ns(1), bucket(1), Duration::ZERO, &|_| {}));
    }
}

/// q90 Q3, the PR's latency numbers (in-process two-node bed over one metadata map, real threads and real sleeps; no
/// TiKV, so only the barrier's own waits are measured): a GET of a bucket the writer does not list, and of a hot bucket
/// the writer keeps writing (each read arrives just after an answered write, its publication taking 2 ms). The barrier
/// adds nothing to the unaffected bucket and at most one row period plus the publication to the hot one.
#[test]
#[allow(clippy::print_stderr)]
fn q90_barrier_latency_unaffected_and_hot_bucket() {
    use std::sync::Arc;
    let port = Arc::new(MapPort::with(|_| {}));
    let x = Arc::new(windows(&port));
    let places: Arc<Places> = Arc::new(Places::default());
    super::node_window::spawn_ticks(
        Arc::clone(&x),
        Arc::clone(&places) as Arc<dyn PendingPlaces + Send + Sync>,
        Vec::new(),
    )
    .unwrap();
    let b = reader(&port, 0x6B);
    let pct = |mut v: Vec<Duration>| {
        v.sort();
        let at = |q: usize| v[(v.len() * q / 100).min(v.len() - 1)];
        (at(50), at(99))
    };
    let n = 30u64;
    let mut cold = Vec::new();
    let mut hot = Vec::new();
    for _ in 0..n {
        // the place's floor: a TSO completed before it was taken
        let floor = port.tso().unwrap();
        places.take(bucket(1), floor);
        assert!(x.ensure_listed(&ns(1), bucket(1), &*places));
        let (p, w) = (Arc::clone(&places), Arc::clone(&x));
        let publisher = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(2));
            p.finish(bucket(1), floor);
            w.finished();
        });
        let t = Instant::now();
        assert!(b.hold_for(
            &ns(1),
            bucket(2),
            Duration::from_secs(5),
            &std::thread::sleep
        ));
        cold.push(t.elapsed());
        let t = Instant::now();
        assert!(b.hold_for(
            &ns(1),
            bucket(1),
            Duration::from_secs(5),
            &std::thread::sleep
        ));
        hot.push(t.elapsed());
        publisher.join().unwrap();
    }
    let ((c50, c99), (h50, h99)) = (pct(cold), pct(hot));
    eprintln!(
        "q90 barrier latency over {n} reads: unaffected p50 {c50:?} p99 {c99:?}; hot p50 {h50:?} p99 {h99:?}"
    );
    assert!(c99 < Duration::from_millis(50));
    assert!(h99 <= ROW_PERIOD * 4);
}

/// E4c: a node with no pool of its own serves META reads only while its own row lists no bucket in any namespace.
/// ALLOW: no row, or a row that lists nothing. DENY: a row that still lists a bucket (a crashed process that had a
/// pool and owes its replay) keeps the node refused; a failed read is an error (retried), never a pass.
#[test]
fn e4c_a_pool_less_node_serves_only_when_its_own_rows_list_nothing() {
    let empty = std::sync::Arc::new(MapPort::with(|_| {}));
    assert!(own_rows_clear(&*empty, node(), &[ns(1), ns(2)]).unwrap());
    let row = |buckets: Vec<Vec<u8>>| NodeWindow {
        node: node().as_bytes().to_vec(),
        s: 60,
        mark: 40,
        buckets,
        epoch: 3,
        seen: 0,
        features: 0,
    };
    let drained = std::sync::Arc::new(MapPort::with(|i| {
        i.rows.insert(ns(1), (row(vec![]), 4));
    }));
    assert!(own_rows_clear(&*drained, node(), &[ns(1), ns(2)]).unwrap());
    let owed = std::sync::Arc::new(MapPort::with(|i| {
        i.rows.insert(ns(2), (row(vec![vec![7; 16]]), 4));
    }));
    assert!(!own_rows_clear(&*owed, node(), &[ns(1), ns(2)]).unwrap());
    let down = std::sync::Arc::new(MapPort::with(|i| i.fail_read = true));
    assert!(own_rows_clear(&*down, node(), &[ns(1)]).is_err());
}

/// E4c (#1872 review M1, M2): ALLOW: a pool-less node of a bed marks its replay done without a pool (S6.23 M1: every
/// bed node, a lone one too, lists before it stamps, so its empty own row proves nothing is left). DENY: a pool-less
/// node of a start that keeps no window rows (a product source: its empty own row proves nothing) and a node with a
/// pool (it waits for its own replay) never take the pool-less start.
#[cfg(feature = "bed-config-source")]
#[test]
fn e4c_only_a_pool_less_node_of_a_multi_holder_bed_skips_the_replay() {
    use crate::exec::serve::pool_less_start;
    assert!(pool_less_start(false, true));
    assert!(!pool_less_start(false, false));
    assert!(!pool_less_start(true, true));
    assert!(!pool_less_start(true, false));
}

/// q79 C8d (nv-stx's SEAM-05 ruling, conditions 1 and 3): the verdict of CP-017's cross-node barrier over one read of
/// the rows. Pending: another node's row lists the bucket and has not settled past the read (`mark <= T_R`); a node
/// absent from this start's holders (joined later) counts the same; a failed read is pending (fail closed); with no
/// identity of its own, every listing row counts. Not pending: only this node's own row lists it (one storage node),
/// another node's row settled past the read, or lists only other buckets.
#[test]
fn c8d_the_cross_node_reclaim_barrier_waits_on_any_other_nodes_unsettled_listing() {
    use super::node_window::{ROW_PERIOD, remote_rows_hold, settled_wait};
    let (own, peer, joined) = (
        NodeId::from_bytes([0x0A; 16]).unwrap(),
        NodeId::from_bytes([0x0B; 16]).unwrap(),
        NodeId::from_bytes([0x0C; 16]).unwrap(),
    );
    let row = |n: NodeId, mark: u64, b: &[u8]| NodeWindow {
        node: n.as_bytes().to_vec(),
        s: mark,
        mark,
        buckets: b.iter().map(|x| bucket(*x).as_bytes().to_vec()).collect(),
        ..NodeWindow::default()
    };
    let t_r = 100;
    // pending: a peer's unsettled listing, a node that joined after the start, no identity of our own
    assert!(remote_rows_hold(
        &[row(peer, 90, &[1])],
        Some(own),
        bucket(1),
        t_r
    ));
    assert!(remote_rows_hold(
        &[row(own, 90, &[]), row(joined, 50, &[1])],
        Some(own),
        bucket(1),
        t_r
    ));
    assert!(remote_rows_hold(
        &[row(own, 90, &[1])],
        None,
        bucket(1),
        t_r
    ));
    // not pending: own row only (one storage node), a peer settled past T_R on a later re-read, another bucket
    assert!(!remote_rows_hold(
        &[row(own, 90, &[1])],
        Some(own),
        bucket(1),
        t_r
    ));
    assert!(!remote_rows_hold(
        &[row(peer, 101, &[1])],
        Some(own),
        bucket(1),
        t_r
    ));
    assert!(!remote_rows_hold(
        &[row(peer, 90, &[2])],
        Some(own),
        bucket(1),
        t_r
    ));
    assert!(!remote_rows_hold(&[], Some(own), bucket(1), t_r));

    // review HIGH-1: every read's own snapshot is above every row it returns, so the verdict must judge re-reads
    // against the FIRST read's T_R. A peer that settles past it on a re-read passes; one that never does is pending
    // once the bound runs out; an unreadable first read or re-read is pending (fail closed).
    let run = |reads: Vec<Result<(u64, Vec<NodeWindow>), NvStxError>>, bound: Duration| {
        let reads = std::sync::Mutex::new(std::collections::VecDeque::from(reads));
        let slept = std::sync::Mutex::new(Duration::ZERO);
        let pending = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(settled_wait(
                || {
                    let next = reads.lock().unwrap().pop_front().expect("a scripted read");
                    async move { next }
                },
                Some(own),
                bucket(1),
                bound,
                |d| {
                    *slept.lock().unwrap() += d;
                    async {}
                },
            ));
        (pending, *slept.lock().unwrap())
    };
    let bound = Duration::from_secs(3);
    // each read's snapshot is above its rows: 100 > 90, then 200 > 150
    let (pending, slept) = run(
        vec![
            Ok((100, vec![row(peer, 90, &[1])])),
            Ok((200, vec![row(peer, 150, &[1])])),
        ],
        bound,
    );
    assert!(!pending, "a peer that settled past the first T_R passes");
    assert_eq!(slept, ROW_PERIOD);
    let rounds = (bound.as_millis() / ROW_PERIOD.as_millis()) as u64;
    let never = (0..=rounds)
        .map(|i| Ok((100 + i * 10, vec![row(peer, 90, &[1])])))
        .collect();
    let (pending, slept) = run(never, bound);
    assert!(
        pending,
        "a peer that never settles past T_R is pending after the bound"
    );
    assert!(slept <= bound && slept + ROW_PERIOD > bound, "{slept:?}");
    let failed = || Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
    assert!(run(vec![failed()], bound).0);
    assert!(run(vec![Ok((100, vec![row(peer, 90, &[1])])), failed()], bound).0);
    assert_eq!(
        run(vec![Ok((100, vec![row(own, 90, &[1])]))], bound),
        (false, Duration::ZERO)
    );
}

/// q79 C8d (condition 3), pinned in the source (the start has no in-process harness): the start installs the barrier
/// on every bed start, unconditionally (never behind the holder count, and S6.29-P4c: behind no feature, so a product
/// start installs it too), and before the reclaimer thread spawns.
#[test]
fn c8d_every_bed_start_installs_the_barrier_before_the_reclaimer() {
    let src = include_str!("serve.rs");
    let at = |needle: &str| {
        src.find(needle)
            .unwrap_or_else(|| panic!("{needle} not found"))
    };
    let install = at("let _ = self.reclaim.live().set_remote(remote);");
    assert!(
        install < at("        spawn_reclaimer(\n"),
        "installed before the reclaimer spawns"
    );
    let before = &src[install.saturating_sub(400)..install];
    assert!(
        before.contains("\n        {\n            let own"),
        "installed in a plain block of the start"
    );
    assert!(
        !before.contains("#[cfg(") && !before.contains(" if "),
        "installed unconditionally, in every build"
    );
    assert!(
        !before.contains("window_source") && !before.contains("holder"),
        "never behind the holder count"
    );
}

/// What [`StepClock`] runs after each sleep, given the sleep's number.
type SleepHook = Box<dyn FnMut(u32) + Send>;

/// A window clock that moves only when slept on, running `on_sleep` after each sleep (S6.23 leave tests).
#[derive(Default)]
struct StepClock {
    now: Mutex<Duration>,
    sleeps: Mutex<u32>,
    on_sleep: Mutex<Option<SleepHook>>,
}

impl WindowClock for StepClock {
    fn now(&self) -> Duration {
        *self.now.lock().unwrap()
    }
    fn sleep(&self, d: Duration) {
        *self.now.lock().unwrap() += d;
        let n = {
            let mut k = self.sleeps.lock().unwrap();
            *k += 1;
            *k
        };
        if let Some(f) = self.on_sleep.lock().unwrap().as_mut() {
            f(n);
        }
    }
}

fn leaver(port: &std::sync::Arc<MapPort>, clock: &std::sync::Arc<StepClock>) -> NodeWindows {
    let w = NodeWindows::with_clock(
        node(),
        std::sync::Arc::clone(port) as _,
        std::sync::Arc::clone(clock) as _,
    );
    w.ready();
    w
}

/// S6.23 planned leave ALLOW (S6.22 design §5.2): node X lists buckets in two namespaces and stops; once its pending
/// places publish, the leave rewrites both rows with no bucket, so node B's read of X's bucket passes at once instead
/// of being refused until X restarts. DENY: a one-sync write arriving during the leave is not listed (it takes
/// two-sync, counted) and no row is written for it.
#[test]
fn s623_a_planned_leave_publishes_its_window_and_holds_no_bucket_elsewhere() {
    let port = std::sync::Arc::new(MapPort::with(|_| {}));
    let clock = std::sync::Arc::new(StepClock::default());
    let x = leaver(&port, &clock);
    let places = std::sync::Arc::new(Places::default());
    places.take(bucket(1), 105);
    places.take(bucket(2), 106);
    assert!(x.ensure_listed(&ns(1), bucket(1), &*places));
    assert!(x.ensure_listed(&ns(2), bucket(2), &*places));
    let b = reader(&port, 0x6B);
    // before the leave, B's read of bucket 1 is held by X's row (q90 Q3)
    assert!(!b.hold_for(&ns(1), bucket(1), Duration::ZERO, &|_| {}));
    // X's publications land while the leave waits
    let p = std::sync::Arc::clone(&places);
    *clock.on_sleep.lock().unwrap() = Some(Box::new(move |n| {
        if n == 1 {
            p.finish(bucket(1), 105);
            p.finish(bucket(2), 106);
        }
    }));
    let left = x.leave(&*places, LEAVE_BOUND);
    assert_eq!(
        left,
        Left {
            cleared: 2,
            kept: 0,
            open: 0,
            waited: ROW_PERIOD,
        }
    );
    assert!(port.row(&ns(1)).unwrap().0.buckets.is_empty());
    assert!(port.row(&ns(2)).unwrap().0.buckets.is_empty());
    // ALLOW: B's read passes with no wait
    let slept = std::cell::Cell::new(0u32);
    assert!(
        b.hold_for(&ns(1), bucket(1), Duration::from_millis(500), &|_| slept
            .set(slept.get() + 1))
    );
    assert_eq!(slept.get(), 0);
    // DENY: nothing is listed after the leave began, already-confirmed bucket or new one
    let writes = port.writes();
    places.take(bucket(1), 200);
    assert!(!x.ensure_listed(&ns(1), bucket(1), &*places));
    places.take(bucket(3), 201);
    assert!(!x.ensure_listed(&ns(1), bucket(3), &*places));
    assert_eq!((x.two_sync_count(), port.writes()), (2, writes));
}

/// S6.23 planned leave DENY (fail closed): a place still pending at the bound keeps its bucket listed, so B keeps
/// refusing it (X's restart replay publishes it); the drained bucket of the same row is dropped and B serves it. A leave
/// before the crash replay finished rewrites nothing.
#[test]
fn s623_a_place_pending_at_the_bound_keeps_its_bucket_listed() {
    let port = std::sync::Arc::new(MapPort::with(|_| {}));
    let clock = std::sync::Arc::new(StepClock::default());
    let x = leaver(&port, &clock);
    let places = Places::default();
    places.take(bucket(1), 105);
    places.take(bucket(2), 106);
    assert!(x.ensure_listed(&ns(1), bucket(1), &places));
    assert!(x.ensure_listed(&ns(1), bucket(2), &places));
    places.finish(bucket(2), 106);
    let bound = Duration::from_secs(1);
    let left = x.leave(&places, bound);
    assert_eq!((left.cleared, left.kept, left.open), (0, 1, 1));
    assert!(left.waited >= bound);
    let (row, _) = port.row(&ns(1)).unwrap();
    assert_eq!(listed(&row), vec![1]);
    assert_eq!(
        row.mark, 105,
        "the pending place's floor still bounds the mark"
    );
    let b = reader(&port, 0x6B);
    assert!(!b.hold_for(&ns(1), bucket(1), Duration::ZERO, &|_| {}));
    assert!(b.hold_for(&ns(1), bucket(2), Duration::ZERO, &|_| {}));

    // not ready (the crash replay has not finished): nothing is written
    let port2 = std::sync::Arc::new(MapPort::with(|_| {}));
    let early = NodeWindows::with_clock(
        node(),
        std::sync::Arc::clone(&port2) as _,
        std::sync::Arc::clone(&clock) as _,
    );
    assert_eq!(early.leave(&places, bound), Left::default());
    assert_eq!(port2.writes(), 0);
}

/// Another node's row as it left it: no bucket, `seen` 40 and never moving, `features` as given.
fn peer_row(features: u32) -> NodeWindow {
    NodeWindow {
        node: vec![0x6B; 16],
        s: 50,
        mark: 50,
        buckets: Vec::new(),
        epoch: 1,
        seen: 40,
        features,
    }
}

/// S6.23 departed rows ALLOW: a node that left cleanly wrote its row departed, so this node's listing handshake does not
/// wait for that row's `seen`. DENY (unchanged): the same row without the bit, its `seen` stale, still holds the
/// handshake for `LEASE + MARGIN`, as for any node that may still serve reads from its cache.
#[test]
fn s623_a_departed_row_skips_the_listing_handshake_and_a_stale_one_still_waits() {
    for (features, waits) in [
        (NODE_WINDOW_DEPARTED | NODE_WINDOW_UPLOAD_BARRIER, false),
        (NODE_WINDOW_UPLOAD_BARRIER, true),
    ] {
        let port = std::sync::Arc::new(MapPort::with(|i| {
            i.others.insert(ns(1), vec![peer_row(features)]);
        }));
        let clock = std::sync::Arc::new(StepClock::default());
        let w = leaver(&port, &clock);
        let places = Places::default();
        places.take(bucket(1), 95);
        assert!(w.ensure_listed(&ns(1), bucket(1), &places));
        let waited = clock.now();
        if waits {
            assert!(waited >= LEASE + MARGIN, "{waited:?}");
        } else {
            assert_eq!(waited, Duration::ZERO);
        }
    }
}

/// S6.23 departed rows: a leave writes every row of this process departed, an empty one too, then neither refreshes
/// nor serves a cache read. The next process for the node does not lease from a snapshot that holds only its departed
/// row (DENY); its refresh rewrites the row without the bit, and the next refresh leases (ALLOW).
#[test]
fn s623_a_leave_writes_every_row_departed_and_the_next_process_clears_it_before_leasing() {
    let port = std::sync::Arc::new(MapPort::with(|_| {}));
    let clock = std::sync::Arc::new(StepClock::default());
    let x = leaver(&port, &clock);
    let places = Places::default();
    // F2: the first refresh writes the row, the second (whose snapshot holds it) leases
    x.refresh(&ns(1), &places);
    x.refresh(&ns(1), &places);
    assert!(x.fast_pass(&ns(1), bucket(9)));
    places.take(bucket(2), 105);
    assert!(x.ensure_listed(&ns(2), bucket(2), &places));
    places.finish(bucket(2), 105);
    let left = x.leave(&places, LEAVE_BOUND);
    assert_eq!((left.cleared, left.kept, left.open), (2, 0, 0));
    for n in [ns(1), ns(2)] {
        let (row, _) = port.row(&n).unwrap();
        assert!(row.buckets.is_empty());
        assert_ne!(row.features & NODE_WINDOW_DEPARTED, 0, "{n:?}");
    }
    // the leaving process serves no cache read and publishes no `seen`
    let writes = port.writes();
    assert!(!x.fast_pass(&ns(1), bucket(9)));
    x.refresh(&ns(1), &places);
    assert_eq!(port.writes(), writes);

    // the next process for the node
    let y = leaver(&port, &clock);
    y.refresh(&ns(1), &places);
    assert!(
        !y.fast_pass(&ns(1), bucket(9)),
        "DENY: no lease from a snapshot holding only the departed row"
    );
    let (row, _) = port.row(&ns(1)).unwrap();
    assert_eq!(row.features & NODE_WINDOW_DEPARTED, 0);
    assert!(row.epoch > 1);
    y.refresh(&ns(1), &places);
    assert!(
        y.fast_pass(&ns(1), bucket(9)),
        "ALLOW: leased once its own row is back"
    );
}

/// S6.23 planned leave DENY (#2429 holds): a writer lock refused the live publication of bucket 1's answered PUT
/// (`hold_refused`, then its place is released). The leave keeps the held bucket listed with its mark at `HELD_FLOOR`,
/// so the row is never written empty or departed and B keeps refusing bucket 1 until a later start publishes it; it does not wait
/// for the bound (a held bucket never drains in this process). The drained bucket 2 of the same row is dropped and B
/// serves it.
#[test]
fn s623_a_leave_keeps_a_held_bucket_listed_and_never_writes_its_row_empty() {
    use super::node_window::HELD_FLOOR;
    let port = std::sync::Arc::new(MapPort::with(|_| {}));
    let clock = std::sync::Arc::new(StepClock::default());
    let x = leaver(&port, &clock);
    let places = Places::default();
    places.take(bucket(1), 105);
    places.take(bucket(2), 106);
    assert!(x.ensure_listed(&ns(1), bucket(1), &places));
    assert!(x.ensure_listed(&ns(1), bucket(2), &places));
    x.hold_refused(bucket(1));
    places.finish(bucket(1), 105);
    places.finish(bucket(2), 106);
    let left = x.leave(&places, LEAVE_BOUND);
    assert_eq!(
        left,
        Left {
            cleared: 0,
            kept: 1,
            open: 1,
            waited: Duration::ZERO,
        }
    );
    let (row, _) = port.row(&ns(1)).unwrap();
    assert_eq!(listed(&row), vec![1], "the held bucket stays listed");
    assert_eq!(row.mark, HELD_FLOOR);
    assert_eq!(
        row.features & NODE_WINDOW_DEPARTED,
        0,
        "a row holding a held bucket is never written departed"
    );
    let b = reader(&port, 0x6B);
    assert!(!b.hold_for(&ns(1), bucket(1), Duration::ZERO, &|_| {}));
    assert!(b.hold_for(&ns(1), bucket(2), Duration::ZERO, &|_| {}));
}
