//! S6.29-P4a: the q90 NodeWindow in a product build (built in every `data-path` test build, the product's included).
//! A single-holder product start keeps no window and makes no NodeWindow call; a multi-holder one keeps its rows,
//! written only once its join committed, started after the lease and before the META reads open; its writes stay
//! two-sync behind `bench_ack::product_cluster_one_sync_ready`; and a namespace whose rows do not cover the holders
//! refuses a cross-node read (retryable), never serves it stale.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};
use nv_stx_metadata::records::node_window::{NODE_WINDOW_UPLOAD_BARRIER, NodeWindow};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, NamespaceId, NodeId, TenantId};

use super::bench_ack::{
    BenchAck, OneSyncFallback, cross_node_barrier, object_meta_gate, product_cluster_one_sync_ready,
};
use super::node_window::{
    HolderFloor, NodeWindows, PendingPlaces, WindowPort, product_holders, spawn_ticks_after_join,
    starts_product_window,
};
use super::writer_lease::WriterLease;

const A: u8 = 0xA1;
const B: u8 = 0xB2;

fn id(n: u8) -> NodeId {
    NodeId::from_bytes([n; 16]).unwrap()
}

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x71; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x72; 16]).unwrap(),
    }
}

fn bucket() -> BucketId {
    BucketId::from_bytes([0x0B; 16]).unwrap()
}

/// A row of `node` listing nothing, settled at `s`.
fn empty_row(node: u8, s: u64) -> NodeWindow {
    NodeWindow {
        node: vec![node; 16],
        s,
        mark: s,
        buckets: Vec::new(),
        epoch: 1,
        // a node that refreshed once (a row that never published `seen` turns the cache off, q90 Q4 L3)
        seen: 1,
        features: 0,
    }
}

/// Each (namespace, node)'s row and its revision.
type RowMap = HashMap<(NamespaceScope, [u8; 16]), (NodeWindow, u64)>;

/// Every node's rows of every namespace (keyed by node), with a count of each call kind.
#[derive(Default)]
struct Rows {
    rows: Mutex<RowMap>,
    tso: AtomicU64,
    reads: AtomicU64,
    scans: AtomicU64,
    writes: AtomicU64,
}

impl Rows {
    fn put(&self, n: &NamespaceScope, row: NodeWindow) {
        let node = <[u8; 16]>::try_from(row.node.as_slice()).unwrap();
        let mut m = self.rows.lock().unwrap();
        let rev = m.get(&(*n, node)).map_or(0, |(_, r)| *r) + 1;
        m.insert((*n, node), (row, rev));
    }
    fn get(&self, n: &NamespaceScope, node: u8) -> Option<NodeWindow> {
        self.rows
            .lock()
            .unwrap()
            .get(&(*n, [node; 16]))
            .map(|(w, _)| w.clone())
    }
    fn calls(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
            + self.scans.load(Ordering::Relaxed)
            + self.writes.load(Ordering::Relaxed)
    }
}

impl WindowPort for Rows {
    fn tso(&self) -> Result<u64, NvStxError> {
        Ok(self.tso.fetch_add(10, Ordering::Relaxed) + 1000)
    }
    fn read(
        &self,
        n: &NamespaceScope,
        node: NodeId,
    ) -> Result<Option<(NodeWindow, u64)>, NvStxError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        Ok(self
            .rows
            .lock()
            .unwrap()
            .get(&(*n, *node.as_bytes()))
            .cloned())
    }
    fn rows(&self, n: &NamespaceScope) -> Result<(u64, Vec<NodeWindow>), NvStxError> {
        self.scans.fetch_add(1, Ordering::Relaxed);
        let t = self.tso()?;
        let rows = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|((s, _), _)| s == n)
            .map(|(_, (w, _))| w.clone())
            .collect();
        Ok((t, rows))
    }
    fn write(
        &self,
        n: &NamespaceScope,
        row: &NodeWindow,
        expected: Option<u64>,
    ) -> Result<u64, NvStxError> {
        let node = <[u8; 16]>::try_from(row.node.as_slice()).unwrap();
        let mut m = self.rows.lock().unwrap();
        let current = m.get(&(*n, node)).map(|(_, r)| *r);
        if current != expected {
            return Err(NvStxError::builder(md::MD_CONFLICT).build());
        }
        nv_stx_metadata::records::publication::encode_body(row).expect("a valid row");
        let rev = current.unwrap_or(0) + 1;
        m.insert((*n, node), (row.clone(), rev));
        self.writes.fetch_add(1, Ordering::Relaxed);
        Ok(rev)
    }
}

struct NoPlaces;

impl PendingPlaces for NoPlaces {
    fn pending_in(&self, _: &BTreeSet<BucketId>) -> (BTreeSet<BucketId>, Option<u64>) {
        (BTreeSet::new(), None)
    }
}

fn record(members: Vec<(u8, MemberState)>) -> ClusterMembership {
    ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        created_on_empty: false,
        members: members
            .into_iter()
            .map(|(n, s)| Member {
                node: vec![n; 16],
                state: s as i32,
                instance_generation: 1,
                protocol: 1,
                fenced_at_generation: 0,
                windowless_acks: false,
            })
            .collect(),
    }
}

/// `exec/serve.rs`, comments and whitespace removed (the hosted start needs a live CP-019 authority, so its arms are
/// pinned in the source, as `membership_product_tests` does).
fn serve_src() -> String {
    include_str!("serve.rs")
        .lines()
        .map(|l| l.find("//").map_or(l, |c| &l[..c]))
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

fn once(src: &str, needle: &str) -> usize {
    assert_eq!(src.matches(needle).count(), 1, "once: {needle}");
    src.find(needle).unwrap()
}

/// ALLOW (no single-node change). A product start with one holder and membership off keeps no window: the decision
/// says so, the start returns before it builds the CP-019 port, and a process with no window passes the cross-node
/// barrier with no metadata call (the PUT's listing and the META barrier are guarded by the same unset window). A
/// declared lone node whose membership count is known is the same; one whose count is not known yet keeps a window
/// (fail closed).
#[test]
fn p4a_single_holder_product_starts_no_window_and_makes_no_window_call() {
    assert_eq!(product_holders(1, None), Some(1));
    assert!(!starts_product_window(product_holders(1, None)));
    assert!(starts_product_window(product_holders(2, None)));
    let lease = WriterLease::new(true, id(A), [7; 16], 20_000, 5_000);
    assert!(
        starts_product_window(product_holders(1, Some(&lease))),
        "an unknown membership count keeps a window (fail closed)"
    );
    lease.note_members(Some(&record(vec![(A, MemberState::Joining)])));
    assert!(!starts_product_window(product_holders(1, Some(&lease))));
    lease.note_members(Some(&record(vec![
        (A, MemberState::Joining),
        (B, MemberState::Active),
    ])));
    assert!(starts_product_window(product_holders(1, Some(&lease))));

    let src = serve_src();
    let start = once(&src, "fnstart_product_window(");
    let decide = once(
        &src,
        "letcount=product_holders(holders.len(),lease.as_deref());if!starts_product_window(count){return;}",
    );
    let port = start + src[start..].find("letport=Arc::new(MdWindow{").unwrap();
    assert!(
        start < decide && decide < port,
        "decided before any port exists"
    );

    let ack = object_meta_gate(None, true).expect("on");
    assert!(!ack.window_kept());
    assert!(cross_node_barrier(&ack, &ns(), bucket()));
    // with one holder no process fallback: one-sync stays as it is today
    let f = OneSyncFallback::of_holders(
        true,
        1,
        "the signed catalog",
        product_cluster_one_sync_ready(),
    );
    assert_eq!(f.process, None);
    f.apply(&ack);
    assert!(ack.admit(bucket(), b"k").is_some(), "one-sync kept");
}

/// The start order: the product lease and join first, then the window, then the META reads open; inside the window
/// start the held buckets are noted before the rows may be rewritten and the window is shared before its thread runs,
/// and the thread is the join-gated one. The lease no longer takes the replay's left-unpublished buckets (the window,
/// after it, does).
#[test]
fn p4a_product_window_starts_after_the_lease_and_before_mark_replayed() {
    let src = serve_src();
    let lease = once(
        &src,
        "ifself.product_membership&&letSome(b)=self.bench.as_ref(){self.start_product_lease(b,product_release_list(product_window.as_ref()));}",
    );
    let window = once(
        &src,
        "ifletSome(b)=self.bench.as_ref()&&letSome((holders,namespaces))=product_window{self.start_product_window(b,holders,namespaces);}",
    );
    // the hosted start's own (the pool-less bed start has another)
    let replayed = window + src[window..].find("b.mark_replayed();").unwrap();
    assert!(
        lease < window && window < replayed,
        "lease, window, META reads"
    );
    let start = once(&src, "fnstart_product_window(");
    let body = &src[start..start + src[start + 3..].find("fn").unwrap()];
    let at = |n: &str| body.find(n).unwrap_or_else(|| panic!("{n}: {body}"));
    assert!(at("windows.hold_replayed(self.left_unpublished.take());") < at("windows.ready();"));
    assert!(at("windows.ready();") < at("bench.set_window(Arc::clone(&windows));"));
    assert!(
        at("bench.set_window(Arc::clone(&windows));")
            < at("spawn_ticks_after_join(windows,pending,namespaces,lease)")
    );
    assert!(body.contains("NodeWindows::new(node,port).advertising(0)"));
    assert!(
        !body.contains("spawn_ticks("),
        "never the bed's ungated thread"
    );
    let pl = once(&src, "fnstart_product_lease(");
    let pl_body = &src[pl..pl + src[pl + 3..].find("fn").unwrap()];
    assert!(
        pl_body.contains("letleft=self.left_unpublished.noted();"),
        "{pl_body}"
    );
}

/// Behaviour of the join gate: a product node's rows are not written (no settle, no refresh) while its lease's join
/// has not committed, even with a crashed process's row listing a bucket; once the join commits the thread settles that
/// row (the bucket drained) and keeps rewriting it, and the product rows advertise no CP-017 barrier.
#[test]
fn p4a_product_rows_are_written_only_after_the_join() {
    let port = Arc::new(Rows::default());
    // the crashed process's row lists a bucket; another node's row exists
    let mut stale = empty_row(A, 50);
    stale.buckets = vec![bucket().as_bytes().to_vec()];
    stale.mark = 40;
    stale.features = NODE_WINDOW_UPLOAD_BARRIER;
    port.put(&ns(), stale);
    port.put(&ns(), empty_row(B, 60));
    let lease = Arc::new(WriterLease::new(true, id(A), [7; 16], 20_000, 5_000).require_join());
    let w = Arc::new(NodeWindows::new(id(A), Arc::clone(&port) as _).advertising(0));
    w.ready();
    spawn_ticks_after_join(
        Arc::clone(&w),
        Arc::new(NoPlaces),
        vec![ns()],
        Some(Arc::clone(&lease)),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        port.writes.load(Ordering::Relaxed),
        0,
        "no row before the join"
    );
    assert_eq!(port.get(&ns(), A).unwrap().buckets.len(), 1);
    lease.note_joined();
    let until = Instant::now() + Duration::from_secs(10);
    while port.get(&ns(), A).unwrap().buckets.len() == 1 {
        assert!(
            Instant::now() < until,
            "the joined node never settled its row"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let row = port.get(&ns(), A).unwrap();
    assert!(row.buckets.is_empty(), "settled after the join");
    assert_eq!(
        row.features & NODE_WINDOW_UPLOAD_BARRIER,
        0,
        "no CP-017 barrier advertised"
    );
    assert!(port.writes.load(Ordering::Relaxed) >= 1);
}

/// Writes stay two-sync on a multi-holder product (counted reason, the client never refused), with or without the
/// window kept, until the one product predicate flips.
#[test]
fn p4a_multi_holder_product_writes_stay_two_sync() {
    assert!(!product_cluster_one_sync_ready(), "P4b + P4c flip it");
    let f = OneSyncFallback::of_holders(
        true,
        2,
        "the signed catalog",
        product_cluster_one_sync_ready(),
    );
    let why = f.process.as_deref().expect("two-sync for the process");
    assert!(why.contains("2 storage nodes"), "{why}");
    assert!(why.contains("no cross-node one-sync"), "{why}");
    let ack: Arc<BenchAck> = object_meta_gate(None, true).expect("on");
    f.apply(&ack);
    let port = Arc::new(Rows::default());
    ack.set_window(Arc::new(
        NodeWindows::new(id(A), Arc::clone(&port) as _).advertising(0),
    ));
    assert!(ack.window_kept());
    assert!(ack.two_sync_everywhere());
    assert!(
        ack.admit(bucket(), b"k").is_none(),
        "no early place: two-sync"
    );
    assert_eq!(port.calls(), 0, "a two-sync PUT lists nothing");
}

/// DENY (fail closed, never a stale read). A newcomer B on a two-holder catalog next to a node A that ran alone (no
/// window, so no row): A's answered, unpublished one-sync writes are listed nowhere, so B's read of the namespace waits
/// and is refused (retryable), from the cache as well as the barrier. ALLOW: once A restarted on the two-holder catalog
/// and its row exists (listing nothing), the read passes.
#[test]
fn p4a_rows_fewer_than_holders_refuse_the_read() {
    let port = Arc::new(Rows::default());
    port.put(&ns(), empty_row(B, 900));
    let w = NodeWindows::new(id(B), Arc::clone(&port) as _).advertising(0);
    w.require_holders(HolderFloor {
        catalog: vec![id(A), id(B)],
        lease: None,
    });
    w.ready();
    w.refresh(&ns(), &NoPlaces);
    assert!(
        !w.fast_pass(&ns(), bucket()),
        "DENY: no cache pass while short"
    );
    let none = |_: Duration| {};
    assert!(
        !w.hold_for(&ns(), bucket(), Duration::from_millis(300), &none),
        "DENY: A has no row"
    );
    assert_eq!(w.refusal_count(), 1);
    // A restarts on the multi-holder catalog: its row exists, listing nothing
    port.put(&ns(), empty_row(A, 950));
    assert!(
        w.hold_for(&ns(), bucket(), Duration::from_millis(300), &none),
        "ALLOW: every holder has a row"
    );
    w.refresh(&ns(), &NoPlaces);
    assert!(
        w.fast_pass(&ns(), bucket()),
        "ALLOW: the cache passes again"
    );
}

/// The floor itself. Membership off: every other catalog holder needs a row (a stale row of a node outside the catalog
/// does not stand in for a missing holder). Membership on: the rows of distinct other nodes plus this one number at
/// least the record's ack-capable count, and an unknown count is never covered.
#[test]
fn p4a_holder_floor_covers_only_whole_namespaces() {
    let off = HolderFloor {
        catalog: vec![id(A), id(B)],
        lease: None,
    };
    assert!(!off.covered(id(B), &[]));
    assert!(!off.covered(id(B), &[empty_row(B, 1)]));
    assert!(
        !off.covered(id(B), &[empty_row(B, 1), empty_row(0xC3, 1)]),
        "an outsider's row"
    );
    assert!(off.covered(id(B), &[empty_row(A, 1)]));
    let lease = Arc::new(WriterLease::new(true, id(B), [7; 16], 20_000, 5_000));
    let on = HolderFloor {
        catalog: vec![id(B)],
        lease: Some(Arc::clone(&lease)),
    };
    assert!(
        !on.covered(id(B), &[empty_row(A, 1)]),
        "DENY: count unknown"
    );
    lease.note_members(Some(&record(vec![
        (A, MemberState::Joining),
        (B, MemberState::Joining),
    ])));
    assert!(!on.covered(id(B), &[empty_row(B, 1)]), "DENY: A has no row");
    assert!(on.covered(id(B), &[empty_row(A, 1), empty_row(B, 1)]));
    lease.note_members(None);
    assert!(
        !on.covered(id(B), &[empty_row(A, 1)]),
        "DENY: a failed read is not fewer holders"
    );
}

/// ALLOW (XO on #2996 review M1, q134 rolling upgrade). While multi-node product writes stay two-sync
/// (`product_cluster_one_sync_ready` is false), the start sets no holders floor, so a mixed multi-holder product (a
/// holder that is pre-P4a or has one-sync off writes no row) still serves its cross-node reads, never a 503.
#[test]
fn p4a_mixed_holder_read_is_served_while_multi_node_one_sync_is_off() {
    assert!(!super::bench_ack::product_cluster_one_sync_ready());
    let src = serve_src();
    let gate = once(
        &src,
        "ifsuper::bench_ack::product_cluster_one_sync_ready(){windows.require_holders(HolderFloor{",
    );
    assert!(gate > 0, "the floor is set only behind the predicate");
    // what the start builds with the predicate false: a window with no floor; holder A (pre-P4a) has no row
    let port = Arc::new(Rows::default());
    port.put(&ns(), empty_row(B, 900));
    let w = NodeWindows::new(id(B), Arc::clone(&port) as _).advertising(0);
    w.ready();
    w.refresh(&ns(), &NoPlaces);
    let none = |_: Duration| {};
    assert!(
        w.hold_for(&ns(), bucket(), Duration::from_millis(300), &none),
        "ALLOW: a mixed-holder read is served, not refused"
    );
    assert_eq!(w.refusal_count(), 0);
}
