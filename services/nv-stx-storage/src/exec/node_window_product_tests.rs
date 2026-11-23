//! S6.29-P4a: the q90 NodeWindow in a product build (built in every `data-path` test build, the product's included).
//! A single-holder product start keeps no window and makes no NodeWindow call; a multi-holder one keeps its rows,
//! written only once its join committed, started after the lease and before the META reads open; its writes follow
//! its ClusterMembership record (q150 P3-2: one-sync only as the sole ack-capable member), whatever its window; and a
//! namespace whose rows do not cover the holders
//! refuses a cross-node read (retryable), never serves it stale.
//!
//! S6.29-P4c (q79 C8d in the product build): every start, a product's included, installs CP-017's cross-node reclaim
//! barrier before its reclaimer, unconditionally; the barrier waits on another node's unsettled listing; the product
//! rows advertise it; and a multi-holder product Complete still takes two-sync, counted, while
//! `bench_ack::product_cluster_one_sync_ready` is false (S6.23 S2: under the q172 default `protection.ack_mode`).
//!
//! S6.23 S2 (XO ruling (a), case U): with the cluster's explicit `one-sync-windowed` setting, one-sync on and the
//! window
//! kept, several members ack single-copy one-sync at once through their own rows, each only once Active; a member
//! that keeps no rows is demoted as before (the `s623_` tests).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::catalog::AckMode;
use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};
use nv_stx_metadata::records::node_window::{NODE_WINDOW_UPLOAD_BARRIER, NodeWindow};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, NamespaceId, NodeId, TenantId};

use super::bench_ack::{
    BenchAck, OneSyncFallback, cross_node_barrier, object_meta_gate, product_cluster_one_sync_on,
    product_cluster_one_sync_ready,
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
                pending_buckets: Vec::new(),
                pending_all: false,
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

/// S6.23 S2: the predicate under the cluster's q172 default setting (`protection.ack_mode` absent or `two-sync`) with
/// every other input on (one-sync on, the window kept): `false`, as the const was before the predicate. The tests that
/// pinned the const's `false` keep pinning it for the default setting through this.
fn default_ready() -> bool {
    product_cluster_one_sync_ready(AckMode::default(), true, true)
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
        "letcount=product_holders(holders.len(),lease.as_deref());letcluster_on=bench.cluster_one_sync_on();\
         letkeeps=cluster_on||starts_product_window(count);if!keeps{return;}",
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
    let f = OneSyncFallback::of_holders(true, 1, "the signed catalog", default_ready());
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
    // S6.29-P4c: the product rows advertise CP-017's barrier as a bed's do (every start installs it)
    assert!(body.contains("letwindows=Arc::new(NodeWindows::new(node,port));"));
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
/// row (the bucket drained) and keeps rewriting it. S6.29-P4c: the product rows advertise CP-017's cross-node barrier,
/// which every start now installs before its reclaimer.
#[test]
fn p4a_product_rows_are_written_only_after_the_join() {
    let port = Arc::new(Rows::default());
    // the crashed process's row lists a bucket; another node's row exists
    let mut stale = empty_row(A, 50);
    stale.buckets = vec![bucket().as_bytes().to_vec()];
    stale.mark = 40;
    // written by a build that installed no barrier (pre-P4c)
    stale.features = 0;
    port.put(&ns(), stale);
    port.put(&ns(), empty_row(B, 60));
    let lease = Arc::new(WriterLease::new(true, id(A), [7; 16], 20_000, 5_000).require_join());
    let w = Arc::new(NodeWindows::new(id(A), Arc::clone(&port) as _));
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
    assert_ne!(
        row.features & NODE_WINDOW_UPLOAD_BARRIER,
        0,
        "the rewrite advertises CP-017's barrier (the crashed row did not)"
    );
    assert!(port.writes.load(Ordering::Relaxed) >= 1);
}

/// A ClusterMembership member entry of node `n` in `state` (protocol 2, generation 1).
fn member(n: u8, state: MemberState) -> Member {
    Member {
        node: vec![n; 16],
        state: state as i32,
        instance_generation: 1,
        protocol: super::membership::MEMBERSHIP_PROTOCOL,
        windowless_acks: false,
        fenced_at_generation: 0,
        pending_buckets: Vec::new(),
        pending_all: false,
    }
}

/// The record `map` holds before node A's start (`None`: no record yet, so A's join seeds it from the catalog).
fn membership_map(members: Option<Vec<Member>>) -> Arc<super::membership_product_tests::Map> {
    let map = Arc::new(super::membership_product_tests::Map::default());
    *map.record.lock().unwrap() = members.map(|m| {
        (
            ClusterMembership {
                cluster_epoch: 3,
                protocol_floor: super::membership::MEMBERSHIP_PROTOCOL,
                created_on_empty: false,
                members: m,
            },
            4,
        )
    });
    map
}

/// Node A's product start on the two-holder catalog [A, B], as `serve.rs` runs it after q150 P3-2: the catalog fallback
/// (`bench_ack::catalog_fallback`'s `OneSyncFallback::of_membership(2)`), the membership lease and join (seeding from
/// the catalog's holders when there is no record), and its window kept (the most permissive case: a start whose count
/// was not known yet keeps one). Answers the BenchAck, the lease, the join and the window's port.
fn membership_start(
    map: &Arc<super::membership_product_tests::Map>,
) -> (
    Arc<BenchAck>,
    Arc<WriterLease>,
    super::membership::Join,
    Arc<Rows>,
) {
    let (ack, lease, join) = super::membership_product_tests::product_node(map, id(A), 7, true);
    let join = super::membership::Join {
        holders: vec![id(A), id(B)],
        ..join
    };
    let f = OneSyncFallback::of_membership(2);
    assert_eq!(f.process, None, "no process fallback over holders[]");
    assert!(f.multi_holder);
    f.apply(&ack);
    let port = Arc::new(Rows::default());
    ack.set_window(Arc::new(NodeWindows::new(id(A), Arc::clone(&port) as _)));
    let _ = super::writer_lease::renew_and_join(
        &lease,
        &super::membership_product_tests::Rows::default(),
        Some(&join),
    );
    assert!(
        lease.joined() && lease.held_for_ack(),
        "harness: joined, the lease held"
    );
    (ack, lease, join, port)
}

/// S6.29-P4a after q150 P3-2 (XO COMPOSE ruling): on a two-holder catalog a product node's PUT decision follows its
/// ClusterMembership record, not the catalog's `holders[]`, not its window and not `product_cluster_one_sync_ready`
/// (still false). DENY: with another ack-capable member (a peer the join seeded Declared-seeded from the catalog, with
/// no record yet; or a live Active peer) the node answers no PUT one-sync (no early place, counted with the no-lease
/// PUTs, its rows list nothing) and the window start counts two holders. ALLOW: as the record's sole ack-capable member
/// (the other catalog holder Removed) it answers one-sync under its own windowless flag with `holders[]` still 2, and
/// the window start counts one holder.
#[test]
fn p4a_multi_holder_product_writes_follow_membership() {
    use super::membership_product_tests::mode_of;
    assert!(
        !default_ready(),
        "the q172 default setting keeps the predicate false"
    );
    // DENY: no record (the join seeds B Declared-seeded), then a live Active B
    for (tag, members) in [
        ("seeded", None),
        ("live", Some(vec![member(B, MemberState::Active)])),
    ] {
        let map = membership_map(members);
        let (ack, lease, join, port) = membership_start(&map);
        assert!(!ack.two_sync_everywhere(), "{tag}: a process fallback");
        let before = ack.no_lease_count();
        assert!(
            ack.admit(bucket(), b"k").is_none(),
            "{tag}: one-sync beside another ack-capable member"
        );
        assert_eq!(ack.no_lease_count(), before + 1, "{tag}: counted");
        assert_eq!(port.calls(), 0, "{tag}: a two-sync PUT lists nothing");
        let (on, n, _) = mode_of(&map, &lease, &join);
        assert_eq!((on, n), (false, Some(2)), "{tag}");
        assert!(
            starts_product_window(product_holders(2, Some(&lease))),
            "{tag}: the window start counts the membership's two"
        );
    }
    // ALLOW: B Removed, A the sole ack-capable member, holders[] still 2
    let map = membership_map(Some(vec![member(B, MemberState::Removed)]));
    let (ack, lease, join, _) = membership_start(&map);
    assert!(
        ack.admit(bucket(), b"k").is_some(),
        "the sole ack-capable member stayed two-sync on a two-holder catalog"
    );
    assert_eq!(
        mode_of(&map, &lease, &join),
        (
            true,
            Some(1),
            "the sole ack-capable member, under its own windowless flag"
        )
    );
    assert!(
        !starts_product_window(product_holders(2, Some(&lease))),
        "the window start counts the membership's one"
    );
}

/// DENY (fail closed, never a stale read). A newcomer B on a two-holder catalog next to a node A that ran alone (no
/// window, so no row): A's answered, unpublished one-sync writes are listed nowhere, so B's read of the namespace waits
/// and is refused (retryable), from the cache as well as the barrier. ALLOW: once A restarted on the two-holder catalog
/// and its row exists (listing nothing), the read passes.
#[test]
fn p4a_rows_fewer_than_holders_refuse_the_read() {
    let port = Arc::new(Rows::default());
    port.put(&ns(), empty_row(B, 900));
    let w = NodeWindows::new(id(B), Arc::clone(&port) as _);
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
/// does not stand in for a missing holder). Membership on (S6.23 S2c: by member NodeId): every other ack-capable member
/// of the record has a fresh row, and an unknown membership is never covered. Rows at a snapshot of TSO 1 (all fresh).
#[test]
fn p4a_holder_floor_covers_only_whole_namespaces() {
    let off = HolderFloor {
        catalog: vec![id(A), id(B)],
        lease: None,
    };
    assert!(!off.covered(id(B), 1, &[]));
    assert!(!off.covered(id(B), 1, &[empty_row(B, 1)]));
    assert!(
        !off.covered(id(B), 1, &[empty_row(B, 1), empty_row(0xC3, 1)]),
        "an outsider's row"
    );
    assert!(off.covered(id(B), 1, &[empty_row(A, 1)]));
    let lease = Arc::new(WriterLease::new(true, id(B), [7; 16], 20_000, 5_000));
    let on = HolderFloor {
        catalog: vec![id(B)],
        lease: Some(Arc::clone(&lease)),
    };
    assert!(
        !on.covered(id(B), 1, &[empty_row(A, 1)]),
        "DENY: membership unknown"
    );
    lease.note_members(Some(&record(vec![
        (A, MemberState::Joining),
        (B, MemberState::Joining),
    ])));
    assert!(
        !on.covered(id(B), 1, &[empty_row(B, 1)]),
        "DENY: A has no row"
    );
    assert!(on.covered(id(B), 1, &[empty_row(A, 1), empty_row(B, 1)]));
    lease.note_members(None);
    assert!(
        !on.covered(id(B), 1, &[empty_row(A, 1)]),
        "DENY: a failed read is not fewer holders"
    );
}

/// ALLOW (XO on #2996 review M1, q134 rolling upgrade). While window-backed multi-node product one-sync is off
/// (`product_cluster_one_sync_ready` is false, the q172 default setting; q150 P3-2: only a sole ack-capable member
/// answers one-sync), the start sets no holders floor, so a mixed multi-holder product (a
/// holder that is pre-P4a or has one-sync off writes no row) still serves its cross-node reads, never a 503.
#[test]
fn p4a_mixed_holder_read_is_served_while_multi_node_one_sync_is_off() {
    assert!(!default_ready());
    assert!(!product_cluster_one_sync_on(AckMode::default()));
    let src = serve_src();
    let on = once(&src, "letcluster_on=bench.cluster_one_sync_on();");
    let gate = once(&src, "ifcluster_on{windows.require_holders(HolderFloor{");
    assert!(
        on < gate,
        "the floor is set only behind the predicate's cluster setting"
    );
    // what the start builds with the predicate false: a window with no floor; holder A (pre-P4a) has no row
    let port = Arc::new(Rows::default());
    port.put(&ns(), empty_row(B, 900));
    let w = NodeWindows::new(id(B), Arc::clone(&port) as _);
    w.ready();
    w.refresh(&ns(), &NoPlaces);
    let none = |_: Duration| {};
    assert!(
        w.hold_for(&ns(), bucket(), Duration::from_millis(300), &none),
        "ALLOW: a mixed-holder read is served, not refused"
    );
    assert_eq!(w.refusal_count(), 0);
}

/// q79 C8d (condition 3) in the product build (S6.29-P4c), pinned in the source (the start has no in-process harness):
/// the start every host runs, a product source's included (`DataSink::hosted` of the generic `ExecHost<S>`, under no
/// feature), installs CP-017's cross-node barrier in a plain block right after the data path is ready and right before
/// the one reclaimer spawn: behind no `cfg`, no `if`, no holder count and no `window_source`. Its `own` is the service
/// identity (`None`: every listing row counts). It is the one install, and it precedes the data path's publication.
#[test]
fn p4c_every_start_installs_the_barrier_before_the_reclaimer() {
    let src = serve_src();
    let hosted = once(&src, "impl<S:ExecSource>DataSinkforExecHost<S>{fnhosted(");
    let install = once(
        &src,
        "\"exec:datapathready(pilot)\");{letown=nv_stx_types::id::NodeId::from_bytes(*self.service.issuer.node.as_bytes()).ok();\
         letmeta=self.meta.clone();letremote=Arc::new(super::node_window::RemoteReclaimWindows{meta,own});\
         let_=self.reclaim.live().set_remote(remote);}spawn_reclaimer(self.reclaim.clone(),",
    );
    assert!(hosted < install, "in the start every source runs");
    assert!(
        !src[hosted + 1..install].contains("impl<"),
        "inside that same start"
    );
    assert_eq!(src.matches("set_remote(").count(), 1, "one install");
    assert_eq!(
        src.matches("spawn_reclaimer(self.reclaim.clone(),").count(),
        1,
        "one reclaimer spawn"
    );
    assert!(
        install < once(&src, "let_=self.data.set(DataPath{"),
        "installed before the data path is published"
    );
    // the runtime proof: right after the spawn, the start logs the install's state as the reclaimer sees it
    let spawn = once(&src, "spawn_reclaimer(self.reclaim.clone(),");
    let started = once(
        &src,
        "tracing::info!(cross_node_barrier=self.reclaim.live().has_remote(),\"exec:reclaimerstarted\");",
    );
    assert!(spawn < started, "logged after the reclaimer spawns");
    assert_eq!(
        src[spawn..started].matches(';').count(),
        1,
        "nothing but the spawn between them"
    );
    // the raw source: the block sits at the start's own indentation, under no attribute
    let raw = include_str!("serve.rs");
    let at = raw
        .find("let _ = self.reclaim.live().set_remote(remote);")
        .unwrap();
    let block = raw[..at].rfind("\n        {\n").unwrap();
    let head = &raw[raw[..block].rfind(");").unwrap()..block];
    assert!(
        head.lines()
            .skip(1)
            .all(|l| l.trim_start().starts_with("//")),
        "only comments between the ready log and the block: {head}"
    );
}

/// A row of `node` listing `bucket()`, settled at `mark` (a product row: it advertises CP-017's barrier).
fn listing_row(node: u8, mark: u64) -> NodeWindow {
    let mut w = empty_row(node, mark);
    w.buckets = vec![bucket().as_bytes().to_vec()];
    w.features = NODE_WINDOW_UPLOAD_BARRIER;
    w
}

/// What `RemoteReclaimWindows::pending` runs (`node_window::settled_wait` with its bound), as `own`, over `port`'s rows
/// of `ns()` instead of CP-019's `bed_node_windows`; `on_sleep(n)` runs at the `n`th row period. (pending, row scans).
fn product_barrier(port: &Arc<Rows>, own: Option<NodeId>, on_sleep: impl Fn(u32)) -> (bool, u64) {
    use super::node_window::{RECLAIM_WINDOW_BOUND, settled_wait};
    let before = port.scans.load(Ordering::Relaxed);
    let sleeps = AtomicU64::new(0);
    let pending = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(settled_wait(
            || {
                let r = port.rows(&ns());
                async move { r }
            },
            own,
            bucket(),
            RECLAIM_WINDOW_BOUND,
            |_| {
                let n = sleeps.fetch_add(1, Ordering::Relaxed) + 1;
                on_sleep(u32::try_from(n).unwrap());
                async {}
            },
        ));
    (pending, port.scans.load(Ordering::Relaxed) - before)
}

/// q79 C8d (conditions 1 and 3) on a product start's rows (S6.29-P4c). DENY: another node's row listing the bucket and
/// not settled past the retire's arrival holds it for the whole bound; a node outside the catalog (joined later) the
/// same; with no identity of its own the start counts its own listing too (fail closed). ALLOW: a lone product node
/// (no row anywhere, or only its own) passes on one row read with no wait; a peer that settles past the arrival
/// releases it at its next re-read; a peer listing another bucket never holds it.
#[test]
fn p4c_the_product_barrier_waits_on_another_nodes_unsettled_listing() {
    const C: u8 = 0xC3;
    let none = |_: u32| {};
    // ALLOW: a lone node pays one row read and passes
    let port = Arc::new(Rows::default());
    assert_eq!(product_barrier(&port, Some(id(A)), none), (false, 1));
    port.put(&ns(), listing_row(A, 1));
    assert_eq!(product_barrier(&port, Some(id(A)), none), (false, 1));
    // DENY: no identity, so its own listing counts
    assert!(product_barrier(&port, None, none).0);
    // DENY: a peer's unsettled listing holds the retire for the bound (re-read every row period)
    port.put(&ns(), listing_row(B, 1));
    let (pending, scans) = product_barrier(&port, Some(id(A)), none);
    assert!(pending, "DENY: B never settled past the arrival");
    assert!(scans > 1, "re-read while it waited ({scans})");
    // ALLOW: B settles past the arrival before the next re-read
    let (pending, scans) = product_barrier(&port, Some(id(A)), |n| {
        if n == 1 {
            port.put(&ns(), listing_row(B, u64::MAX / 2));
        }
    });
    assert_eq!((pending, scans), (false, 2), "released at the re-read");
    // DENY: a node the catalog does not name, joined after the start
    port.put(&ns(), listing_row(C, 1));
    assert!(product_barrier(&port, Some(id(A)), none).0);
    // ALLOW: a peer listing another bucket only
    let mut other = empty_row(C, 1);
    other.buckets = vec![vec![0x0C; 16]];
    port.put(&ns(), other);
    assert_eq!(product_barrier(&port, Some(id(A)), none), (false, 1));
}

/// CP-017's hook as installed: present (`LiveLeases::has_remote`); its answer is not read by the Complete gate.
#[derive(Debug)]
struct Installed;

impl nv_stx_object_io::pipeline::reclaim::RemoteWindows for Installed {
    fn pending<'a>(
        &'a self,
        _: NamespaceScope,
        _: BucketId,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async { true })
    }
}

/// S6.29-P4c after q150 P3-2 (XO COMPOSE ruling; q79 C10 with the hook installed on a product start). A product node
/// on a two-holder catalog keeps its window and has CP-017's barrier installed (and, at best, advertised by every
/// member); its PUT decision follows its ClusterMembership record: ALLOW, as the sole ack-capable member (the other
/// holder Removed) a PUT takes an early place; DENY, beside a live Active member it takes none. DENY in both cases:
/// while `product_cluster_one_sync_ready` is false (the default setting) its Complete takes two-sync and is counted as
/// a fallback
/// (`ack.fell_back`, `COMPLETE_MULTI_HOLDER`): its window does not count (`complete_window`), whatever membership
/// decides for its PUTs. PRESERVE: a bed window under the barrier keeps one-sync; the product window counts once the
/// predicate flips. The arm's gate is pinned in the source.
#[test]
fn p4c_a_product_complete_takes_two_sync_with_the_barrier_installed_whatever_membership_decides() {
    use super::complete_sync::{COMPLETE_MULTI_HOLDER, complete_window, one_sync_membership};
    let live = nv_stx_object_io::pipeline::reclaim::LiveLeases::default();
    assert!(
        live.set_remote(Arc::new(Installed)),
        "the hook is installed"
    );
    assert!(!default_ready());
    for (tag, peer, put_one_sync) in [
        ("sole", MemberState::Removed, true),
        ("beside a live peer", MemberState::Active, false),
    ] {
        let map = membership_map(Some(vec![member(B, peer)]));
        let (ack, _, _, _) = membership_start(&map);
        assert!(ack.window_kept(), "{tag}: harness: the window kept");
        assert_eq!(
            ack.admit(bucket(), b"put").is_some(),
            put_one_sync,
            "{tag}: the PUT decision does not follow membership"
        );
        let (fell, counted) = (
            ack.fallbacks(),
            COMPLETE_MULTI_HOLDER.load(Ordering::Relaxed),
        );
        // the arm's gate on a product start: no bed window; the barrier installed and advertised (the most permissive
        // case)
        let advertised = true;
        assert!(!ack.cluster_one_sync_ready(), "{tag}: the default setting");
        let window = complete_window(false, ack.window_kept(), ack.cluster_one_sync_ready());
        assert!(!window, "{tag}: a product window does not count yet");
        if !one_sync_membership(window, live.has_remote() && advertised) {
            ack.fell_back();
        }
        assert_eq!(ack.fallbacks(), fell + 1, "{tag}: counted as a fallback");
        assert!(
            COMPLETE_MULTI_HOLDER.load(Ordering::Relaxed) > counted,
            "{tag}"
        );
    }
    // PRESERVE
    assert!(complete_window(true, true, false), "a bed window");
    assert!(complete_window(false, true, true), "after the flip");
    assert!(!complete_window(false, false, true), "no window");
    let src = serve_src();
    let arm = once(&src, "fncomplete_one_sync(");
    let gate = once(
        &src,
        "letwindow=super::complete_sync::complete_window(self.host.source.window_source().is_some(),ack.window_kept(),\
         ack.cluster_one_sync_ready(),);if!super::complete_sync::one_sync_membership(window,\
         self.host.reclaim.live().has_remote()&&super::bench_ack::holders_advertise_barrier(ack,a.ctx.scope()),)\
         {ack.fell_back();returntwo_sync();}",
    );
    assert!(arm < gate && gate < arm + src[arm..].find("bench.start(").unwrap());
}

/// S6.29-P4d (XO ruling 19 Nov, reconciled with SKEW-STALE-READ): a product node with one-sync off; its reader-only
/// BenchAck is unconditional on product (`product_reader_only`), whatever the holder count.
fn p4d_reader() -> Arc<BenchAck> {
    super::bench_ack::product_reader_only(object_meta_gate(None, false))
        .expect("a reader-only BenchAck")
}

/// What `ExecHost::start_product_window` does to `ack` on a multi-holder product start whose window does not start
/// (no node identity): the gate set (behind `product_read_gate`, production calls it with
/// `product_cluster_one_sync_ready`, `false` today), no window.
fn p4d_windowless(ready: bool) -> Arc<BenchAck> {
    let ack = p4d_reader();
    if super::bench_ack::product_read_gate(ready, starts_product_window(product_holders(2, None))) {
        ack.require_window();
    }
    ack
}

/// The GET read barrier of the exec server's Dispatch (`bench_ack::read_barrier`) for `bucket()`.
fn p4d_get(ack: &BenchAck) -> bool {
    use nv_stx_rpc::proto::exec as px;
    super::bench_ack::read_barrier(
        ack,
        Some(&px::target_identity::Kind::Read(px::ReadTarget::default())),
        Some(bucket()),
        &ns(),
    )
}

/// S6.29-P4d DENY (multi-node product one-sync on, `ready` true). A multi-holder product node with one-sync off gets a
/// reader-only BenchAck (every PUT two-sync, no early place), so its window starts and its reads go through the
/// barrier; a declared node whose membership count is not known yet counts as multi-holder (fail closed).
#[test]
fn p4d_ready_multi_holder_one_sync_off_gets_a_reader_only_bench_ack() {
    use super::bench_ack::{product_read_gate, product_reader_only};
    use super::node_window::product_multi_holder;
    let ack = p4d_reader();
    assert!(ack.two_sync_everywhere(), "its PUTs take two-sync");
    assert!(ack.admit(bucket(), b"k").is_none(), "no early place");
    assert!(!ack.window_kept(), "the exec start sets the window");
    let lease = WriterLease::new(true, id(A), [7; 16], 20_000, 5_000);
    assert!(
        product_read_gate(true, product_multi_holder(Some(1), Some(&lease))),
        "an unknown membership count is multi-holder (fail closed): the window is required"
    );
    // a BenchAck already present (one-sync on) is kept as it is
    let on = object_meta_gate(None, true);
    let kept = product_reader_only(on.clone()).unwrap();
    assert!(Arc::ptr_eq(&kept, on.as_ref().unwrap()));
    assert!(!kept.two_sync_everywhere());
    // pinned in the product start: the reader-only BenchAck is decided after the one-sync gate and before the fallback,
    // the META host's barrier and the exec server take it
    let raw = include_str!("../serve.rs");
    let src: String = raw
        .lines()
        .map(|l| l.find("//").map_or(l, |c| &l[..c]))
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let gate = once(
        &src,
        "letbench=crate::exec::bench_ack::object_meta_gate(None,cfg.object_meta_one_sync);",
    );
    let reader = once(
        &src,
        "letbench=crate::exec::bench_ack::product_reader_only(bench);",
    );
    let fallback = gate
        + src[gate..]
            .find("crate::exec::bench_ack::catalog_fallback(")
            .unwrap();
    let meta = gate
        + src[gate..]
            .find("host.set_bench(Arc::clone(ack));")
            .unwrap();
    let exec = once(
        &src,
        "lete=e.with_bench(bench).with_product_membership(declared).with_product_holders(holders);",
    );
    assert!(gate < reader && reader < fallback && fallback < meta && meta < exec);
}

/// S6.29-P4d DENY (multi-node product one-sync on). A multi-holder product node whose window did not start (no node
/// identity) refuses its cross-node read barrier: the Dispatch GET barrier, the bounded barrier a writer-lock change
/// spends, and so the existing retryable refusal (`MD_AUTHORITY_UNAVAILABLE`), never a pass. One-sync on or off alike.
/// The gate is set in the window start before any return that leaves no window (pinned).
#[test]
fn p4d_ready_multi_holder_without_a_window_refuses_the_read() {
    for ack in [p4d_windowless(true), {
        let on = object_meta_gate(None, true).expect("on");
        on.require_window();
        on
    }] {
        assert!(!ack.window_kept());
        assert!(
            !cross_node_barrier(&ack, &ns(), bucket()),
            "DENY: no window"
        );
        assert!(
            !super::bench_ack::cross_node_barrier_within(&ack, &ns(), bucket(), Duration::ZERO),
            "DENY: the writer-lock change's bounded barrier"
        );
        assert!(!p4d_get(&ack), "DENY: the GET's Dispatch barrier");
    }
    let src = serve_src();
    let start = once(&src, "fnstart_product_window(");
    let body = &src[start..start + src[start + 3..].find("fn").unwrap()];
    let at = |n: &str| body.find(n).unwrap_or_else(|| panic!("{n}: {body}"));
    let decided = "if!keeps{return;}";
    let decide = at(decided);
    let require = at("letrequired=super::bench_ack::product_read_gate(cluster_on,keeps);");
    let set = at("ifrequired{bench.require_window();}");
    let node = at("letOk(node)=nv_stx_types::id::NodeId::from_bytes(");
    assert!(decide < require && require < set && set < node);
    assert!(
        !body[decide + decided.len()..set].contains("return"),
        "no return before the gate"
    );
    assert_eq!(body.matches("bench.require_window();").count(), 1);
}

/// S6.29-P4d ALLOW (multi-node product one-sync on). A multi-holder product node WITH its window answers the barrier
/// exactly as one without the gate: passes while no other node lists the bucket, holds (and refuses at the bound)
/// while another node's unsettled row lists it.
#[test]
fn p4d_ready_multi_holder_with_a_window_passes_as_before() {
    let port = Arc::new(Rows::default());
    port.put(&ns(), empty_row(B, 900));
    let gated = p4d_windowless(true);
    let plain = object_meta_gate(None, true).expect("on");
    for ack in [&gated, &plain] {
        let w = Arc::new(NodeWindows::new(id(A), Arc::clone(&port) as _));
        w.ready();
        ack.set_window(w);
        assert!(ack.window_kept());
    }
    assert!(cross_node_barrier(&gated, &ns(), bucket()), "ALLOW");
    assert!(cross_node_barrier(&plain, &ns(), bucket()));
    assert!(p4d_get(&gated), "ALLOW: the GET's Dispatch barrier");
    // as before: another node's unsettled listing holds both alike
    port.put(&ns(), listing_row(B, 950));
    for ack in [&gated, &plain] {
        assert!(!super::bench_ack::cross_node_barrier_within(
            ack,
            &ns(),
            bucket(),
            Duration::from_millis(50)
        ));
    }
}

/// S6.29-P4d ALLOW (no single-node change). A lone product node (one holder, membership off or a known count of one)
/// never requires a window: its reader-only BenchAck (SKEW-STALE-READ, one-sync off) and its one-sync BenchAck are
/// never window-gated, and with no window each passes the barrier with no metadata call. The bed's path is not the
/// product gate's (`bench_ack::reader_only`).
#[test]
fn p4d_lone_product_node_is_unchanged() {
    use super::bench_ack::product_read_gate;
    use super::node_window::product_multi_holder;
    assert!(!product_read_gate(
        true,
        product_multi_holder(Some(1), None)
    ));
    assert!(
        !product_read_gate(true, product_multi_holder(None, None)),
        "no catalog"
    );
    let reader = p4d_reader();
    assert!(
        cross_node_barrier(&reader, &ns(), bucket()),
        "ALLOW: a lone node's reader-only BenchAck, no window required"
    );
    let lease = WriterLease::new(true, id(A), [7; 16], 20_000, 5_000);
    lease.note_members(Some(&record(vec![(A, MemberState::Joining)])));
    assert!(!product_read_gate(
        true,
        product_multi_holder(Some(1), Some(&lease))
    ));
    let ack = object_meta_gate(None, true).expect("on");
    assert!(
        cross_node_barrier(&ack, &ns(), bucket()),
        "ALLOW: no window, no gate"
    );
    assert!(p4d_get(&ack));
}

/// S6.29-P4d ALLOW (the default setting, `product_cluster_one_sync_ready` false). P4d changes nothing on any product
/// start: no
/// window requirement on a windowless multi-holder node (its barrier passes, as before P4d; the reader-only BenchAck is
/// SKEW-STALE-READ's, unconditional), and the production gate is the predicate's.
#[test]
fn p4d_predicate_false_changes_nothing() {
    use super::bench_ack::product_read_gate;
    assert!(
        !default_ready(),
        "the q172 default setting keeps the predicate false"
    );
    for multi in [false, true] {
        assert!(!product_read_gate(false, multi));
        assert!(!product_read_gate(
            product_cluster_one_sync_on(AckMode::default()),
            multi
        ));
    }
    let ack = p4d_windowless(false);
    assert!(!ack.window_kept());
    assert!(
        cross_node_barrier(&ack, &ns(), bucket()),
        "ALLOW: as before"
    );
    assert!(p4d_get(&ack));
}

/// S6.29-P4d (XO ruling 19 Nov, reconciled with SKEW-STALE-READ): the product cross-node barrier refuses on EITHER
/// condition alone, P4d's window requirement (`windowless_refuses`) or SKEW-STALE-READ's peer gate (`!peers_clear`),
/// and passes only when neither holds. DENY: a required window that is missing with the peer gate clear; a kept window
/// with the peer gate not clear. ALLOW: a kept window with the gate clear.
#[test]
fn p4d_either_refusal_alone_refuses_the_barrier() {
    use super::membership::{GateState, PeerGate, Windowless};
    // DENY: the window requirement alone
    let ack = p4d_windowless(true);
    assert!(ack.peers_clear(), "no peer gate set");
    assert!(!ack.window_kept());
    assert!(
        !cross_node_barrier(&ack, &ns(), bucket()),
        "DENY: the missing window alone"
    );
    assert!(!p4d_get(&ack), "DENY: the GET's Dispatch barrier");
    // DENY: the peer gate alone (a window kept and required, so no window refusal)
    let port = Arc::new(Rows::default());
    port.put(&ns(), empty_row(B, 900));
    let ack = p4d_reader();
    let w = Arc::new(NodeWindows::new(id(A), Arc::clone(&port) as _));
    w.ready();
    ack.set_window(w);
    ack.require_window();
    let gate = Arc::new(Windowless {
        gate: PeerGate::unread(),
        flaggable: false,
        settled: Arc::new(|| true),
        list: super::membership::PendingList::default(),
    });
    ack.set_windowless(Arc::clone(&gate));
    assert!(ack.window_kept() && !ack.peers_clear());
    assert!(
        !cross_node_barrier(&ack, &ns(), bucket()),
        "DENY: the peer gate alone"
    );
    assert!(!p4d_get(&ack), "DENY: the GET's Dispatch barrier");
    // ALLOW: neither holds
    gate.gate.set(GateState::Clear, &[]);
    assert!(
        cross_node_barrier(&ack, &ns(), bucket()),
        "ALLOW: window kept, peers clear"
    );
    assert!(p4d_get(&ack), "ALLOW: the GET's Dispatch barrier");
}

/// S6.29-P4e: what `ExecHost::start_product_window` decides on `ack` (its text pinned by
/// `p4d_ready_multi_holder_without_a_window_refuses_the_read`), with `ready` in place of
/// `product_cluster_one_sync_ready`: `None` when it starts no window; else whether the window is required (set on
/// `ack`). The holder count is the start's: `ack`'s writer lease (membership) when set, else the catalog's `holders[]`.
/// The window itself is not started here (the windowless case: no node identity).
fn p4e_exec_start(ack: &BenchAck, ready: bool, catalog: usize) -> Option<bool> {
    let lease = ack.lease();
    let count = product_holders(catalog, lease.as_deref());
    // S6.23 S2b M1: under the setting (`ready`) every start keeps its window, whatever the count
    let keeps = ready || starts_product_window(count);
    if !keeps {
        return None;
    }
    let required = super::bench_ack::product_read_gate(ready, keeps);
    if required {
        ack.require_window();
    }
    Some(required)
}

/// A declared node's writer lease whose last ClusterMembership read counted `members` ack-capable members.
fn p4e_lease(members: &[u8]) -> Arc<WriterLease> {
    let lease = WriterLease::new(true, id(A), [7; 16], 20_000, 5_000);
    lease.note_members(Some(&record(
        members.iter().map(|n| (*n, MemberState::Active)).collect(),
    )));
    assert_eq!(lease.ack_members(), Some(members.len()), "harness");
    Arc::new(lease)
}

/// S6.29-P4e DENY (pilot review M1; multi-node product one-sync on). A catalog naming one holder in a ClusterMembership
/// of two ack members: the catalog count alone says "lone", so a window requirement decided from it would leave this
/// node windowless and unrequired (a stale read after the flip). The prestart's reader-only BenchAck is unconditional on
/// product (SKEW-STALE-READ, XO ruling 19 Nov) and counts no holders; the exec start counts the membership's two
/// members and requires the window, and with no window the GET's Dispatch barrier, the cross-node barrier and the
/// writer-lock change's bounded barrier all refuse (retryable). Once its window is set, the same reads pass.
#[test]
fn p4e_one_holder_catalog_in_a_two_member_cluster_gets_a_window_requirement() {
    use super::bench_ack::product_read_gate;
    use super::node_window::product_multi_holder;
    // the defect: the catalog count alone said "lone"
    assert!(!product_read_gate(
        true,
        product_multi_holder(Some(1), None)
    ));
    let ack = p4d_reader();
    assert!(ack.two_sync_everywhere(), "its PUTs take two-sync");
    assert!(ack.admit(bucket(), b"k").is_none(), "no early place");
    ack.set_lease(p4e_lease(&[A, B]));
    assert_eq!(
        p4e_exec_start(&ack, true, 1),
        Some(true),
        "DENY: the membership's two members require the window"
    );
    assert!(!ack.window_kept());
    assert!(
        !cross_node_barrier(&ack, &ns(), bucket()),
        "DENY: no window"
    );
    assert!(
        !super::bench_ack::cross_node_barrier_within(&ack, &ns(), bucket(), Duration::ZERO),
        "DENY: the writer-lock change's bounded barrier"
    );
    assert!(!p4d_get(&ack), "DENY: the GET's Dispatch barrier");
    // a declared node whose membership count is not known yet is required too (fail closed)
    let unknown = p4d_reader();
    unknown.set_lease(Arc::new(WriterLease::new(
        true,
        id(A),
        [7; 16],
        20_000,
        5_000,
    )));
    assert_eq!(p4e_exec_start(&unknown, true, 1), Some(true));
    assert!(!cross_node_barrier(&unknown, &ns(), bucket()));
    // with its window, the required node's reads pass while no other node lists the bucket
    let port = Arc::new(Rows::default());
    port.put(&ns(), empty_row(B, 900));
    let w = Arc::new(NodeWindows::new(id(A), Arc::clone(&port) as _));
    w.ready();
    ack.set_window(w);
    assert!(cross_node_barrier(&ack, &ns(), bucket()), "ALLOW: windowed");
    assert!(p4d_get(&ack));
    // pinned: the prestart's reader-only BenchAck is the unconditional one and the prestart decides no window: no
    // `product_read_gate` call there, so the exec start alone decides the requirement
    let raw = include_str!("../serve.rs");
    let src: String = raw
        .lines()
        .map(|l| l.find("//").map_or(l, |c| &l[..c]))
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    once(
        &src,
        "letbench=crate::exec::bench_ack::product_reader_only(bench);",
    );
    assert!(
        !src.contains("product_read_gate("),
        "no prestart window decision"
    );
}

/// S6.29-P4e ALLOW (the default setting; S6.23 S2b: before S2b this ran with the setting on, which now keeps the
/// window, see `s623_m1_a_lone_start_under_the_setting_keeps_and_requires_its_window`). A node lone by both counts (a
/// one-holder catalog with membership off, or a declared node whose membership counts one member) has the reader-only
/// BenchAck too, but the exec start starts no window and requires none, so its reads pass the barrier with no metadata
/// call, as before. Its PUTs take two-sync, as before (one-sync is off).
#[test]
fn p4e_lone_by_catalog_and_membership_keeps_reads_passing() {
    let undeclared = p4d_reader();
    let declared = p4d_reader();
    declared.set_lease(p4e_lease(&[A]));
    for ack in [&undeclared, &declared] {
        assert!(ack.two_sync_everywhere(), "its PUTs take two-sync");
        assert_eq!(p4e_exec_start(ack, false, 1), None, "no window started");
        assert!(!ack.window_kept());
        assert!(cross_node_barrier(ack, &ns(), bucket()), "ALLOW");
        assert!(super::bench_ack::cross_node_barrier_within(
            ack,
            &ns(),
            bucket(),
            Duration::ZERO
        ));
        assert!(p4d_get(ack), "ALLOW: the GET's Dispatch barrier");
    }
    // a catalog of two in a membership of one: the membership decides, no window
    let shrunk = p4d_reader();
    shrunk.set_lease(p4e_lease(&[A]));
    assert_eq!(p4e_exec_start(&shrunk, false, 2), None);
    assert!(cross_node_barrier(&shrunk, &ns(), bucket()));
}

/// S6.29-P4e ALLOW (the default setting, `product_cluster_one_sync_ready` false). The exec start requires no window on
/// any count:
/// a one-sync-off node's reader-only BenchAck (unconditional on product, SKEW-STALE-READ) in a two-member cluster with
/// a one-holder catalog starts its window but is not required to keep it, so with none its reads pass, as before P4d.
#[test]
fn p4e_predicate_false_changes_nothing() {
    use super::bench_ack::product_read_gate;
    assert!(
        !default_ready(),
        "the q172 default setting keeps the predicate false"
    );
    for eligible in [false, true] {
        assert!(!product_read_gate(
            product_cluster_one_sync_on(AckMode::default()),
            eligible
        ));
    }
    let off = p4d_reader();
    off.set_lease(p4e_lease(&[A, B]));
    assert_eq!(
        p4e_exec_start(&off, off.cluster_one_sync_on(), 1),
        Some(false),
        "the window starts, not required"
    );
    assert!(!off.window_kept());
    assert!(
        cross_node_barrier(&off, &ns(), bucket()),
        "ALLOW: as before"
    );
    assert!(p4d_get(&off));
    // a one-sync-on node (it has a BenchAck regardless) in a two-member cluster with a one-holder catalog: the window
    // starts but is not required, so with none its reads pass
    let on = object_meta_gate(None, true).expect("on");
    on.set_lease(p4e_lease(&[A, B]));
    assert_eq!(
        p4e_exec_start(&on, on.cluster_one_sync_on(), 1),
        Some(false)
    );
    assert!(cross_node_barrier(&on, &ns(), bucket()), "ALLOW: as before");
    assert!(p4d_get(&on));
}

/// C, the third member of the S6.23 S2 clusters.
const C: u8 = 0xC3;

/// S6.23 S2: a test node's membership port: the shared `Map`'s, except that while `joining` is set its lease read
/// fails, so the node's Active check cannot judge and its entry stays Joining (a newcomer whose check has not passed).
struct S623Port {
    map: Arc<super::membership_product_tests::Map>,
    joining: std::sync::atomic::AtomicBool,
}

impl super::membership::MembershipPort for S623Port {
    fn read(&self) -> Result<Option<(ClusterMembership, u64)>, NvStxError> {
        self.map.read()
    }
    fn put(
        &self,
        writer: NodeId,
        expected: Option<u64>,
        new: &ClusterMembership,
    ) -> Result<u64, NvStxError> {
        self.map.put(writer, expected, new)
    }
    fn leases(
        &self,
        nodes: &[NodeId],
    ) -> Result<Vec<Option<nv_stx_metadata::records::member_lease::MemberLease>>, NvStxError> {
        if self.joining.load(Ordering::SeqCst) {
            return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
        }
        self.map.leases(nodes)
    }
    fn add_pending_bucket(
        &self,
        writer: NodeId,
        bucket: BucketId,
        expected: u64,
    ) -> Result<nv_stx_cp_019_tikv_metadata::authority::PendingAddOutcome, NvStxError> {
        self.map.add_pending_bucket(writer, bucket, expected)
    }
}

/// S6.23 S2: one product node of a test cluster, as `serve.rs` and the exec start build it.
struct S623Node {
    port: Arc<S623Port>,
    ack: Arc<BenchAck>,
    lease: Arc<WriterLease>,
    join: super::membership::Join,
    rows: super::membership_product_tests::Rows,
    window: Option<Arc<NodeWindows>>,
}

impl S623Node {
    /// Node `me` over the membership `map`: the one-sync BenchAck (`object_meta_gate`, `object_meta_one_sync` on) or,
    /// with `one_sync` false, the reader-only one; the cluster's `protection.ack_mode` `mode` as the start sets it from
    /// the signed catalog; its windowless gate and join (as `membership_product_tests::product_node`); and, with
    /// `rows`, its window over them as `ExecHost::start_product_window` keeps it on the catalog `holders` (the read
    /// requirement and the holders floor behind the cluster setting, the gate on the lease, then `windowed_at_start`).
    fn new(
        map: &Arc<super::membership_product_tests::Map>,
        me: u8,
        mode: AckMode,
        one_sync: bool,
        rows: Option<&Arc<Rows>>,
        holders: &[u8],
    ) -> Self {
        let ack = if one_sync {
            object_meta_gate(None, true).expect("on")
        } else {
            super::bench_ack::product_reader_only(None).expect("reader-only")
        };
        ack.set_ack_mode(mode);
        ack.mark_replayed();
        let lease =
            Arc::new(WriterLease::new(true, id(me), [me; 16], 20_000, 5_000).require_join());
        ack.set_lease(Arc::clone(&lease));
        let weak = Arc::downgrade(&ack);
        let w = Arc::new(super::membership::Windowless {
            gate: super::membership::PeerGate::unread(),
            flaggable: one_sync,
            settled: Arc::new(move || weak.upgrade().is_some_and(|a| a.windowless_settled())),
            list: super::membership::PendingList::default(),
        });
        w.list
            .set_port(Arc::clone(map) as Arc<dyn super::membership::MembershipPort>);
        ack.set_windowless(Arc::clone(&w));
        let a = Arc::clone(&ack);
        let port = Arc::new(S623Port {
            map: Arc::clone(map),
            joining: std::sync::atomic::AtomicBool::new(false),
        });
        let join = super::membership::Join {
            port: Arc::clone(&port) as Arc<dyn super::membership::MembershipPort>,
            holders: Vec::new(),
            empty: true,
            create: false,
            release_after: Duration::from_millis(super::membership::DEFAULT_RELEASE_AFTER_MS),
            unblock_after: Duration::from_millis(super::membership::DEFAULT_UNBLOCK_AFTER_MS),
            pending: Some(Arc::new(move || a.pending_all())),
            windowless: Some(w),
            demote: Some(super::bench_ack::demote_hook(&ack)),
        };
        let window = rows.map(|rows| {
            let cluster_on = ack.cluster_one_sync_on();
            if super::bench_ack::product_read_gate(cluster_on, true) {
                ack.require_window();
            }
            let windows = Arc::new(NodeWindows::new(id(me), Arc::clone(rows) as _));
            windows.gate_on(Arc::clone(&lease));
            if cluster_on {
                windows.require_holders(HolderFloor {
                    catalog: holders.iter().map(|n| id(*n)).collect(),
                    lease: Some(Arc::clone(&lease)),
                });
            }
            windows.ready();
            ack.set_window(Arc::clone(&windows));
            ack.windowed_at_start();
            windows
        });
        Self {
            port,
            ack,
            lease,
            join,
            rows: super::membership_product_tests::Rows::default(),
            window,
        }
    }

    /// Its window's read-cache refresh (the tick thread's, every `REFRESH`): its row created or rewritten with `seen`,
    /// and its cache of the namespace's rows leased.
    fn refresh(&self) {
        if let Some(w) = &self.window {
            w.refresh(&ns(), &*self.ack);
        }
    }

    /// One pass of its `writer-lease` thread (renewal, join, Active check, release, drain and windowless passes).
    fn pass(&self) {
        let _ = super::writer_lease::renew_and_join(&self.lease, &self.rows, Some(&self.join));
    }

    /// What `BenchPut::start` does before a PUT's order TSO: its place ([`BenchAck::admit`]), then, with a window, the
    /// bucket listed in its row; `None` (no early place, or the listing failed: two-sync).
    fn put(&self, bucket: BucketId, key: &[u8]) -> Option<super::bench_ack::Ticket> {
        let t = self.ack.admit(bucket, key)?;
        // S6.23 S2b M1: a windowed ack only while every member keeps a fresh row in the namespace
        if t.is_windowed() && !self.ack.windowed_covered(&ns()) {
            self.ack.uncovered_two_sync();
            self.ack.finish(&t);
            return None;
        }
        if let Some(w) = &self.window
            && !w.ensure_listed(&ns(), bucket, &*self.ack)
        {
            self.ack.finish(&t);
            return None;
        }
        Some(t)
    }
}

/// S6.23 S2: the cluster record [A, B, (C)] of DeclaredApi entries, before any start.
fn s623_map(members: &[u8]) -> Arc<super::membership_product_tests::Map> {
    membership_map(Some(
        members
            .iter()
            .map(|n| Member {
                instance_generation: 0,
                protocol: 0,
                ..member(*n, MemberState::DeclaredApi)
            })
            .collect(),
    ))
}

/// S6.23 S2: the Active CAS of `node`'s own entry committed (`membership::activate`'s write): its next pass's Active
/// check reads it from the record (`WriterLease::note_active`). The `Map` harness answers no lease row for any member,
/// so only the first joiner's own check can pass; the others' CAS is written here. An entry already Active is left.
fn s623_activate(map: &super::membership_product_tests::Map, node: u8) {
    let mut r = map.record.lock().unwrap();
    let (rec, rev) = r.as_mut().unwrap();
    let m = rec
        .members
        .iter_mut()
        .find(|m| m.node == vec![node; 16])
        .unwrap();
    if m.member_state() == MemberState::Active {
        return;
    }
    assert_eq!(m.member_state(), MemberState::Joining, "harness: joined");
    m.state = MemberState::Active as i32;
    *rev += 1;
}

/// S6.23 S2b: two rounds of every node's window refresh (the tick threads): each creates its row in the first, and
/// each caches every row, leased, in the second.
fn s623_refresh(nodes: &[&S623Node]) {
    for _ in 0..2 {
        for n in nodes {
            n.refresh();
        }
    }
}

/// S6.23 S2: `nodes` start in order (each joins on its first pass), then every node runs `extra` more passes.
fn s623_start(nodes: &[&S623Node], extra: usize) {
    for n in nodes {
        n.pass();
        assert!(
            n.lease.joined() && n.lease.held_for_ack(),
            "harness: joined"
        );
    }
    for _ in 0..extra {
        for n in nodes {
            n.pass();
        }
    }
}

/// S6.23 S2 test a (XO condition 1, q172): a DEFAULT 3-node product cluster (no `protection.ack_mode` in its signed
/// catalog: two-sync), every node with one-sync on (the `object_meta_one_sync` default) and its window kept, all
/// Active:
/// the ack mode reads two-sync, the predicate is false on every node, no lease is noted windowed, and no node answers a
/// PUT one-sync (each counted with the no-lease PUTs, its rows listing nothing); the mode line reads two-sync with N 3.
/// `object_meta_one_sync` alone is never the switch.
#[test]
fn s623_a_default_three_node_cluster_reads_two_sync_and_the_predicate_is_false() {
    assert_eq!(AckMode::default(), AckMode::TwoSync, "q172: the default");
    assert!(!product_cluster_one_sync_on(AckMode::default()));
    assert!(!product_cluster_one_sync_ready(
        AckMode::TwoSync,
        true,
        true
    ));
    // only the explicit case-U value is the switch: not S9's one-sync-holders, not one-sync on alone, not the window
    assert!(!product_cluster_one_sync_ready(
        AckMode::OneSyncHolders,
        true,
        true
    ));
    assert!(!product_cluster_one_sync_ready(
        AckMode::OneSyncWindowed,
        false,
        true
    ));
    assert!(!product_cluster_one_sync_ready(
        AckMode::OneSyncWindowed,
        true,
        false
    ));
    assert!(product_cluster_one_sync_ready(
        AckMode::OneSyncWindowed,
        true,
        true
    ));
    let map = s623_map(&[A, B, C]);
    let port = Arc::new(Rows::default());
    let nodes: Vec<S623Node> = [A, B, C]
        .iter()
        .map(|n| S623Node::new(&map, *n, AckMode::default(), true, Some(&port), &[A, B, C]))
        .collect();
    let refs: Vec<&S623Node> = nodes.iter().collect();
    s623_start(&refs, 2);
    for n in [A, B, C] {
        s623_activate(&map, n);
    }
    s623_start(&refs, 1);
    for (k, n) in nodes.iter().enumerate() {
        assert_eq!(n.ack.ack_mode(), AckMode::TwoSync, "{k}: ack mode");
        assert!(
            n.ack.one_sync() && n.ack.window_kept(),
            "{k}: one-sync on, window kept"
        );
        assert!(n.lease.active(), "{k}: Active");
        assert!(!n.ack.cluster_one_sync_ready(), "{k}: the predicate");
        assert!(
            !n.lease.windowed() && !n.ack.windowed_route(),
            "{k}: not windowed"
        );
        let before = n.ack.no_lease_count();
        assert!(
            n.put(BucketId::from_bytes([0x30 + k as u8; 16]).unwrap(), b"k")
                .is_none(),
            "{k}: one-sync"
        );
        assert_eq!(n.ack.no_lease_count(), before + 1, "{k}: counted two-sync");
        let (on, count, _) = super::membership_product_tests::mode_of(&map, &n.lease, &n.join);
        assert_eq!((on, count), (false, Some(3)), "{k}");
    }
    assert_eq!(
        port.writes.load(Ordering::Relaxed),
        0,
        "no row lists a bucket"
    );
}

/// S6.23 S2 test b (XO ruling (a) and condition 3): with the cluster's explicit `protection.ack_mode =
/// one-sync-windowed`, two Active members, each with one-sync on and its own window rows, answer single-copy PUTs
/// one-sync AT THE SAME TIME (both places held at once): both are counted (an early place each, no fallback counted,
/// the mode line one-sync with N 2, naming the window) and replayable: each bucket is listed in its own node's
/// committed
/// row before the stamp (so its restart replay holds it, `NodeWindows::hold_replayed`), and the other node's barrier
/// waits on it and refuses (retryable) instead of serving stale, while a bucket no row lists passes. The windowless
/// demotion still ran (A joined alone, flagged, and cleared its flag once B joined), so neither entry declares
/// windowless acks and the peer gates are Clear: the window, not the record's list, carries the acks.
#[test]
fn s623_b_two_windowed_members_ack_one_sync_at_once_both_counted_and_listed() {
    let map = s623_map(&[A, B]);
    let port = Arc::new(Rows::default());
    let a = S623Node::new(
        &map,
        A,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B],
    );
    let b = S623Node::new(
        &map,
        B,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B],
    );
    assert!(a.ack.cluster_one_sync_ready() && b.ack.cluster_one_sync_ready());
    assert!(
        a.lease.windowed() && b.lease.windowed(),
        "noted at the start"
    );
    s623_start(&[&a, &b], 2);
    s623_activate(&map, A);
    s623_activate(&map, B);
    s623_start(&[&a, &b], 1);
    assert!(a.lease.active() && b.lease.active(), "both Active");
    let rec = map.record.lock().unwrap().clone().unwrap().0;
    for n in [A, B] {
        let m = rec.member(&[n; 16]).unwrap();
        assert!(
            !m.windowless_acks && m.pending_buckets.is_empty(),
            "{n:x}: {m:?}"
        );
    }
    assert!(
        a.lease.one_sync_off() && b.lease.one_sync_off(),
        "the windowless demotion ran"
    );
    assert!(a.ack.peers_clear() && b.ack.peers_clear(), "no peer gate");
    let (ba, bb) = (
        BucketId::from_bytes([0x41; 16]).unwrap(),
        BucketId::from_bytes([0x42; 16]).unwrap(),
    );
    let (fa, fb) = (a.ack.fallbacks(), b.ack.fallbacks());
    s623_refresh(&[&a, &b]);
    let ta = a.put(ba, b"ka").expect("A answered one-sync");
    s623_refresh(&[&a, &b]);
    let tb = b.put(bb, b"kb").expect("B answered one-sync");
    assert_eq!(
        (a.ack.pending_all(), b.ack.pending_all()),
        (1, 1),
        "both held at once"
    );
    assert_eq!(
        (a.ack.fallbacks(), b.ack.fallbacks()),
        (fa, fb),
        "no fallback"
    );
    assert_eq!(
        map.record
            .lock()
            .unwrap()
            .clone()
            .unwrap()
            .0
            .member(&[A; 16])
            .unwrap()
            .pending_buckets
            .len(),
        0
    );
    for n in [&a, &b] {
        assert_eq!(
            super::membership_product_tests::mode_of(&map, &n.lease, &n.join),
            (
                true,
                Some(2),
                "an Active member keeping its NodeWindow rows under protection.ack_mode one-sync-windowed (S6.23 case U)"
            )
        );
    }
    assert!(
        port.get(&ns(), A)
            .unwrap()
            .buckets
            .contains(&ba.as_bytes().to_vec()),
        "A's row lists its bucket"
    );
    assert!(
        port.get(&ns(), B)
            .unwrap()
            .buckets
            .contains(&bb.as_bytes().to_vec()),
        "B's row lists its bucket"
    );
    let none = |_: Duration| {};
    let (wa, wb) = (a.window.as_ref().unwrap(), b.window.as_ref().unwrap());
    assert!(
        !wb.hold_for(&ns(), ba, Duration::from_millis(50), &none),
        "DENY: B waits on A's ack"
    );
    assert!(
        !wa.hold_for(&ns(), bb, Duration::from_millis(50), &none),
        "DENY: A waits on B's ack"
    );
    let free = BucketId::from_bytes([0x43; 16]).unwrap();
    assert!(
        wb.hold_for(&ns(), free, Duration::from_millis(50), &none),
        "ALLOW: an unlisted bucket"
    );
    a.ack.finish(&ta);
    b.ack.finish(&tb);
    assert_eq!((a.ack.pending_all(), b.ack.pending_all()), (0, 0));
}

/// S6.23 S2 test c (XO condition 3): a newcomer C joins a windowed cluster [A, B] (setting on, its window kept and
/// noted at its start): while it is Joining its PUTs take two-sync (no early place, counted, its row listing nothing,
/// the mode line two-sync), and A's acks still count meanwhile; once its own entry is Active, C's PUT is answered
/// one-sync and listed in its row.
#[test]
fn s623_c_a_newcomer_counts_one_sync_only_once_active() {
    let map = s623_map(&[A, B, C]);
    let port = Arc::new(Rows::default());
    let a = S623Node::new(
        &map,
        A,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B, C],
    );
    let b = S623Node::new(
        &map,
        B,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B, C],
    );
    s623_start(&[&a, &b], 2);
    s623_activate(&map, A);
    s623_activate(&map, B);
    s623_start(&[&a, &b], 1);
    let c = S623Node::new(
        &map,
        C,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B, C],
    );
    assert!(
        c.lease.windowed(),
        "harness: C keeps its window under the setting"
    );
    // C's Active check has not passed yet (its lease read fails): it stays Joining
    c.port.joining.store(true, Ordering::SeqCst);
    s623_start(&[&c], 1);
    s623_start(&[&a, &b, &c], 1);
    assert!(c.lease.joined() && !c.lease.active(), "C is Joining");
    assert!(
        a.lease.active() && b.lease.active(),
        "harness: A and B Active"
    );
    let bc = BucketId::from_bytes([0x51; 16]).unwrap();
    let before = c.ack.no_lease_count();
    assert!(
        c.put(bc, b"kc").is_none(),
        "DENY: a Joining newcomer's ack counted"
    );
    assert_eq!(c.ack.no_lease_count(), before + 1, "counted two-sync");
    assert!(port.get(&ns(), C).is_none(), "C's row lists nothing");
    let (on, _, why) = super::membership_product_tests::mode_of(&map, &c.lease, &c.join);
    assert!(!on, "{why}");
    // the Joining newcomer's window rows exist (written once its join committed, then refreshed)
    s623_refresh(&[&a, &b, &c]);
    let ta = a
        .put(BucketId::from_bytes([0x52; 16]).unwrap(), b"ka")
        .expect("A still answers one-sync");
    a.ack.finish(&ta);
    // C's Active check passes and its Active CAS commits
    c.port.joining.store(false, Ordering::SeqCst);
    s623_activate(&map, C);
    c.pass();
    assert!(c.lease.active());
    s623_refresh(&[&a, &b, &c]);
    let tc = c.put(bc, b"kc").expect("ALLOW: Active, C answers one-sync");
    assert!(
        port.get(&ns(), C)
            .unwrap()
            .buckets
            .contains(&bc.as_bytes().to_vec())
    );
    assert!(super::membership_product_tests::mode_of(&map, &c.lease, &c.join).0);
    c.ack.finish(&tc);
}

/// S6.23 S2 test d (XO condition 3, durability): with the setting on, a member that keeps NO window rows (its window
/// not started: no node identity) is not windowed and stays demoted to two-sync beside another member (no early place,
/// counted, the mode line two-sync naming the other member), and its start requires a window for its reads, so they
/// refuse (retryable) instead of passing; a one-sync-off member is not windowed either. S6.23 S2b (M1): the
/// window-keeping member beside it does not ack one-sync past it either: B keeps no row, so A's windowed PUT takes
/// two-sync (counted), never a stale read on B.
#[test]
fn s623_d_a_member_without_window_rows_is_still_demoted_with_the_setting_on() {
    let map = s623_map(&[A, B]);
    let port = Arc::new(Rows::default());
    let a = S623Node::new(
        &map,
        A,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B],
    );
    let b = S623Node::new(&map, B, AckMode::OneSyncWindowed, true, None, &[A, B]);
    assert!(b.ack.cluster_one_sync_on() && !b.ack.window_kept());
    assert!(!b.ack.cluster_one_sync_ready() && !b.ack.windowed_at_start() && !b.lease.windowed());
    s623_start(&[&a, &b], 2);
    s623_activate(&map, A);
    s623_activate(&map, B);
    s623_start(&[&a, &b], 1);
    assert!(
        b.lease.active() && b.lease.one_sync_off(),
        "B Active and demoted"
    );
    let bb = BucketId::from_bytes([0x61; 16]).unwrap();
    let before = b.ack.no_lease_count();
    assert!(
        b.put(bb, b"kb").is_none(),
        "DENY: a windowless member answered one-sync"
    );
    assert_eq!(b.ack.no_lease_count(), before + 1, "counted two-sync");
    let (on, count, why) = super::membership_product_tests::mode_of(&map, &b.lease, &b.join);
    assert_eq!((on, count), (false, Some(2)));
    assert!(why.contains("another member"), "{why}");
    // its start under the setting requires the window it does not have: its reads refuse
    b.ack.require_window();
    assert_eq!(
        p4e_exec_start(&b.ack, b.ack.cluster_one_sync_on(), 2),
        Some(true)
    );
    assert!(
        !cross_node_barrier(&b.ack, &ns(), bb),
        "DENY: a windowless reader"
    );
    // a one-sync-off member keeps its rows but is not windowed (reader-only: every PUT two-sync)
    let r = S623Node::new(
        &map,
        B,
        AckMode::OneSyncWindowed,
        false,
        Some(&Arc::new(Rows::default())),
        &[A, B],
    );
    assert!(r.ack.window_kept() && !r.ack.cluster_one_sync_ready() && !r.lease.windowed());
    // S6.23 S2b M1: DENY: the window-keeping member does not ack past a member without rows
    s623_refresh(&[&a]);
    let before = a.ack.uncovered_count();
    assert!(
        a.put(BucketId::from_bytes([0x62; 16]).unwrap(), b"ka")
            .is_none(),
        "DENY: A acked one-sync past B, which keeps no rows"
    );
    assert_eq!(a.ack.uncovered_count(), before + 1, "counted two-sync");
    assert_eq!(a.ack.pending_all(), 0, "the place released");
}

/// S6.23 S2, pinned: the exec start notes the predicate on the lease once its window is set and before its rows'
/// thread starts (`ExecHost::start_product_window`).
#[test]
fn s623_the_window_start_notes_the_predicate_after_the_window_is_set() {
    let src = serve_src();
    let start = once(&src, "fnstart_product_window(");
    let body = &src[start..start + src[start + 3..].find("fn").unwrap()];
    let at = |n: &str| body.find(n).unwrap_or_else(|| panic!("{n}: {body}"));
    assert!(
        at("bench.set_window(Arc::clone(&windows));")
            < at("letwindowed=bench.windowed_at_start();")
    );
    assert!(
        at("letwindowed=bench.windowed_at_start();")
            < at("spawn_ticks_after_join(windows,pending,namespaces,lease)")
    );
}

/// S6.23 S2b: `node`'s entry Active in the record, written as an older binary's would be (a member with no window rows
/// and no node of its own in the test).
fn s623_entry_active(map: &super::membership_product_tests::Map, node: u8) {
    let mut r = map.record.lock().unwrap();
    let (rec, rev) = r.as_mut().unwrap();
    let m = rec
        .members
        .iter_mut()
        .find(|m| m.node == vec![node; 16])
        .unwrap();
    m.state = MemberState::Active as i32;
    m.instance_generation = 1;
    *rev += 1;
}

/// S6.23 S2b M1 (a), the start race (review MED M1): DENY before S2b: a start that read a membership count of one
/// (alone, or before its peer's join) kept no window, so a later peer's windowed acks were invisible to its reads.
/// Under `one-sync-windowed` every start keeps and requires its window whatever the count: a lone declared node whose
/// window did not start refuses its reads (fail closed), and a node that started alone keeps rows and a barrier that
/// waits on a later peer's windowed ack (refused at the bound), never a stale read. The default setting is unchanged
/// (a lone node keeps none).
#[test]
fn s623_m1_a_lone_start_under_the_setting_keeps_and_requires_its_window() {
    let lone = p4d_reader();
    lone.set_lease(p4e_lease(&[A]));
    assert!(
        !starts_product_window(product_holders(1, lone.lease().as_deref())),
        "the count alone says lone"
    );
    assert_eq!(p4e_exec_start(&lone, false, 1), None, "the default setting");
    assert_eq!(
        p4e_exec_start(&lone, true, 1),
        Some(true),
        "the setting: kept and required"
    );
    assert!(
        !cross_node_barrier(&lone, &ns(), bucket()),
        "DENY: its window did not start, its reads refuse"
    );
    // a node that started alone, then a peer joins and acks windowed
    let map = s623_map(&[A, B]);
    let port = Arc::new(Rows::default());
    let a = S623Node::new(
        &map,
        A,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B],
    );
    s623_start(&[&a], 1);
    assert_eq!(a.lease.ack_members(), Some(1), "A started alone");
    assert!(a.ack.window_kept(), "kept its window anyway");
    let b = S623Node::new(
        &map,
        B,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B],
    );
    s623_start(&[&b], 1);
    s623_start(&[&a, &b], 2);
    s623_activate(&map, A);
    s623_activate(&map, B);
    s623_start(&[&a, &b], 1);
    s623_refresh(&[&a, &b]);
    let bb = BucketId::from_bytes([0x71; 16]).unwrap();
    let tb = b.put(bb, b"kb").expect("B answered one-sync, windowed");
    assert!(tb.is_windowed());
    let none = |_: Duration| {};
    assert!(
        !a.window
            .as_ref()
            .unwrap()
            .hold_for(&ns(), bb, Duration::from_millis(50), &none),
        "DENY: A's read waits on B's windowed ack"
    );
    assert!(
        !super::bench_ack::cross_node_barrier_within(&a.ack, &ns(), bb, Duration::from_millis(50)),
        "DENY: A's barrier refuses at the bound"
    );
    b.ack.finish(&tb);
}

/// S6.23 S2b M1 (b), a mixed-version member (review MED M1): C is an Active member with no window rows (an older binary
/// started before the setting, or a start that kept none). DENY: neither windowed member acks one-sync past it: each
/// windowed PUT takes two-sync, counted, its place released, nothing listed. ALLOW: once C keeps a fresh row in the
/// namespace (it restarted on this build), the same PUT is answered one-sync. (An older binary started AFTER the
/// setting refuses the catalog's `one-sync-windowed` value, so it serves nothing: `catalog_tests`.)
#[test]
fn s623_m1_b_a_member_without_rows_never_lets_a_peer_ack_past_it() {
    let map = s623_map(&[A, B, C]);
    let port = Arc::new(Rows::default());
    let a = S623Node::new(
        &map,
        A,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B, C],
    );
    let b = S623Node::new(
        &map,
        B,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B, C],
    );
    s623_start(&[&a, &b], 2);
    s623_activate(&map, A);
    s623_activate(&map, B);
    s623_entry_active(&map, C);
    s623_start(&[&a, &b], 1);
    assert_eq!(a.lease.ack_members(), Some(3), "C is ack-capable");
    s623_refresh(&[&a, &b]);
    for (n, k) in [(&a, 0x81u8), (&b, 0x82)] {
        let before = n.ack.uncovered_count();
        assert!(
            n.put(BucketId::from_bytes([k; 16]).unwrap(), b"k")
                .is_none(),
            "DENY: a windowed ack past a member with no rows"
        );
        assert_eq!(n.ack.uncovered_count(), before + 1, "counted");
        assert_eq!(n.ack.pending_all(), 0, "the place released");
    }
    assert!(
        port.get(&ns(), A).is_none_or(|w| w.buckets.is_empty()),
        "nothing listed"
    );
    // C restarts on this build: its window rows exist and stay fresh
    let c = S623Node::new(
        &map,
        C,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B, C],
    );
    s623_refresh(&[&a, &b, &c]);
    let t = a
        .put(BucketId::from_bytes([0x83; 16]).unwrap(), b"k")
        .expect("ALLOW: every member keeps a fresh row");
    assert!(t.is_windowed());
    a.ack.finish(&t);
}

/// S6.23 S2b M2 (review MED M2, availability): A joined alone (its windowless flag set, a bucket listed in its own
/// entry), then B joined while A stays under continuous PUT load. Before S2b the flag cleared only when A held no
/// place at all, so under load B's reads of that bucket stayed refused. Now only the entry-listed places count: once
/// A's last windowless ack is published, A's flag clears within two passes while its windowed places are still pending
/// (they are listed in its rows), and B's peer gate is Clear.
#[test]
fn s623_m2_the_flag_clears_under_windowed_load_and_the_newcomer_reads() {
    let map = s623_map(&[A, B]);
    let port = Arc::new(Rows::default());
    let a = S623Node::new(
        &map,
        A,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B],
    );
    s623_start(&[&a], 2);
    let own = |n: u8| {
        map.record
            .lock()
            .unwrap()
            .clone()
            .unwrap()
            .0
            .member(&[n; 16])
            .cloned()
            .unwrap()
    };
    assert!(own(A).windowless_acks, "harness: A joined alone, flagged");
    let b1 = BucketId::from_bytes([0x91; 16]).unwrap();
    let t1 = a
        .put(b1, b"k1")
        .expect("A alone answers one-sync, windowless");
    assert!(t1.is_entry_listed() && !t1.is_windowed());
    assert!(own(A).pending_buckets.contains(&b1.as_bytes().to_vec()));
    let b = S623Node::new(
        &map,
        B,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B],
    );
    s623_start(&[&b], 1);
    s623_activate(&map, A);
    s623_activate(&map, B);
    s623_start(&[&a, &b], 1);
    assert!(
        a.lease.one_sync_off() && a.lease.active(),
        "A demoted, Active"
    );
    assert!(
        !b.ack.peers_clear_for(b1),
        "B's reads of A's listed bucket wait"
    );
    // continuous load: A always holds a windowed place
    s623_refresh(&[&a, &b]);
    let mut held = a
        .put(BucketId::from_bytes([0x92; 16]).unwrap(), b"k2")
        .expect("A answers windowed");
    assert!(held.is_windowed());
    a.ack.finish(&t1);
    let mut passes = 0;
    while !b.ack.peers_clear() {
        assert!(passes < 4, "B's peer gate did not clear under load");
        s623_refresh(&[&a, &b]);
        let next = a
            .put(BucketId::from_bytes([0x93 + passes; 16]).unwrap(), b"k")
            .expect("A answers windowed under load");
        a.ack.finish(&held);
        held = next;
        assert!(a.ack.pending_all() > 0, "under load");
        a.pass();
        b.pass();
        passes += 1;
    }
    assert!(
        !own(A).windowless_acks && own(A).pending_buckets.is_empty(),
        "A's flag cleared"
    );
    assert!(
        b.ack.peers_clear_for(b1),
        "ALLOW: B reads A's former bucket"
    );
    assert_eq!(a.ack.listed_pending(), 0);
    assert_eq!(a.ack.pending_all(), 1, "a windowed place still pending");
    a.ack.finish(&held);
}

/// S6.23 S2c: a node that is no ack-capable member of the record (released, fenced or removed, its process still alive).
const D: u8 = 0xD4;

/// S6.23 S2c: the member set the windowed coverage reads is the record's ack-capable members by NodeId (the same
/// members `ack_members` counts): Joining, Active, Draining and Declared-seeded, never Declared-api, Drained, Fenced or
/// Removed; no read, or a read with no ack-capable member, is no set (fail closed).
#[test]
fn s623_s2c_the_member_set_is_the_ack_capable_members_by_node() {
    let lease = WriterLease::new(true, id(A), [7; 16], 20_000, 5_000);
    assert!(lease.ack_member_ids().is_none(), "no read yet");
    lease.note_members(Some(&record(vec![
        (A, MemberState::Active),
        (B, MemberState::Joining),
        (C, MemberState::DeclaredApi),
        (D, MemberState::Fenced),
        (0xE5, MemberState::Removed),
        (0xE6, MemberState::Draining),
        (0xE7, MemberState::Drained),
        (0xE8, MemberState::DeclaredSeeded),
    ])));
    let ids = lease.ack_member_ids().expect("a set");
    assert_eq!(&*ids, &[[A; 16], [B; 16], [0xE6; 16], [0xE8; 16]]);
    assert_eq!(lease.ack_members(), Some(ids.len()), "the same members");
    lease.note_members(Some(&record(vec![(D, MemberState::Fenced)])));
    assert!(lease.ack_member_ids().is_none(), "no ack-capable member");
    lease.note_members(None);
    assert!(lease.ack_member_ids().is_none(), "a failed read clears it");
}

/// S6.23 S2c DENY (review MED-1, ruled MAJOR): members {A windowed, B windowless (no window rows)} and a fresh,
/// barrier-advertising row of D, a node that is no member (released or fenced, still alive and rewriting its row).
/// Counted rows (A's and D's: 2 >= 2 members, no gap) said covered, so A acked windowed past B's reads. Matched by
/// NodeId, D's row stands in for nobody: A's windowed PUT takes two-sync, counted, its place released.
#[test]
fn s623_s2c_deny_a_non_member_row_never_stands_in_for_a_member_without_one() {
    let map = s623_map(&[A, B]);
    let port = Arc::new(Rows::default());
    let a = S623Node::new(
        &map,
        A,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B],
    );
    let b = S623Node::new(&map, B, AckMode::OneSyncWindowed, true, None, &[A, B]);
    s623_start(&[&a, &b], 2);
    s623_activate(&map, A);
    s623_activate(&map, B);
    s623_start(&[&a, &b], 1);
    assert!(
        a.lease.active() && a.lease.windowed(),
        "harness: A windowed"
    );
    assert!(!b.ack.window_kept(), "harness: B keeps no rows");
    assert_eq!(
        a.lease.ack_member_ids().as_deref(),
        Some(&[[A; 16], [B; 16]][..]),
        "harness: D is no member"
    );
    let mut d = empty_row(D, 1000);
    d.features = NODE_WINDOW_UPLOAD_BARRIER;
    port.put(&ns(), d);
    s623_refresh(&[&a]);
    let w = a.window.as_ref().unwrap();
    // (the defect's oracle, `holders_advertise(&ns(), 2)` = covered on the row count alone, went with the count: S2c
    // MAJOR 1(a) moved its last caller, the Complete, to the member set)
    assert!(
        !w.members_advertise(&ns(), &[[A; 16], [B; 16]]),
        "B has no row"
    );
    let before = a.ack.uncovered_count();
    assert!(
        a.put(BucketId::from_bytes([0xA7; 16]).unwrap(), b"ka")
            .is_none(),
        "DENY: A acked windowed past B on D's row"
    );
    assert_eq!(a.ack.uncovered_count(), before + 1, "counted two-sync");
    assert_eq!(a.ack.pending_all(), 0, "the place released");
}

/// S6.23 S2c ALLOW (review MED-2, ruled MAJOR): members {A, B}, both windowed with fresh rows, and a stale departed row
/// of D, a node that left the record (its row never rewritten again, never deleted). Counted rows saw a gap and made
/// the namespace uncovered for good (every windowed PUT silently two-sync). Rows of non-members neither cover nor
/// un-cover: A's PUT is answered windowed and nothing is counted uncovered.
#[test]
fn s623_s2c_allow_a_departed_non_member_stale_row_does_not_uncover_the_members() {
    let map = s623_map(&[A, B]);
    let port = Arc::new(Rows::default());
    // the TSO past LEASE of TSO time (as `node_window_q4_tests`' C10 test advances it), so a row written at TSO 1 is
    // stale at every snapshot
    let lease_tso = u64::try_from(super::node_window::LEASE.as_millis()).unwrap() << 18;
    port.tso.store(2 * lease_tso, Ordering::Relaxed);
    let a = S623Node::new(
        &map,
        A,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B],
    );
    let b = S623Node::new(
        &map,
        B,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B],
    );
    s623_start(&[&a, &b], 2);
    s623_activate(&map, A);
    s623_activate(&map, B);
    s623_start(&[&a, &b], 1);
    let mut d = empty_row(D, 1);
    d.features =
        NODE_WINDOW_UPLOAD_BARRIER | nv_stx_metadata::records::node_window::NODE_WINDOW_DEPARTED;
    port.put(&ns(), d);
    s623_refresh(&[&a, &b]);
    let w = a.window.as_ref().unwrap();
    // (the defect's oracle, `!holders_advertise(&ns(), 2)` = the stale row a gap to the row count, went with the count:
    // S2c MAJOR 1(a))
    assert!(w.members_advertise(&ns(), &[[A; 16], [B; 16]]));
    let before = a.ack.uncovered_count();
    let t = a
        .put(BucketId::from_bytes([0xA8; 16]).unwrap(), b"ka")
        .expect("ALLOW: both members keep fresh rows");
    assert!(t.is_windowed());
    assert_eq!(a.ack.uncovered_count(), before, "nothing counted uncovered");
    a.ack.finish(&t);
}

/// S6.23 S2c: the counts INFO line (`BENCH CEILING counts`) carries `windowed_acks` and `windowed_uncovered_two_sync`
/// always, zeros included, and the first uncovered write writes the line with its count; a windowed ack is counted
/// where its publication thread receives the job (the answer path, `BenchPut::start`).
#[test]
fn s623_s2c_the_counts_line_carries_both_windowed_fields() {
    let ack = object_meta_gate(None, true).expect("on");
    let ((), text) = super::tests::captured(|| ack.log_counts());
    let line = |text: &str| {
        text.lines()
            .find(|l| l.starts_with("INFO ") && l.contains("BENCH CEILING counts"))
            .map(str::to_owned)
            .unwrap_or_else(|| panic!("no counts line: {text}"))
    };
    let l = line(&text);
    assert!(
        l.contains("windowed_acks=0") && l.contains("windowed_uncovered_two_sync=0"),
        "{l}"
    );
    ack.windowed_acked();
    ack.windowed_acked();
    let ((), text) = super::tests::captured(|| ack.uncovered_two_sync());
    let l = line(&text);
    assert!(
        l.contains("windowed_acks=2") && l.contains("windowed_uncovered_two_sync=1"),
        "{l}"
    );
    assert_eq!(ack.windowed_ack_count(), 2);
    // the thread counts each windowed job it receives (pinned: the hosted PUT path needs a live CP-019 authority)
    let src: String = include_str!("bench_ack.rs")
        .lines()
        .map(|l| l.find("//").map_or(l, |c| &l[..c]))
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let recv = once(
        &src,
        "letOk((answered,job,pending))=rx.recv()else{return;};",
    );
    let counted = once(
        &src,
        "ifpending.ticket.is_windowed(){pending.ack.windowed_acked();}",
    );
    assert!(recv < counted && counted - recv < 80, "counted on receipt");
}

/// S6.23 S2c MAJOR 1(b): A's membership-on holders floor over the record's members {A, B}, A's own lease the source.
fn s623_s2c_floor() -> HolderFloor {
    let lease = Arc::new(WriterLease::new(true, id(A), [7; 16], 20_000, 5_000));
    lease.note_members(Some(&record(vec![
        (A, MemberState::Active),
        (B, MemberState::Active),
    ])));
    HolderFloor {
        catalog: vec![id(A), id(B)],
        lease: Some(lease),
    }
}

/// S6.23 S2c MAJOR 1(b) DENY (the read side of MED-1). Members {A, B}; B has no row and D, a node that is no member
/// (released or fenced, still alive and rewriting its row), has a fresh one. The floor counted distinct other rows
/// (D's: 1 + 1 >= 2 members, covered), so A served a cross-node read past B's answered, unlisted writes. By member
/// NodeId: not covered, from the cache and through the barrier alike (the read waits, then is refused, retryable).
/// Neither does B's row cover while it is departed or stale (its writer left or stopped rewriting it).
#[test]
fn s623_s2c_deny_a_non_member_row_never_covers_the_read_floor() {
    let floor = s623_s2c_floor();
    let d = empty_row(D, 1000);
    assert!(
        !floor.covered(id(A), 1000, &[empty_row(A, 1000), d.clone()]),
        "DENY: D's row stood in for member B's missing one"
    );
    let mut gone = empty_row(B, 1000);
    gone.features = nv_stx_metadata::records::node_window::NODE_WINDOW_DEPARTED;
    assert!(
        !floor.covered(id(A), 1000, &[empty_row(A, 1000), gone, d.clone()]),
        "DENY: B's only row is departed"
    );
    let lease_tso = u64::try_from(super::node_window::LEASE.as_millis()).unwrap() << 18;
    let at = 3 * lease_tso;
    assert!(
        !floor.covered(
            id(A),
            at,
            &[empty_row(A, at), empty_row(B, 1), empty_row(D, at)]
        ),
        "DENY: B's row is stale"
    );
    // end to end: A's cache and its barrier
    let port = Arc::new(Rows::default());
    port.put(&ns(), empty_row(A, 900));
    port.put(&ns(), d);
    let w = NodeWindows::new(id(A), Arc::clone(&port) as _);
    w.require_holders(floor);
    w.ready();
    w.refresh(&ns(), &NoPlaces);
    assert!(
        !w.fast_pass(&ns(), bucket()),
        "DENY: no cache pass on D's row"
    );
    let none = |_: Duration| {};
    assert!(
        !w.hold_for(&ns(), bucket(), Duration::from_millis(300), &none),
        "DENY: the read is refused, never served past B"
    );
    assert_eq!(w.refusal_count(), 1);
}

/// S6.23 S2c MAJOR 1(b) ALLOW: every other member (B) has a fresh row, so the floor is covered whatever a non-member's
/// row says (D's, fresh or stale) and whether or not this node's own row is in the snapshot; the cross-node read is
/// served from the cache and through the barrier.
#[test]
fn s623_s2c_allow_every_other_members_fresh_row_covers_the_read_floor() {
    let floor = s623_s2c_floor();
    assert!(floor.covered(
        id(A),
        1000,
        &[empty_row(A, 1000), empty_row(B, 1000), empty_row(D, 1000)]
    ));
    assert!(
        floor.covered(id(A), 1000, &[empty_row(B, 1000)]),
        "this node's own row is not needed"
    );
    let lease_tso = u64::try_from(super::node_window::LEASE.as_millis()).unwrap() << 18;
    let at = 3 * lease_tso;
    assert!(
        floor.covered(id(A), at, &[empty_row(B, at), empty_row(D, 1)]),
        "a non-member's stale row un-covers nothing"
    );
    let port = Arc::new(Rows::default());
    port.put(&ns(), empty_row(A, 900));
    port.put(&ns(), empty_row(B, 950));
    port.put(&ns(), empty_row(D, 950));
    let w = NodeWindows::new(id(A), Arc::clone(&port) as _);
    w.require_holders(floor);
    w.ready();
    w.refresh(&ns(), &NoPlaces);
    assert!(w.fast_pass(&ns(), bucket()), "ALLOW: the cache passes");
    let none = |_: Duration| {};
    assert!(
        w.hold_for(&ns(), bucket(), Duration::from_millis(300), &none),
        "ALLOW: the barrier passes"
    );
    assert_eq!(w.refusal_count(), 0);
}

/// S6.23 S2c review LOW (1(c)): members {A windowed, B windowless}, and B's only row (as a planned leave or a release
/// leaves it) is departed, fresh and advertising the barrier. A departed row advertises nothing (its writer honours no
/// barrier any more): A's windowed PUT takes two-sync, counted. The same row not departed covers (the contrast).
#[test]
fn s623_s2c_a_member_whose_only_fresh_row_is_departed_does_not_cover() {
    let map = s623_map(&[A, B]);
    let port = Arc::new(Rows::default());
    let a = S623Node::new(
        &map,
        A,
        AckMode::OneSyncWindowed,
        true,
        Some(&port),
        &[A, B],
    );
    let b = S623Node::new(&map, B, AckMode::OneSyncWindowed, true, None, &[A, B]);
    s623_start(&[&a, &b], 2);
    s623_activate(&map, A);
    s623_activate(&map, B);
    s623_start(&[&a, &b], 1);
    assert!(!b.ack.window_kept(), "harness: B keeps no rows");
    let mut gone = empty_row(B, 1000);
    gone.features =
        NODE_WINDOW_UPLOAD_BARRIER | nv_stx_metadata::records::node_window::NODE_WINDOW_DEPARTED;
    port.put(&ns(), gone);
    s623_refresh(&[&a]);
    let w = a.window.as_ref().unwrap();
    let both = [[A; 16], [B; 16]];
    assert!(!w.members_advertise(&ns(), &both), "DENY: B's departed row");
    let before = a.ack.uncovered_count();
    assert!(
        a.put(BucketId::from_bytes([0xA9; 16]).unwrap(), b"ka")
            .is_none(),
        "DENY: A acked windowed on B's departed row"
    );
    assert_eq!(a.ack.uncovered_count(), before + 1, "counted two-sync");
    let mut live = empty_row(B, 1000);
    live.features = NODE_WINDOW_UPLOAD_BARRIER;
    port.put(&ns(), live);
    s623_refresh(&[&a]);
    assert!(
        w.members_advertise(&ns(), &both),
        "the contrast: the same row not departed covers"
    );
}

/// S6.23 S2c (XO, counter cadence): the counts line's time tick writes only when a count changed since the line's last
/// write (whatever wrote it: the tick, or an event trigger such as the first uncovered write), and at most once per
/// `COUNTS_TICK`. (`orphaned_parts` is process-wide, and one `bench_replay_tests` test moves it: a "nothing changed"
/// check holds while it has not moved since this test began, the only change another test can make here.)
#[test]
fn s623_s2c_the_counts_tick_writes_only_when_a_count_changed() {
    use super::bench_ack::{COUNTS_TICK, ORPHANED_PARTS};
    let orphans = || ORPHANED_PARTS.load(Ordering::Relaxed);
    let o0 = orphans();
    let ack = object_meta_gate(None, true).expect("on");
    let lines = |text: &str| {
        text.lines()
            .filter(|l| l.starts_with("INFO ") && l.contains("BENCH CEILING counts"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    // the line written (as the first publication would), then ticks at test times after it
    ack.log_counts();
    let t0 = Instant::now();
    let (wrote, _) = super::tests::captured(|| ack.counts_tick(t0 + COUNTS_TICK * 3));
    assert!(!wrote || orphans() != o0, "DENY: nothing changed");
    ack.windowed_acked();
    let (wrote, text) = super::tests::captured(|| ack.counts_tick(t0 + COUNTS_TICK * 3));
    assert!(
        wrote,
        "ALLOW: a count changed, COUNTS_TICK since the last write"
    );
    let l = lines(&text);
    assert_eq!(l.len(), 1);
    assert!(l[0].contains("windowed_acks=1"), "{}", l[0]);
    let (wrote, _) = super::tests::captured(|| ack.counts_tick(t0 + COUNTS_TICK * 6));
    assert!(!wrote || orphans() != o0, "DENY: nothing changed since");
    ack.windowed_acked();
    let (wrote, text) =
        super::tests::captured(|| ack.counts_tick(t0 + COUNTS_TICK * 4 - Duration::from_millis(1)));
    assert!(
        !wrote && lines(&text).is_empty(),
        "changed, but within COUNTS_TICK of the last write"
    );
    let (wrote, text) = super::tests::captured(|| ack.counts_tick(t0 + COUNTS_TICK * 4));
    assert!(wrote, "ALLOW: changed, COUNTS_TICK since the last write");
    assert!(lines(&text)[0].contains("windowed_acks=2"));
    // an event trigger's write is a write too: unchanged since it, the tick writes nothing
    ack.uncovered_two_sync();
    let (wrote, _) = super::tests::captured(|| ack.counts_tick(t0 + COUNTS_TICK * 100));
    assert!(
        !wrote || orphans() != o0,
        "DENY: unchanged since the uncovered write's line"
    );
}

/// S6.23 S2c (XO, counter cadence): the clean stop writes the counts line once more, after the planned leave (the stop's
/// only drain of pending one-sync publications) and before the broker stops; both starts (bed and product) name their
/// BenchAck for it and for step 8's 1 s beat, which ticks it. Pinned in the source (a real stop needs the hosted start
/// and a signal); the stop's call itself runs here on a named BenchAck, written whatever changed.
#[test]
fn s623_s2c_the_clean_stop_writes_the_counts_line_once_more() {
    let raw = include_str!("../serve.rs");
    let src: String = raw
        .lines()
        .map(|l| l.find("//").map_or(l, |c| &l[..c]))
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let leave = once(
        &src,
        "let_=tokio::task::spawn_blocking(crate::exec::node_window::leave_at_stop).await;",
    );
    let counts = once(&src, "let_=crate::exec::bench_ack::counts_at_stop();");
    let broker = once(&src, "ifletSome(b)=broker{b.stop();}");
    assert!(
        leave < counts && counts < broker,
        "after the leave, before the broker stops"
    );
    assert_eq!(
        src.matches("crate::exec::bench_ack::counts_on_stop(ack);")
            .count(),
        2,
        "the bed and the product start each name theirs"
    );
    let beat = once(&src, "heartbeat.fetch_add(1,Ordering::Relaxed);");
    let tick = once(&src, "crate::exec::bench_ack::counts_tick();");
    assert!(beat < tick && tick - beat < 80, "ticked on the beat");
    // the stop's call on a named BenchAck: the line, though nothing changed since its last write
    let ack = object_meta_gate(None, true).expect("on");
    ack.log_counts();
    super::bench_ack::counts_on_stop(&ack);
    let (wrote, text) = super::tests::captured(super::bench_ack::counts_at_stop);
    assert!(wrote, "a BenchAck is named");
    assert!(
        text.lines()
            .any(|l| l.starts_with("INFO ") && l.contains("BENCH CEILING counts")),
        "{text}"
    );
}
