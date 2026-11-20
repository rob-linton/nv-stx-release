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
//! `bench_ack::product_cluster_one_sync_ready` is false.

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
        !product_cluster_one_sync_ready(),
        "the flip lands on its own"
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

/// ALLOW (XO on #2996 review M1, q134 rolling upgrade). While window-backed multi-node product one-sync is off
/// (`product_cluster_one_sync_ready` is false; q150 P3-2: only a sole ack-capable member answers one-sync), the start sets no holders floor, so a mixed multi-holder product (a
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
/// while `product_cluster_one_sync_ready` is false its Complete takes two-sync and is counted as a fallback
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
    assert!(!product_cluster_one_sync_ready());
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
        let window = complete_window(false, ack.window_kept(), product_cluster_one_sync_ready());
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
    // q150 P1: a start keeping a window (windowless set on every product start too) takes the membership gate, never
    // the windowless one, so a kept product window takes two-sync until the predicate flips
    let gate = once(
        &src,
        "letwindow=super::complete_sync::complete_window(self.host.source.window_source().is_some(),ack.window_kept(),\
         super::bench_ack::product_cluster_one_sync_ready(),);letadmitted=ifwindow||ack.window_kept(){\
         super::complete_sync::one_sync_membership(window,self.host.reclaim.live().has_remote()&&\
         super::bench_ack::holders_advertise_barrier(ack,a.ctx.scope()),)}else{super::complete_sync::\
         one_sync_windowless(ack.windowless().is_some(),ack.lease().is_some(),)};if!admitted{ack.fell_back();\
         returntwo_sync();}",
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
    let decided = "if!starts_product_window(count){return;}";
    let decide = at(decided);
    let require = at(
        "letrequired=super::bench_ack::product_read_gate(super::bench_ack::product_cluster_one_sync_ready(),",
    );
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

/// S6.29-P4d ALLOW (today, `product_cluster_one_sync_ready` false). P4d changes nothing on any product start: no
/// window requirement on a windowless multi-holder node (its barrier passes, as before P4d; the reader-only BenchAck is
/// SKEW-STALE-READ's, unconditional), and the production gate is the predicate's.
#[test]
fn p4d_predicate_false_changes_nothing() {
    use super::bench_ack::product_read_gate;
    assert!(
        !product_cluster_one_sync_ready(),
        "the flip lands on its own"
    );
    for multi in [false, true] {
        assert!(!product_read_gate(false, multi));
        assert!(!product_read_gate(product_cluster_one_sync_ready(), multi));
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
    if !starts_product_window(count) {
        return None;
    }
    let required = super::bench_ack::product_read_gate(ready, starts_product_window(count));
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

/// S6.29-P4e ALLOW (multi-node product one-sync on). A node lone by both counts (a one-holder catalog with membership
/// off, or a declared node whose membership counts one member) has the reader-only BenchAck too, but the exec start
/// starts no window and requires none, so its reads pass the barrier with no metadata call, as before. Its PUTs take
/// two-sync, as before (one-sync is off).
#[test]
fn p4e_lone_by_catalog_and_membership_keeps_reads_passing() {
    let undeclared = p4d_reader();
    let declared = p4d_reader();
    declared.set_lease(p4e_lease(&[A]));
    for ack in [&undeclared, &declared] {
        assert!(ack.two_sync_everywhere(), "its PUTs take two-sync");
        assert_eq!(p4e_exec_start(ack, true, 1), None, "no window started");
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
    assert_eq!(p4e_exec_start(&shrunk, true, 2), None);
    assert!(cross_node_barrier(&shrunk, &ns(), bucket()));
}

/// S6.29-P4e ALLOW (today, `product_cluster_one_sync_ready` false). The exec start requires no window on any count:
/// a one-sync-off node's reader-only BenchAck (unconditional on product, SKEW-STALE-READ) in a two-member cluster with
/// a one-holder catalog starts its window but is not required to keep it, so with none its reads pass, as before P4d.
#[test]
fn p4e_predicate_false_changes_nothing() {
    use super::bench_ack::product_read_gate;
    assert!(
        !product_cluster_one_sync_ready(),
        "the flip lands on its own"
    );
    for eligible in [false, true] {
        assert!(!product_read_gate(
            product_cluster_one_sync_ready(),
            eligible
        ));
    }
    let off = p4d_reader();
    off.set_lease(p4e_lease(&[A, B]));
    assert_eq!(
        p4e_exec_start(&off, product_cluster_one_sync_ready(), 1),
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
        p4e_exec_start(&on, product_cluster_one_sync_ready(), 1),
        Some(false)
    );
    assert!(cross_node_barrier(&on, &ns(), bucket()), "ALLOW: as before");
    assert!(p4d_get(&on));
}
