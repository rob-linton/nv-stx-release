//! S6.23 M9-1: the membership protocol in a product build (built in every `data-path` test build, the product's
//! included). A product node joins only the entry the ClusterMembership record already holds for it (`Join::create`
//! false: no record is ever built from nothing), and runs its writer lease and join on the `writer-lease` thread.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_errors::{NvStxError, err};
use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};
use nv_stx_metadata::records::member_lease::MemberLease;
use nv_stx_types::id::NodeId;

use super::member_clock::Boottime;
use super::membership::{
    DEFAULT_RELEASE_AFTER_MS, Join, MEMBERSHIP_PROTOCOL, MembershipPort, join_once,
    product_declared, product_declared_retrying,
};
use super::writer_lease::{LeaseCas, LeasePort, WriterLease, renew_and_join, spawn_renewals};

fn id(n: u8) -> NodeId {
    NodeId::from_bytes([n; 16]).unwrap()
}

/// A one-record map with a put counter (no CP-019 rules: the join's own refusals are what is tested).
#[derive(Default)]
struct Map {
    record: Mutex<Option<(ClusterMembership, u64)>>,
    puts: AtomicU64,
}

impl MembershipPort for Map {
    fn read(&self) -> Result<Option<(ClusterMembership, u64)>, NvStxError> {
        Ok(self.record.lock().unwrap().clone())
    }
    fn put(
        &self,
        _writer: NodeId,
        expected: Option<u64>,
        new: &ClusterMembership,
    ) -> Result<u64, NvStxError> {
        self.puts.fetch_add(1, Ordering::Relaxed);
        let mut r = self.record.lock().unwrap();
        assert_eq!(r.as_ref().map(|(_, rev)| *rev), expected, "harness CAS");
        let rev = expected.unwrap_or(0) + 1;
        *r = Some((new.clone(), rev));
        Ok(rev)
    }
    fn leases(&self, nodes: &[NodeId]) -> Result<Vec<Option<MemberLease>>, NvStxError> {
        Ok(vec![None; nodes.len()])
    }
}

fn declared(n: u8) -> Member {
    Member {
        node: vec![n; 16],
        state: MemberState::DeclaredApi as i32,
        instance_generation: 0,
        protocol: 0,
        fenced_at_generation: 0,
    }
}

fn record(members: Vec<Member>) -> ClusterMembership {
    ClusterMembership {
        cluster_epoch: 3,
        protocol_floor: MEMBERSHIP_PROTOCOL,
        created_on_empty: false,
        members,
    }
}

fn product_join(port: &Arc<Map>) -> Join {
    Join {
        port: Arc::clone(port) as Arc<dyn MembershipPort>,
        holders: Vec::new(),
        empty: true,
        create: false,
        release_after: Duration::from_millis(DEFAULT_RELEASE_AFTER_MS),
        pending: None,
    }
}

/// DENY: a product join (`create` false) with no record, or over a record that holds no entry for this node, is
/// refused `ERR_FAILED_PREREQUISITE` and writes nothing (the stored record is unchanged). ALLOW: a record holding this
/// node's DeclaredApi entry is joined: the entry becomes Joining at the lease generation, one put, the other entry
/// unchanged.
#[test]
fn s623_m9_1_a_product_join_needs_its_own_entry_and_never_creates_the_record() {
    let me = id(0x4C);
    // DENY: no record
    let map = Arc::new(Map::default());
    let e = join_once(&product_join(&map), me, 1, &Boottime).unwrap_err();
    assert_eq!(e.code(), err::ERR_FAILED_PREREQUISITE);
    assert!(map.record.lock().unwrap().is_none(), "a record was created");
    assert_eq!(map.puts.load(Ordering::Relaxed), 0);
    // DENY: a record that names another node only
    let other = record(vec![declared(0x4D)]);
    *map.record.lock().unwrap() = Some((other.clone(), 8));
    let e = join_once(&product_join(&map), me, 1, &Boottime).unwrap_err();
    assert_eq!(e.code(), err::ERR_FAILED_PREREQUISITE);
    assert_eq!(
        *map.record.lock().unwrap(),
        Some((other, 8)),
        "the record changed"
    );
    assert_eq!(map.puts.load(Ordering::Relaxed), 0);
    // ALLOW: this node's DeclaredApi entry
    *map.record.lock().unwrap() = Some((record(vec![declared(0x4D), declared(0x4C)]), 8));
    join_once(&product_join(&map), me, 1, &Boottime).unwrap();
    let (r, rev) = map.record.lock().unwrap().clone().unwrap();
    assert_eq!(rev, 9);
    assert_eq!(map.puts.load(Ordering::Relaxed), 1);
    let own = r.member(me.as_bytes()).unwrap();
    assert_eq!(own.member_state(), MemberState::Joining);
    assert_eq!(own.instance_generation, 1);
    assert_eq!(
        r.member(id(0x4D).as_bytes()).unwrap().member_state(),
        MemberState::DeclaredApi
    );
}

/// The lease row as a counting port: acquire writes generation 1, each renewal the next revision; `fence` turns every
/// later write into `Fenced` (the thread then ends).
#[derive(Default)]
struct Rows {
    acquires: AtomicU64,
    renewals: AtomicU64,
    fence: AtomicBool,
}

impl LeasePort for Rows {
    fn acquire(
        &self,
        _node: NodeId,
        _instance: [u8; 16],
        _ttl_ms: u32,
        _renew_ms: u32,
    ) -> Result<LeaseCas, NvStxError> {
        self.acquires.fetch_add(1, Ordering::Relaxed);
        Ok(LeaseCas::Written {
            generation: 1,
            revision: 1,
            took_over: false,
        })
    }
    fn renew(
        &self,
        _node: NodeId,
        _instance: [u8; 16],
        generation: u64,
        _expected: Option<u64>,
    ) -> Result<LeaseCas, NvStxError> {
        if self.fence.load(Ordering::Acquire) {
            return Ok(LeaseCas::Fenced);
        }
        let n = self.renewals.fetch_add(1, Ordering::Relaxed);
        Ok(LeaseCas::Written {
            generation,
            revision: n + 2,
            took_over: false,
        })
    }
}

/// ALLOW (the SEAM-03 owner's D3-a condition, storage side): a declared product node's required lease acquires, joins
/// its declared entry and is then held for an ack; the next pass renews it. DENY: before the join (no entry for it) the
/// lease is never held, whatever the row says.
#[test]
fn s623_m9_1_a_declared_product_node_acquires_renews_and_joins() {
    let me = id(0x4C);
    let rows = Rows::default();
    // DENY: undeclared: the row is acquired but the join is refused, so no one-sync ack
    let map = Arc::new(Map::default());
    let lease = WriterLease::new(true, me, [7; 16], 20_000, 5_000).require_join();
    let _ = renew_and_join(&lease, &rows, Some(&product_join(&map)));
    assert!(
        !lease.held_for_ack(),
        "held without its own membership entry"
    );
    assert!(map.record.lock().unwrap().is_none());
    // ALLOW: declared
    *map.record.lock().unwrap() = Some((record(vec![declared(0x4C)]), 4));
    let lease = WriterLease::new(true, me, [7; 16], 20_000, 5_000).require_join();
    let _ = renew_and_join(&lease, &rows, Some(&product_join(&map)));
    assert!(lease.joined());
    assert!(
        lease.held_for_ack(),
        "a declared, joined product node holds its lease"
    );
    let before = rows.renewals.load(Ordering::Relaxed);
    let _ = renew_and_join(&lease, &rows, Some(&product_join(&map)));
    assert_eq!(rows.renewals.load(Ordering::Relaxed), before + 1, "renewed");
    assert!(lease.held_for_ack());
}

/// A product start with membership on runs the `writer-lease` thread (counted on the port): the lease is acquired and
/// the declared entry joined, so the lease is held; a fence at the next renewal ends the thread and the lease is never
/// held again. The start-time read: a record naming this node turns membership on; no record, a failed read, a record
/// that names another node, or a read slower than its bound leaves it off.
#[test]
fn s623_m9_1_product_membership_runs_the_lease_thread_only_when_declared() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let me = id(0x4C);
    let bound = Duration::from_millis(200);
    let named = record(vec![declared(0x4C)]);
    let ok = |r: Option<(ClusterMembership, u64)>| async move { Ok::<_, NvStxError>(r) };
    assert!(rt.block_on(product_declared(ok(Some((named.clone(), 2))), me, bound)));
    assert!(!rt.block_on(product_declared(ok(None), me, bound)));
    assert!(!rt.block_on(product_declared(
        ok(Some((record(vec![declared(0x4D)]), 2))),
        me,
        bound
    )));
    // S6.23 M9-2b DENY: a record naming this node Removed (a tombstone) leaves membership off; PRESERVE: Drained and
    // Fenced still turn it on (a drained node's restart keeps its entry)
    for (state, on) in [
        (MemberState::Removed, false),
        (MemberState::Drained, true),
        (MemberState::Fenced, true),
    ] {
        let mut m = declared(0x4C);
        m.state = state as i32;
        assert_eq!(
            rt.block_on(product_declared(ok(Some((record(vec![m]), 3))), me, bound)),
            on,
            "{state:?}"
        );
    }
    assert!(!rt.block_on(product_declared(
        async { Err(NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build()) },
        me,
        bound
    )));
    assert!(!rt.block_on(product_declared(
        async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(None)
        },
        me,
        bound
    )));
    // the thread
    let map = Arc::new(Map::default());
    *map.record.lock().unwrap() = Some((named, 2));
    let rows = Arc::new(Rows::default());
    let lease = Arc::new(WriterLease::new(true, me, [7; 16], 20_000, 50).require_join());
    spawn_renewals(
        Arc::clone(&lease),
        Arc::clone(&rows) as Arc<dyn LeasePort>,
        Some(product_join(&map)),
    )
    .unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while !lease.held_for_ack() {
        assert!(
            Instant::now() < until,
            "the lease thread never held the lease"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(rows.acquires.load(Ordering::Relaxed), 1);
    rows.fence.store(true, Ordering::Release);
    while lease.held_for_ack() {
        assert!(Instant::now() < until, "a fenced lease stayed held");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// S6.23 L1 (XO MAJOR on #2965): the start-time read fails twice (a retryable MD_AUTHORITY_UNAVAILABLE, then a read
/// slower than its bound), then answers a record naming this node: membership is on, decided well before T, and the
/// lease thread then holds and renews the lease. DENY: an error retrying cannot change (MD_VALUE_MALFORMED, class No)
/// is read once and leaves membership off, as before.
#[test]
fn s623_l1_start_read_fails_twice_then_membership_is_on_and_the_node_renews_before_t() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let me = id(0x4E);
    let bound = Duration::from_millis(100);
    let named = record(vec![declared(0x4E)]);
    let calls = AtomicU64::new(0);
    let started = Instant::now();
    let on = rt.block_on(product_declared_retrying(
        || {
            let n = calls.fetch_add(1, Ordering::Relaxed);
            let named = named.clone();
            async move {
                match n {
                    0 => Err(
                        NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build(),
                    ),
                    1 => {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Ok(None)
                    }
                    _ => Ok(Some((named, 2))),
                }
            }
        },
        me,
        bound,
    ));
    assert!(on, "membership on after two failed reads");
    assert_eq!(
        calls.load(Ordering::Relaxed),
        3,
        "two retries, then the answer"
    );
    let took = started.elapsed();
    assert!(
        took < Duration::from_millis(DEFAULT_RELEASE_AFTER_MS / 10),
        "decided long before T: {took:?}"
    );
    // DENY: a non-retryable failure is read once and leaves membership off
    let once = AtomicU64::new(0);
    assert!(!rt.block_on(product_declared_retrying(
        || {
            once.fetch_add(1, Ordering::Relaxed);
            async { Err(NvStxError::builder(nv_stx_errors::md::MD_VALUE_MALFORMED).build()) }
        },
        me,
        bound,
    )));
    assert_eq!(once.load(Ordering::Relaxed), 1, "not retried");
    // the node then renews: the lease thread holds the lease and renews it, before T
    let map = Arc::new(Map::default());
    *map.record.lock().unwrap() = Some((named, 2));
    let rows = Arc::new(Rows::default());
    let lease = Arc::new(WriterLease::new(true, me, [8; 16], 20_000, 50).require_join());
    spawn_renewals(
        Arc::clone(&lease),
        Arc::clone(&rows) as Arc<dyn LeasePort>,
        Some(product_join(&map)),
    )
    .unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while !(lease.held_for_ack() && rows.renewals.load(Ordering::Relaxed) >= 1) {
        assert!(
            Instant::now() < until,
            "the lease was never held and renewed"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        started.elapsed() < Duration::from_millis(DEFAULT_RELEASE_AFTER_MS),
        "renewed before T"
    );
    rows.fence.store(true, Ordering::Release);
    while lease.held_for_ack() {
        assert!(Instant::now() < until, "a fenced lease stayed held");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The hosted start's product arms. A product `ExecHost` needs a live CP-019 authority (as
/// `s629_both_starts_build_the_exec_host_with_the_config_limits` says), so the arms are read from `serve.rs`, comments
/// and whitespace removed: the fence install is guarded by `product_membership` and comes before the start replay, the
/// product lease start comes after it, and the product lease start passes no namespaces, requires its lease and never
/// calls `start_window`.
#[test]
fn s623_m9_1_the_product_arms_fence_then_lease_and_never_start_the_window() {
    let src: String = include_str!("serve.rs")
        .lines()
        .map(|l| l.find("//").map_or(l, |c| &l[..c]))
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let at = |needle: &str| {
        assert_eq!(src.matches(needle).count(), 1, "once: {needle}");
        src.find(needle).unwrap()
    };
    let fence = at(
        "ifself.product_membership&&self.bench.is_some()&&letOk(node)=\
         nv_stx_types::id::NodeId::from_bytes(*self.service.issuer.node.as_bytes()){\
         letfresh_ms=super::membership::self_fence_bound_ms(self.member_lease.1);\
         self.meta.authority().install_member_fence(node,fresh_ms);}",
    );
    let replay = at("let(scopes,upto)=super::bench_ack::replay_until_done(");
    let lease = at(
        "ifself.product_membership&&letSome(b)=self.bench.as_ref(){self.start_product_lease(b);}",
    );
    assert!(
        fence < replay && replay < lease,
        "fence, replay, lease in that order"
    );
    let start = at("fnstart_product_lease(");
    let body = &src[start..start + src[start + 3..].find("fn").unwrap()];
    assert!(!body.contains("start_window"), "{body}");
    assert!(
        body.contains("self.start_lease(bench,node.ok(),&[],"),
        "{body}"
    );
    assert!(body.contains("true,);}"), "required: {body}");
}
