//! S6.23 M9-1: the membership protocol in a product build (built in every `data-path` test build, the product's
//! included). A product node joins only the entry the ClusterMembership record already holds for it (`Join::create`
//! false: no record is ever built from nothing), and runs its writer lease and join on the `writer-lease` thread.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_cp_019_tikv_metadata::authority::{MemberActivity, ReleaseOutcome, release_allowed};
use nv_stx_cp_019_tikv_metadata::membership_audit::ReleaseAuditIds;
use nv_stx_errors::{NvStxError, err};
use nv_stx_metadata::records::cluster_membership::{
    ClusterMembership, Member, MemberState, check_release, released_record,
};
use nv_stx_metadata::records::member_lease::MemberLease;
use nv_stx_types::id::NodeId;

use super::member_clock::Boottime;
use super::membership::{
    DEFAULT_RELEASE_AFTER_MS, Join, MEMBERSHIP_PROTOCOL, MembershipPort, join_once,
    product_membership_on, product_membership_on_retrying,
};
use super::writer_lease::{LeaseCas, LeasePort, WriterLease, renew_and_join, spawn_renewals};

fn id(n: u8) -> NodeId {
    NodeId::from_bytes([n; 16]).unwrap()
}

/// A one-record map with a put counter (no CP-019 rules: the join's own refusals are what is tested). S6.23 (XO design
/// B) (c): with the members' lease rows and TiKV time (ms), it answers `activity` and commits a `release` under CP-019's
/// `release_apply` rule (a product keeps no window rows).
#[derive(Default)]
struct Map {
    record: Mutex<Option<(ClusterMembership, u64)>>,
    puts: AtomicU64,
    rows: Mutex<std::collections::BTreeMap<[u8; 16], MemberLease>>,
    now_ms: AtomicU64,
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
    // a lease row's revision is its renew_seq + 1 here (each write bumps it once)
    fn activity(&self, nodes: &[NodeId]) -> Result<(u64, Vec<MemberActivity>), NvStxError> {
        let rows = self.rows.lock().unwrap();
        let acts = nodes
            .iter()
            .map(|n| MemberActivity {
                lease: rows.get(n.as_bytes()).map(|r| (r.clone(), r.renew_seq + 1)),
                windows: Vec::new(),
            })
            .collect();
        Ok((self.now_ms.load(Ordering::SeqCst), acts))
    }
    fn release(
        &self,
        writer: NodeId,
        victim: NodeId,
        expected: u64,
        seen: &MemberActivity,
        _ids: &ReleaseAuditIds,
    ) -> Result<ReleaseOutcome, NvStxError> {
        let now = self.activity(&[victim])?.1.remove(0);
        let mut rec = self.record.lock().unwrap();
        let (old, rev) = rec.clone().expect("a record");
        if rev != expected || now.revisions() != seen.revisions() {
            return Ok(ReleaseOutcome::Changed);
        }
        if !release_allowed(old.created_on_empty, now.lease.is_some(), false) {
            return Ok(ReleaseOutcome::NotAllowed);
        }
        let fenced_at = now.lease.as_ref().map_or(0, |(r, _)| r.generation);
        let Some(new) = released_record(&old, victim.as_bytes(), fenced_at) else {
            return Ok(ReleaseOutcome::Changed);
        };
        check_release(&old, &new, writer.as_bytes(), victim.as_bytes())
            .map_err(NvStxError::from)?;
        *rec = Some((new.clone(), rev + 1));
        if let Some(r) = self.rows.lock().unwrap().get_mut(victim.as_bytes()) {
            r.fenced_at_generation = r.generation;
            r.renew_seq += 1;
        }
        Ok(ReleaseOutcome::Released {
            cluster_epoch: new.cluster_epoch,
            pending_buckets: 0,
            audit_seq: 1,
        })
    }
}

fn declared(n: u8) -> Member {
    Member {
        node: vec![n; 16],
        state: MemberState::DeclaredApi as i32,
        instance_generation: 0,
        protocol: 0,
        windowless_acks: false,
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
        windowless: None,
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
/// held again. The start-time read (SKEW-STALE-READ, nv-stx5's P3 slice 1, contract changed from S6.23 M9-1's "only
/// when declared"): membership is on for a record naming this node, no record, a record naming another node only, a
/// failed read and a read slower than its bound (the node seeds or adds itself, or joins when it can); DENY: a record
/// naming this node Removed leaves it off.
#[test]
fn s623_m9_1_skew_product_membership_is_on_unless_removed() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let me = id(0x4C);
    let bound = Duration::from_millis(200);
    let named = record(vec![declared(0x4C)]);
    let ok = |r: Option<(ClusterMembership, u64)>| async move { Ok::<_, NvStxError>(r) };
    assert!(rt.block_on(product_membership_on(
        ok(Some((named.clone(), 2))),
        me,
        bound
    )));
    assert!(rt.block_on(product_membership_on(ok(None), me, bound)));
    assert!(rt.block_on(product_membership_on(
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
            rt.block_on(product_membership_on(
                ok(Some((record(vec![m]), 3))),
                me,
                bound
            )),
            on,
            "{state:?}"
        );
    }
    assert!(rt.block_on(product_membership_on(
        async { Err(NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build()) },
        me,
        bound
    )));
    assert!(rt.block_on(product_membership_on(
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
    let on = rt.block_on(product_membership_on_retrying(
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
    assert!(!rt.block_on(product_membership_on_retrying(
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
    let replay = at("let(scopes,upto,reconcile)=super::bench_ack::replay_until_done(");
    let lease = at(
        "ifself.product_membership&&letSome(b)=self.bench.as_ref(){self.start_product_lease(b);}",
    );
    assert!(
        fence < replay && replay < lease,
        "fence, replay, lease in that order"
    );
    // S6.23 (XO design B): the second pass runs after the lease start and ends before the write gate opens
    // (`replay_write_gate` refuses every local write until `replayed`), so no local writer races a held publication
    let second = at(
        "ifreconcile.pending_final&&self.left_unpublished.counts().late_published>0{\
         self.second_pass(&drives,&pools,upto,reconcile);}\
         ifletSome(b)=self.bench.as_ref(){b.mark_replayed();}\
         self.replayed.store(true,std::sync::atomic::Ordering::Release);",
    );
    assert!(lease < second, "the second pass after the lease start");
    let start = at("fnstart_product_lease(");
    let body = &src[start..start + src[start + 3..].find("fn").unwrap()];
    assert!(!body.contains("start_window"), "{body}");
    assert!(
        body.contains("self.start_lease(bench,node.ok(),&[],"),
        "{body}"
    );
    assert!(body.contains("true,);}"), "required: {body}");
}

/// S6.23 (XO design B) (c): a node's lease row in [`Map`]: acquire and renew write it (each its next revision) until
/// a release fences it at its generation; then only `rejoin` writes it again, at the next generation, recording its
/// FINAL's counts.
#[cfg(feature = "bed-config-source")]
struct RowOf<'a>(&'a Map, Mutex<Vec<super::bench_replay::FinalCounts>>);

#[cfg(feature = "bed-config-source")]
impl LeasePort for RowOf<'_> {
    fn acquire(
        &self,
        node: NodeId,
        inst: [u8; 16],
        ttl: u32,
        renew: u32,
    ) -> Result<LeaseCas, NvStxError> {
        let mut rows = self.0.rows.lock().unwrap();
        let r = rows.entry(*node.as_bytes()).or_insert_with(|| MemberLease {
            node: node.as_bytes().to_vec(),
            instance: inst.to_vec(),
            generation: 1,
            renew_seq: 0,
            ttl_ms: ttl,
            renew_ms: renew,
            fenced_at_generation: 0,
        });
        if r.fenced_at_generation == r.generation {
            return Ok(LeaseCas::Fenced);
        }
        Ok(LeaseCas::Written {
            generation: r.generation,
            revision: r.renew_seq + 1,
            took_over: false,
        })
    }
    fn renew(
        &self,
        node: NodeId,
        _: [u8; 16],
        generation: u64,
        _: Option<u64>,
    ) -> Result<LeaseCas, NvStxError> {
        let mut rows = self.0.rows.lock().unwrap();
        let r = rows.get_mut(node.as_bytes()).unwrap();
        if r.generation != generation || r.fenced_at_generation == generation {
            return Ok(LeaseCas::Fenced);
        }
        r.renew_seq += 1;
        Ok(LeaseCas::Written {
            generation,
            revision: r.renew_seq + 1,
            took_over: false,
        })
    }
    fn rejoin(
        &self,
        node: NodeId,
        _: [u8; 16],
        _: u32,
        _: u32,
        counts: super::bench_replay::FinalCounts,
    ) -> Result<LeaseCas, NvStxError> {
        let mut rows = self.0.rows.lock().unwrap();
        let r = rows.get_mut(node.as_bytes()).unwrap();
        assert_eq!(
            r.fenced_at_generation, r.generation,
            "a rejoin over a released row only"
        );
        self.1.lock().unwrap().push(counts);
        r.generation += 1;
        r.fenced_at_generation = 0;
        r.renew_seq += 1;
        Ok(LeaseCas::Written {
            generation: r.generation,
            revision: r.renew_seq + 1,
            took_over: true,
        })
    }
}

/// S6.23 (XO design B) (c), the XO's product case (M9): a single-holder catalog (A) whose ClusterMembership record also
/// declares a second member, B. FIRST (the precondition): A still acks one-sync with B declared (one holder: no
/// fallback; A's declared, joined lease is held and its PUT is admitted one-sync). A is killed; B's renewals observe A's
/// lease row unchanged for T on TiKV time and B's `release_pass` releases A (A's entry Fenced at its generation, its row
/// fenced: A's old process never acks again). A returns with its disk: its fenced first pass holds every answered PUT
/// (`restart_cluster::released_node_returns`), its new process rejoins with exactly one FINAL carrying the first
/// pass's counts (late_published 3, superseded 0, dropped 0) at a new generation, its entry Joining again, and the second
/// pass publishes every ack: each reads back with its own bytes.
#[cfg(feature = "bed-config-source")]
#[test]
fn s623_ra_c_a_released_single_holder_product_node_returns_and_keeps_every_ack() {
    use super::bench_ack::{OneSyncFallback, object_meta_gate};
    use super::writer_lease::Renewal;
    let (a, b) = (id(0x4C), id(0x4D));
    let bucket = nv_stx_types::id::BucketId::from_bytes([0x14; 16]).unwrap();
    // the precondition: one holder, so no fallback, whatever the membership record declares
    assert!(
        OneSyncFallback::of_holders(true, 1, "the signed catalog", false)
            .process
            .is_none()
    );
    let map = Arc::new(Map::default());
    *map.record.lock().unwrap() = Some((record(vec![declared(0x4C), declared(0x4D)]), 4));
    let row = RowOf(&map, Mutex::default());
    let lease = |n: NodeId, inst: u8| {
        Arc::new(WriterLease::new(true, n, [inst; 16], 20_000, 5_000).require_join())
    };
    // A acks one-sync with B declared
    let ack = object_meta_gate(None, true).expect("one-sync");
    let a1 = lease(a, 1);
    ack.set_lease(Arc::clone(&a1));
    assert_eq!(
        renew_and_join(&a1, &row, Some(&product_join(&map))),
        Renewal::Renewed
    );
    assert!(a1.held_for_ack());
    assert!(
        ack.admit(bucket, b"k1").is_some(),
        "A acks one-sync with B declared"
    );
    // A is killed; B joins and observes A's row unchanged for T, then releases it
    let b1 = lease(b, 2);
    let rows_b = Rows::default();
    let after = DEFAULT_RELEASE_AFTER_MS;
    for now in [0, 1, after + 1] {
        map.now_ms.store(now, Ordering::SeqCst);
        assert_eq!(
            renew_and_join(&b1, &rows_b, Some(&product_join(&map))),
            Renewal::Renewed
        );
        if now <= 1 {
            assert_eq!(b1.releases().0, 0, "DENY: not released before T");
        }
    }
    assert_eq!(b1.releases().0, 1, "B released A");
    let (r, _) = map.record.lock().unwrap().clone().unwrap();
    let a_entry = r.member(a.as_bytes()).unwrap().clone();
    assert_eq!(
        (a_entry.member_state(), a_entry.fenced_at_generation),
        (MemberState::Fenced, 1)
    );
    assert_eq!(
        renew_and_join(&a1, &row, Some(&product_join(&map))),
        Renewal::Fenced
    );
    assert!(!a1.held_for_ack(), "A's old process never acks again");
    // A returns: first pass, the rejoin with its counts, the second pass
    let a2 = lease(a, 3);
    let ran = super::bench_replay_tests::restart_cluster::released_node_returns(|counts| {
        a2.allow_rejoin(counts);
        assert_eq!(a2.acquired(), None, "the second pass waits for the rejoin");
        assert_eq!(
            renew_and_join(&a2, &row, Some(&product_join(&map))),
            Renewal::Renewed
        );
        a2.acquired() == Some(true)
    });
    assert!(ran, "the rejoin committed and the second pass ran");
    assert_eq!(
        *row.1.lock().unwrap(),
        vec![super::bench_replay::FinalCounts {
            late_published: 3,
            ..Default::default()
        }],
        "exactly one FINAL, with the first pass's counts"
    );
    let (r, _) = map.record.lock().unwrap().clone().unwrap();
    let a_entry = r.member(a.as_bytes()).unwrap().clone();
    assert_eq!(
        (a_entry.member_state(), a_entry.instance_generation),
        (MemberState::Joining, 2)
    );
    assert!(a2.joined());
}

/// SKEW-STALE-READ (MAJOR, XO 18 Nov 2026; red first). X starts alone and answers PUTs one-sync, with no window
/// (a product start keeps none). Y then joins the same ClusterMembership record and serves META reads behind the lb.
/// DENY 1: X's next pass sees Y, and X answers no further PUT one-sync. DENY 2: Y serves no read of a bucket while X
/// holds an answered, unpublished PUT of it (retryable refusal; never a stale 404 or an older version). ALLOW: once X
/// has published, its pass says so, and Y's next pass reads that, Y serves. ALLOW (no single-node regression): before Y
/// joins, X alone keeps one-sync.
#[test]
fn skew_a_lone_one_sync_node_demotes_on_a_join_and_the_joiner_serves_only_after() {
    use super::bench_ack::BenchAck;
    use nv_stx_cp_019_tikv_metadata::lb_adapter::method as m;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_time()
        .build()
        .unwrap();
    let (x, y) = (id(0x51), id(0x52));
    let map = Arc::new(Map::default());
    *map.record.lock().unwrap() = Some((record(vec![declared(0x51), declared(0x52)]), 4));
    let node = |me: NodeId, inst: u8| {
        let ack = Arc::new(BenchAck::default());
        let lease = Arc::new(WriterLease::new(true, me, [inst; 16], 20_000, 5_000).require_join());
        ack.set_lease(Arc::clone(&lease));
        let a = Arc::clone(&ack);
        // a product start's windowless gate and settled check (as `serve.rs` sets them), and its seeding join
        let weak = Arc::downgrade(&ack);
        let w = Arc::new(super::membership::Windowless {
            gate: super::membership::PeerGate::unread(),
            flaggable: true,
            settled: Arc::new(move || {
                weak.upgrade()
                    .is_some_and(|a| a.pending_all() == 0 && !a.replay_pending())
            }),
            demote: super::bench_ack::demote_hook(&ack),
        });
        ack.set_windowless(Arc::clone(&w));
        let join = Join {
            pending: Some(Arc::new(move || a.pending_all())),
            windowless: Some(w),
            create: true,
            ..product_join(&map)
        };
        (ack, lease, join, Rows::default())
    };
    let (b, key) = (
        nv_stx_types::id::BucketId::from_bytes([0x42; 16]).unwrap(),
        b"no/such/key".as_slice(),
    );
    let body = resolve_read(b, key);
    let barrier = |ack: &Arc<BenchAck>| {
        rt.block_on(ack.meta_barrier(m::RESOLVE_READ, &body, Duration::from_millis(50)))
    };
    // X joins alone and answers a PUT one-sync (ALLOW: the lone node's one-sync is kept)
    let (xa, xl, xj, xr) = node(x, 7);
    let _ = renew_and_join(&xl, &xr, Some(&xj));
    assert!(xl.held_for_ack(), "X holds its lease");
    let t = xa.admit(b, key).expect("X alone answers one-sync");
    // Y joins
    let (ya, yl, yj, yr) = node(y, 8);
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    assert!(yl.joined(), "Y joined");
    // X's next pass reads the record that names Y Joining
    let _ = renew_and_join(&xl, &xr, Some(&xj));
    // DENY 1: no further one-sync answer on X
    assert!(
        xa.admit(b, b"another/key").is_none(),
        "X still answers one-sync after Y joined"
    );
    // DENY 2: Y refuses the read while X's answered PUT is unpublished
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    assert!(
        !barrier(&ya),
        "Y served a read past X's answered, unpublished PUT (stale read)"
    );
    // ALLOW: X publishes; its pass records that; Y's pass reads it; Y serves
    xa.finish(&t);
    let _ = renew_and_join(&xl, &xr, Some(&xj));
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    assert!(barrier(&ya), "Y still refuses after X published");
}

/// S6.24 slice 2 (SEAM-05 owner, V2 (2)), over the real membership pass (`renew_and_join` -> the windowless pass and
/// the demotion hook, wired as `serve.rs` wires it). X starts as its catalog's single holder and lifts a bucket
/// changed to Enabled at run time. PRESERVE: X's own passes while alone keep
/// the lift. DENY: once Y joins the record, X's next pass puts the lifted bucket back on two-sync (listed again, not
/// only refused by the lease), and no later change lifts until the next start.
#[test]
fn s624_slice2_a_join_puts_a_bucket_lifted_at_run_time_back_on_two_sync() {
    use super::bench_ack::{BenchAck, OneSyncFallback, versioning_drain};
    use nv_stx_metadata::records::policy_state::Versioning;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let (x, y) = (id(0x51), id(0x52));
    let map = Arc::new(Map::default());
    *map.record.lock().unwrap() = Some((record(vec![declared(0x51), declared(0x52)]), 4));
    let node = |me: NodeId, inst: u8| {
        let ack = Arc::new(BenchAck::default());
        let lease = Arc::new(WriterLease::new(true, me, [inst; 16], 20_000, 5_000).require_join());
        ack.set_lease(Arc::clone(&lease));
        let a = Arc::clone(&ack);
        let weak = Arc::downgrade(&ack);
        let w = Arc::new(super::membership::Windowless {
            gate: super::membership::PeerGate::unread(),
            flaggable: true,
            settled: Arc::new(move || {
                weak.upgrade()
                    .is_some_and(|a| a.pending_all() == 0 && !a.replay_pending())
            }),
            demote: super::bench_ack::demote_hook(&ack),
        });
        ack.set_windowless(Arc::clone(&w));
        let join = Join {
            pending: Some(Arc::new(move || a.pending_all())),
            windowless: Some(w),
            create: true,
            ..product_join(&map)
        };
        (ack, lease, join, Rows::default())
    };
    let b = nv_stx_types::id::BucketId::from_bytes([0x43; 16]).unwrap();
    let soon = || nv_stx_errors::Deadline::after(Instant::now(), Duration::from_millis(200));
    let change = |ack: &Arc<BenchAck>| {
        rt.block_on(versioning_drain(Some(ack), true, b, soon()))
            .unwrap()
            .expect("a change to hold")
    };
    // X: a single-holder start (its catalog's fallback), joined alone
    let (xa, xl, xj, xr) = node(x, 7);
    OneSyncFallback::default().apply(&xa);
    let _ = renew_and_join(&xl, &xr, Some(&xj));
    assert!(xl.held_for_ack(), "X holds its lease");
    // the bucket changed to Enabled at run time, its commit known: lifted
    assert!(change(&xa).lift(Versioning::Enabled), "X alone: lifted");
    assert!(!xa.two_sync_listed(b));
    let t = xa
        .admit(b, b"k")
        .expect("X alone answers the lifted bucket one-sync");
    xa.finish(&t);
    // PRESERVE: X's pass while alone keeps the lift
    let _ = renew_and_join(&xl, &xr, Some(&xj));
    assert!(!xa.two_sync_listed(b), "a lone pass demoted");
    // Y joins; X's next pass reads the record that names Y
    let (_ya, yl, yj, yr) = node(y, 8);
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    assert!(yl.joined(), "Y joined");
    let _ = renew_and_join(&xl, &xr, Some(&xj));
    // DENY: the lifted bucket is listed two-sync again, and no later change lifts
    assert!(xa.two_sync_listed(b), "still lifted after Y joined");
    assert!(xa.admit(b, b"k").is_none());
    assert!(
        !change(&xa).lift(Versioning::Enabled),
        "a lift after the membership grew"
    );
}

/// A valid ResolveRead body for `key` of `bucket` (the context `meta_host::tests`' shape; only the bucket and key
/// matter to the read barrier).
fn resolve_read(bucket: nv_stx_types::id::BucketId, key: &[u8]) -> Vec<u8> {
    use core::num::NonZeroU64;
    use nv_stx_metadata::lb_adapter::{LbVerifiedContext, ResolveRead, wire};
    use nv_stx_types::generation::{CredentialGeneration, EndpointGeneration, PolicyGeneration};
    use nv_stx_types::id::{CredentialId, EndpointId, NamespaceId, PrincipalId, TenantId};
    use nv_stx_types::version::PublicVersionSelector;
    use nv_stx_types::{CredentialRef, NamespaceScope, PolicyGuardKey, PolicyGuardSet};
    let ctx = LbVerifiedContext {
        endpoint: EndpointId::from_bytes([0x45; 16]).unwrap(),
        endpoint_generation: EndpointGeneration::new(7).unwrap(),
        scope: NamespaceScope {
            tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
        },
        principal: PrincipalId::from_bytes([0x0F; 16]).unwrap(),
        credential: CredentialRef {
            id: CredentialId::from_bytes([0x43; 16]).unwrap(),
            generation: CredentialGeneration::new(3).unwrap(),
        },
        policy_generation: PolicyGeneration::new(4).unwrap(),
        guards: PolicyGuardSet::new(vec![(
            PolicyGuardKey::NsPolicy { stripe: 3 },
            NonZeroU64::new(4).unwrap(),
        )])
        .unwrap(),
    };
    wire::encode_resolve_read(&ResolveRead {
        ctx,
        bucket,
        key: key.to_vec(),
        version: PublicVersionSelector::Current,
        range: None,
        window_pages: 1,
        lineage_aware: true,
        expected_selection: None,
    })
    .unwrap()
}

/// A product node's `BenchAck` with its windowless gate (as `serve.rs` sets them): `one_sync` false is the reader-only
/// form (`bench_ack::product_reader_only`, the flag never set).
fn product_node(
    map: &Arc<Map>,
    me: NodeId,
    inst: u8,
    one_sync: bool,
) -> (Arc<super::bench_ack::BenchAck>, Arc<WriterLease>, Join) {
    use super::bench_ack::{BenchAck, product_reader_only};
    let ack = if one_sync {
        Arc::new(BenchAck::default())
    } else {
        product_reader_only(None).unwrap()
    };
    let lease = Arc::new(WriterLease::new(true, me, [inst; 16], 20_000, 5_000).require_join());
    ack.set_lease(Arc::clone(&lease));
    let weak = Arc::downgrade(&ack);
    let w = Arc::new(super::membership::Windowless {
        gate: super::membership::PeerGate::unread(),
        flaggable: one_sync,
        settled: Arc::new(move || {
            weak.upgrade()
                .is_some_and(|a| a.pending_all() == 0 && !a.replay_pending())
        }),
        demote: super::bench_ack::demote_hook(&ack),
    });
    ack.set_windowless(Arc::clone(&w));
    let a = Arc::clone(&ack);
    let join = Join {
        pending: Some(Arc::new(move || a.pending_all())),
        windowless: Some(w),
        create: true,
        ..product_join(map)
    };
    (ack, lease, join)
}

/// SKEW-STALE-READ pilot review HIGH-1: the Dispatch-side barriers honour the gate. DENY: while the gate is not Clear,
/// `read_barrier` (a holder-hinted GET, a DELETE, a Complete) and `cross_node_barrier` (a DeleteBucket, a conditional
/// PUT, a lock change) refuse. ALLOW: once Clear, both pass.
#[test]
fn skew_the_dispatch_barriers_refuse_until_the_gate_is_clear() {
    use super::bench_ack::{cross_node_barrier, read_barrier};
    use super::membership::GateState;
    use nv_stx_rpc::proto::exec as px;
    let map = Arc::new(Map::default());
    let (ack, _, join) = product_node(&map, id(0x52), 8, true);
    let scope = nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x22; 16]).unwrap(),
    };
    let b = nv_stx_types::id::BucketId::from_bytes([0x42; 16]).unwrap();
    let get = px::target_identity::Kind::Read(px::ReadTarget {
        key: b"k".to_vec(),
        ..Default::default()
    });
    let gate = &join.windowless.as_ref().unwrap().gate;
    for state in [GateState::Unread, GateState::Blocked] {
        gate.set(state, &[]);
        assert!(
            !read_barrier(&ack, Some(&get), Some(b), &scope),
            "{state:?}: read"
        );
        assert!(
            !cross_node_barrier(&ack, &scope, b),
            "{state:?}: cross-node"
        );
    }
    gate.set(GateState::Clear, &[]);
    assert!(read_barrier(&ack, Some(&get), Some(b), &scope));
    assert!(cross_node_barrier(&ack, &scope, b));
}

/// SKEW-STALE-READ pilot review HIGH-2: a product node with one-sync off (reader-only `BenchAck`) still joins. X joins
/// alone, windowless, and answers one-sync; one-sync-off Y self-adds with its flag never set. ALLOW/DENY: X's next pass
/// sees Y and goes one-sync off; Y's barrier refuses while X's answered PUT is unpublished, and passes once X has
/// published and cleared its flag.
#[test]
fn skew_a_one_sync_off_product_node_joins_and_gates_until_the_lone_node_clears() {
    use super::bench_ack::cross_node_barrier;
    let map = Arc::new(Map::default());
    let (x, y) = (id(0x51), id(0x52));
    let (xa, xl, xj) = product_node(&map, x, 7, true);
    let (ya, yl, yj) = product_node(&map, y, 8, false);
    let (xr, yr) = (Rows::default(), Rows::default());
    let scope = nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x22; 16]).unwrap(),
    };
    let b = nv_stx_types::id::BucketId::from_bytes([0x42; 16]).unwrap();
    // X seeds alone (no record) and answers one-sync
    let _ = renew_and_join(&xl, &xr, Some(&xj));
    let t = xa.admit(b, b"k").expect("X alone answers one-sync");
    // Y (one-sync off) adds itself, flag never set, and never places
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    let rec = map.record.lock().unwrap().clone().unwrap().0;
    assert!(rec.member(x.as_bytes()).unwrap().windowless_acks);
    let ym = rec.member(y.as_bytes()).expect("Y self-added");
    assert!(
        !ym.windowless_acks,
        "a one-sync-off node declared windowless acks"
    );
    assert!(ya.admit(b, b"y").is_none(), "reader-only places nothing");
    // X sees Y: one-sync off
    let _ = renew_and_join(&xl, &xr, Some(&xj));
    assert!(xl.one_sync_off());
    assert!(xa.admit(b, b"k2").is_none());
    // Y's barrier refuses while X's ack is unpublished
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    assert!(
        !cross_node_barrier(&ya, &scope, b),
        "Y read past X's unpublished ack"
    );
    // X publishes and clears; Y passes
    xa.finish(&t);
    let _ = renew_and_join(&xl, &xr, Some(&xj));
    assert!(
        !map.record
            .lock()
            .unwrap()
            .clone()
            .unwrap()
            .0
            .member(x.as_bytes())
            .unwrap()
            .windowless_acks
    );
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    assert!(cross_node_barrier(&ya, &scope, b));
}
