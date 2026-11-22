//! S6.23 M9-1: the membership protocol in a product build (built in every `data-path` test build, the product's
//! included). A product node joins only the entry the ClusterMembership record already holds for it (`Join::create`
//! false: no record is ever built from nothing), and runs its writer lease and join on the `writer-lease` thread.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_cp_019_tikv_metadata::authority::membership_unblock::{
    ListExpiryOutcome, ListExpiryStep, list_expiry_step,
};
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
    DEFAULT_RELEASE_AFTER_MS, FLOOR_TARGET, Join, MEMBERSHIP_PROTOCOL, MembershipPort, join_once,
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
pub(super) struct Map {
    pub(super) record: Mutex<Option<(ClusterMembership, u64)>>,
    puts: AtomicU64,
    rows: Mutex<std::collections::BTreeMap<[u8; 16], MemberLease>>,
    now_ms: AtomicU64,
    /// q162 C2: `add_pending_bucket` calls, and an injected fault for them.
    adds: AtomicU64,
    add_fault: Mutex<Option<AddFault>>,
    /// q162 C2: a put over another revision answers `MD_CONFLICT` (CP-019's CAS) instead of failing the harness.
    cas: AtomicBool,
    /// q163 = B: the LIST_EXPIRED records committed, in seq order.
    expiries: Mutex<Vec<Expiry>>,
    /// q163 = B: the next committed expiry answers an error (a crash after the commit: an unknown outcome).
    expire_unknown: AtomicBool,
}

/// q163 = B: one LIST_EXPIRED record [`Map::expire_fenced_list`] committed: the victim, its buckets, `pending_all`.
type Expiry = (NodeId, Vec<[u8; 16]>, bool);

/// q162 C2: how [`Map::add_pending_bucket`] fails.
#[derive(Clone, Copy, Debug)]
enum AddFault {
    /// Refused, nothing written (a store error).
    Fail,
    /// Committed, then answered an error (an unknown outcome).
    Unknown,
    /// Always `Changed` (a CAS lost every time).
    Changed,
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
        if self.cas.load(Ordering::SeqCst) && r.as_ref().map(|(_, rev)| *rev) != expected {
            return Err(NvStxError::builder(nv_stx_errors::md::MD_CONFLICT).build());
        }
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
        if !release_allowed(
            old.created_on_empty,
            now.lease.is_some(),
            false,
            nv_stx_cp_019_tikv_metadata::authority::windowless_unlisted(&old, victim.as_bytes()),
        ) {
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

    // q163 = B: CP-019's `expire_fenced_list` rule over the in-memory record (the activity compare, then
    // `list_expiry_step`); the list cleared and its one record committed together
    fn expire_fenced_list(
        &self,
        writer: NodeId,
        victim: NodeId,
        expected: u64,
        seen: &MemberActivity,
        _ids: &ReleaseAuditIds,
    ) -> Result<ListExpiryOutcome, NvStxError> {
        let now = self.activity(&[victim])?.1.remove(0);
        if now.revisions() != seen.revisions() {
            return Ok(ListExpiryOutcome::Changed);
        }
        let mut rec = self.record.lock().unwrap();
        let step = list_expiry_step(
            rec.as_ref().map(|(r, rev)| (r, *rev)),
            writer.as_bytes(),
            victim.as_bytes(),
            expected,
        )?;
        let (record, buckets, all) = match step {
            ListExpiryStep::Changed => return Ok(ListExpiryOutcome::Changed),
            ListExpiryStep::NotAllowed => return Ok(ListExpiryOutcome::NotAllowed),
            ListExpiryStep::Expire {
                record,
                buckets,
                all,
            } => (record, buckets, all),
        };
        let cluster_epoch = record.cluster_epoch;
        *rec = Some((record, expected + 1));
        let mut audit = self.expiries.lock().unwrap();
        audit.push((victim, buckets.clone(), all));
        if self.expire_unknown.swap(false, Ordering::SeqCst) {
            return Err(NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build());
        }
        Ok(ListExpiryOutcome::Expired {
            buckets,
            all,
            cluster_epoch,
            audit_seq: u64::try_from(audit.len()).unwrap(),
        })
    }

    // q162 C1: CP-019's `add_pending_bucket` rule over the in-memory record
    fn add_pending_bucket(
        &self,
        writer: NodeId,
        bucket: nv_stx_types::id::BucketId,
        expected: u64,
    ) -> Result<nv_stx_cp_019_tikv_metadata::authority::PendingAddOutcome, NvStxError> {
        self.adds.fetch_add(1, Ordering::SeqCst);
        let fault = *self.add_fault.lock().unwrap();
        match fault {
            Some(AddFault::Fail) => {
                return Err(
                    NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build(),
                );
            }
            Some(AddFault::Changed) => {
                return Ok(nv_stx_cp_019_tikv_metadata::authority::PendingAddOutcome::Changed);
            }
            Some(AddFault::Unknown) | None => {}
        }
        let mut rec = self.record.lock().unwrap();
        let (out, new) = nv_stx_cp_019_tikv_metadata::authority::pending_bucket_step(
            rec.as_ref().map(|(r, rev)| (r, *rev)),
            writer.as_bytes(),
            bucket.as_bytes(),
            expected,
        )?;
        if let Some(new) = new {
            *rec = Some((new, expected + 1));
        }
        if matches!(fault, Some(AddFault::Unknown)) {
            return Err(NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build());
        }
        Ok(out)
    }
}

fn declared(n: u8) -> Member {
    Member {
        node: vec![n; 16],
        state: MemberState::DeclaredApi as i32,
        instance_generation: 0,
        protocol: 0,
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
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
        unblock_after: Duration::from_millis(super::membership::DEFAULT_UNBLOCK_AFTER_MS),
        pending: None,
        windowless: None,
        demote: None,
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
pub(super) struct Rows {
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
        "ifself.product_membership&&letSome(b)=self.bench.as_ref(){self.start_product_lease(b,product_release_list(product_window.as_ref()));}",
    );
    assert!(
        fence < replay && replay < lease,
        "fence, replay, lease in that order"
    );
    // S6.23 (XO design B): the second pass runs after the lease start and ends before the write gate opens
    // (`replay_write_gate` refuses every local write until `replayed`), so no local writer races a held publication.
    // S6.23 MAJOR-B (XO): past the rejoin wait's cap the gate opens with the second pass still pending, and every held
    // key stays closed to local writes (`held_keys::held_write_gate`, right after `replay_write_gate` in the dispatch)
    // until its carrier resolves in the background pass, spawned only after `replayed` is set
    let second = at("letmutheld_pass=None;\
         ifreconcile.pending_final&&self.left_unpublished.counts().late_published>0{\
         held_pass=Some(self.second_pass(&drives,&pools,upto,reconcile.clone()));}\
         ifletSome(b)=self.bench.as_ref(){b.mark_replayed();}\
         self.replayed.store(true,std::sync::atomic::Ordering::Release);");
    assert!(lease < second, "the second pass after the lease start");
    let background = at(
        "ifheld_pass==Some(SecondPass::Background){self.spawn_held(&drives,&pools,upto,reconcile.clone());}",
    );
    assert!(
        second < background,
        "the background pass only after the gate opened"
    );
    let gate = at("super::bench_ack::replay_write_gate(");
    let held_gate = at("super::held_keys::held_write_gate(&b.held,target)");
    assert!(
        gate < held_gate && held_gate - gate < 600,
        "the per-key gate right after the replay gate"
    );
    let start = at("fnstart_product_lease(");
    let body = &src[start..start + src[start + 3..].find("fn").unwrap()];
    assert!(!body.contains("start_window"), "{body}");
    assert!(
        body.contains("self.start_lease(bench,node.ok(),&[],release,"),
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
            settled: Arc::new(move || weak.upgrade().is_some_and(|a| a.windowless_settled())),
            list: super::membership::PendingList::default(),
        });
        // q162 C2: the listing port, as `start_lease` sets it
        w.list.set_port(Arc::clone(&map) as Arc<dyn MembershipPort>);
        ack.set_windowless(Arc::clone(&w));
        let join = Join {
            pending: Some(Arc::new(move || a.pending_all())),
            windowless: Some(w),
            demote: Some(super::bench_ack::demote_hook(&ack)),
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
/// the demotion hook, wired as `exec::serve`'s `start_lease` wires it: `Join::demote`, the one source). X starts as
/// its catalog's single holder and lifts a bucket changed to Enabled at run time. PRESERVE: X's own passes while alone
/// keep the lift and never call the demotion. DENY: once Y joins the record, X's next pass puts the lifted bucket back
/// on two-sync (listed again, not only refused by the lease) with one WARN, and no later change lifts until the next
/// start. EXACTLY ONCE: each pass calls the demotion once (no second path), and later passes move nothing and log
/// nothing.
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
            list: super::membership::PendingList::default(),
        });
        // q162 C2: the listing port, as `start_lease` sets it
        w.list.set_port(Arc::clone(&map) as Arc<dyn MembershipPort>);
        ack.set_windowless(Arc::clone(&w));
        let join = Join {
            pending: Some(Arc::new(move || a.pending_all())),
            windowless: Some(w),
            demote: Some(super::bench_ack::demote_hook(&ack)),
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
    // X: a single-holder start (its catalog's fallback), joined alone; its demotion hook counted
    let (xa, xl, xj, xr) = node(x, 7);
    let calls = Arc::new(AtomicU64::new(0));
    let hook = xj.demote.clone().expect("the start's demotion hook");
    let c = Arc::clone(&calls);
    let xj = Join {
        demote: Some(Arc::new(move |why: &str| {
            c.fetch_add(1, Ordering::SeqCst);
            hook(why);
        })),
        ..xj
    };
    let warns = |text: &str| {
        text.lines()
            .filter(|l| {
                l.starts_with("WARN ")
                    && l.contains("S6.24: the Enabled buckets whose PUTs kept one-sync")
            })
            .count()
    };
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
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "a lone pass called the demotion"
    );
    // Y joins; X's next pass reads the record that names Y
    let (_ya, yl, yj, yr) = node(y, 8);
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    assert!(yl.joined(), "Y joined");
    let ((), text) = super::tests::captured(|| {
        let _ = renew_and_join(&xl, &xr, Some(&xj));
    });
    // DENY: the lifted bucket is listed two-sync again, once, and no later change lifts
    assert!(xa.two_sync_listed(b), "still lifted after Y joined");
    assert!(xa.admit(b, b"k").is_none());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "one demotion call per pass"
    );
    assert_eq!(warns(&text), 1, "one demotion WARN: {text}");
    // EXACTLY ONCE: later passes call the hook once each and move or log nothing
    let ((), text) = super::tests::captured(|| {
        let _ = renew_and_join(&xl, &xr, Some(&xj));
        let _ = renew_and_join(&xl, &xr, Some(&xj));
    });
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "one demotion call per pass"
    );
    assert_eq!(warns(&text), 0, "a pass re-demoted: {text}");
    assert!(xa.two_sync_listed(b));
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
pub(super) fn product_node(
    map: &Arc<Map>,
    me: NodeId,
    inst: u8,
    one_sync: bool,
) -> (Arc<super::bench_ack::BenchAck>, Arc<WriterLease>, Join) {
    let lease = Arc::new(WriterLease::new(true, me, [inst; 16], 20_000, 5_000).require_join());
    product_node_on(map, lease, one_sync)
}

/// [`product_node`] over a given (required, join-requiring) `lease`.
fn product_node_on(
    map: &Arc<Map>,
    lease: Arc<WriterLease>,
    one_sync: bool,
) -> (Arc<super::bench_ack::BenchAck>, Arc<WriterLease>, Join) {
    use super::bench_ack::{BenchAck, product_reader_only};
    let ack = if one_sync {
        Arc::new(BenchAck::default())
    } else {
        product_reader_only(None).unwrap()
    };
    ack.set_lease(Arc::clone(&lease));
    let weak = Arc::downgrade(&ack);
    let w = Arc::new(super::membership::Windowless {
        gate: super::membership::PeerGate::unread(),
        flaggable: one_sync,
        settled: Arc::new(move || weak.upgrade().is_some_and(|a| a.windowless_settled())),
        list: super::membership::PendingList::default(),
    });
    // q162 C2: the listing port, as `start_lease` sets it
    w.list.set_port(Arc::clone(map) as Arc<dyn MembershipPort>);
    ack.set_windowless(Arc::clone(&w));
    let a = Arc::clone(&ack);
    let join = Join {
        pending: Some(Arc::new(move || a.pending_all())),
        windowless: Some(w),
        demote: Some(super::bench_ack::demote_hook(&ack)),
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

/// q150 P3-2: a product lease row at a fixed `generation` (a restarted process is answered a new one), its renewals
/// failing while `fail` is set and fenced once `fence` is.
#[derive(Default)]
struct GenRows {
    generation: u64,
    fail: AtomicBool,
    fence: AtomicBool,
    renewals: AtomicU64,
}

impl GenRows {
    fn at(generation: u64) -> Self {
        Self {
            generation,
            ..Self::default()
        }
    }
}

impl LeasePort for GenRows {
    fn acquire(&self, _: NodeId, _: [u8; 16], _: u32, _: u32) -> Result<LeaseCas, NvStxError> {
        if self.fence.load(Ordering::Acquire) {
            return Ok(LeaseCas::Fenced);
        }
        Ok(LeaseCas::Written {
            generation: self.generation,
            revision: 1,
            took_over: false,
        })
    }
    fn renew(
        &self,
        _: NodeId,
        _: [u8; 16],
        generation: u64,
        _: Option<u64>,
    ) -> Result<LeaseCas, NvStxError> {
        if self.fence.load(Ordering::Acquire) {
            return Ok(LeaseCas::Fenced);
        }
        if self.fail.load(Ordering::Acquire) {
            return Err(NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build());
        }
        let n = self.renewals.fetch_add(1, Ordering::Relaxed);
        Ok(LeaseCas::Written {
            generation,
            revision: n + 2,
            took_over: false,
        })
    }
}

/// The q150 P3-2 INFO lines `f` logged on this thread.
fn mode_lines<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    let (out, text) = super::tests::captured(f);
    let lines = text
        .lines()
        .filter(|l| l.starts_with("INFO ") && l.contains("q150 P3-2"))
        .map(str::to_owned)
        .collect();
    (out, lines)
}

/// The mode this pass's record gives `lease` ([`super::membership::one_sync_mode`]).
pub(super) fn mode_of(
    map: &Map,
    lease: &WriterLease,
    join: &Join,
) -> (bool, Option<usize>, &'static str) {
    let rec = map.record.lock().unwrap().clone().map(|(r, _)| r);
    super::membership::one_sync_mode(lease, join.windowless.as_ref().unwrap(), rec.as_ref())
}

/// A bucket ID of `n`.
fn bucket_of(n: u8) -> nv_stx_types::id::BucketId {
    nv_stx_types::id::BucketId::from_bytes([n; 16]).unwrap()
}

/// q150 P3-2, DENY (XO condition 2, first bullet): with two live ClusterMembership 0x22 members the node is not sole
/// and answers no one-sync, EVEN when its signed catalog lists one holder (`OneSyncFallback::of_membership(1)`: no
/// process fallback, so only the record can refuse). Y joins first, alone, and answers one-sync; X joins beside it:
/// X answers no PUT one-sync (counted with the no-lease PUTs), and Y's next pass demotes Y. One INFO line names
/// ack_members 2 and the reason, from the same read, and a later pass with no change writes none.
#[test]
fn q150_p3_2_deny_two_live_members_answer_no_one_sync_even_on_a_one_holder_catalog() {
    use super::bench_ack::OneSyncFallback;
    let map = Arc::new(Map::default());
    *map.record.lock().unwrap() = Some((record(vec![declared(0x51), declared(0x52)]), 4));
    let (x, y) = (id(0x51), id(0x52));
    let b = bucket_of(0x42);
    let (ya, yl, yj) = product_node(&map, y, 8, true);
    let yr = Rows::default();
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    assert!(
        ya.admit(b, b"y1").is_some(),
        "harness: Y alone answers one-sync"
    );
    let (xa, xl, xj) = product_node(&map, x, 7, true);
    let one = OneSyncFallback::of_membership(1);
    assert!(one.process.is_none() && !one.multi_holder);
    one.apply(&xa);
    let xr = Rows::default();
    let ((), lines) = mode_lines(|| {
        let _ = renew_and_join(&xl, &xr, Some(&xj));
    });
    let rec = map.record.lock().unwrap().clone().unwrap().0;
    assert!(super::membership::has_other_ack_member(&rec, x));
    assert!(
        xl.held_for_ack(),
        "X holds its lease: the record alone refuses"
    );
    let before = xa.no_lease_count();
    assert!(
        xa.admit(b, b"x1").is_none(),
        "X answered one-sync beside a live member on a one-holder catalog"
    );
    assert_eq!(xa.no_lease_count(), before + 1, "counted as a no-lease PUT");
    let (on, n, why) = mode_of(&map, &xl, &xj);
    assert!(!on);
    assert_eq!(n, Some(2));
    assert!(why.contains("another member"), "{why}");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("one_sync=false") && lines[0].contains("ack_members=2"),
        "{lines:?}"
    );
    // no transition: no line
    let ((), lines) = mode_lines(|| {
        let _ = renew_and_join(&xl, &xr, Some(&xj));
    });
    assert!(lines.is_empty(), "{lines:?}");
    // Y's next pass sees X: Y answers no further PUT one-sync, with one line
    let ((), lines) = mode_lines(|| {
        let _ = renew_and_join(&yl, &yr, Some(&yj));
    });
    assert!(ya.admit(b, b"y2").is_none(), "Y kept one-sync beside X");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("one_sync=false"), "{lines:?}");
}

/// q150 P3-2, DENY (the plan's seeded-peer case): a product node that seeds the record from a two-holder catalog
/// (no record yet: the other holder Declared-seeded, a member that may hold an ack) answers no PUT one-sync, counted
/// with the no-lease PUTs; the reason names the seeded peer and N is 2.
#[test]
fn q150_p3_2_deny_a_seeded_peer_keeps_the_seeding_node_two_sync() {
    let map = Arc::new(Map::default());
    let (x, y) = (id(0x51), id(0x52));
    let (xa, xl, xj) = product_node(&map, x, 7, true);
    let xj = Join {
        holders: vec![x, y],
        ..xj
    };
    let xr = Rows::default();
    let _ = renew_and_join(&xl, &xr, Some(&xj));
    let rec = map.record.lock().unwrap().clone().unwrap().0;
    assert_eq!(
        rec.member(y.as_bytes()).unwrap().member_state(),
        MemberState::DeclaredSeeded
    );
    assert!(!rec.member(x.as_bytes()).unwrap().windowless_acks);
    let before = xa.no_lease_count();
    assert!(xa.admit(bucket_of(0x42), b"k").is_none());
    assert_eq!(xa.no_lease_count(), before + 1);
    let (on, n, why) = mode_of(&map, &xl, &xj);
    assert_eq!((on, n), (false, Some(2)));
    assert!(why.contains("seeded peer"), "{why}");
}

/// Y's lease row as it was last written: never renewed again (Y stopped).
fn stale_row(map: &Map, y: NodeId) {
    map.rows.lock().unwrap().insert(
        *y.as_bytes(),
        MemberLease {
            node: y.as_bytes().to_vec(),
            instance: vec![8; 16],
            generation: 1,
            renew_seq: 0,
            ttl_ms: 20_000,
            renew_ms: 5_000,
            fenced_at_generation: 0,
        },
    );
}

/// X and Y both joined (Y first, then X beside it: X two-sync), Y then stopped (its lease row never renewed again).
/// X's release observer uses T = `RELEASE_AFTER_MIN_MS` (60 s, the floor). Answers X's first process. `y_one_sync`:
/// Y joined one-sync on (alone first, so its entry declares windowless acks, kept while it is stopped) or as a
/// reader-only node (the flag never set).
fn x_beside_a_stopped_y(
    map: &Arc<Map>,
    y_one_sync: bool,
) -> (
    Arc<super::bench_ack::BenchAck>,
    Arc<WriterLease>,
    Join,
    GenRows,
) {
    let (x, y) = (id(0x51), id(0x52));
    *map.record.lock().unwrap() = Some((record(vec![declared(0x51), declared(0x52)]), 4));
    let (_, yl, yj) = product_node(map, y, 8, y_one_sync);
    let _ = renew_and_join(&yl, &Rows::default(), Some(&yj));
    stale_row(map, y);
    let (xa, xl, xj) = product_node(map, x, 7, true);
    let xj = Join {
        release_after: Duration::from_millis(super::membership::RELEASE_AFTER_MIN_MS),
        ..xj
    };
    let xr = GenRows::at(1);
    map.now_ms.store(0, Ordering::SeqCst);
    let _ = renew_and_join(&xl, &xr, Some(&xj));
    assert!(xl.joined());
    assert!(
        xa.admit(bucket_of(0x42), b"x").is_none(),
        "harness: X beside Y"
    );
    (xa, xl, xj, xr)
}

/// X's next process (a restart: lease generation `generation`, T = 60 s) with the catalog fallback of a two-holder
/// catalog applied (`OneSyncFallback::of_membership(2)`: `holders[]` = 2), after one pass at TiKV time `now_ms`.
fn x_restarts(
    map: &Arc<Map>,
    inst: u8,
    generation: u64,
    now_ms: u64,
) -> (
    Arc<super::bench_ack::BenchAck>,
    Arc<WriterLease>,
    Join,
    Vec<String>,
) {
    let (xa, xl, xj) = product_node(map, id(0x51), inst, true);
    let xj = Join {
        release_after: Duration::from_millis(super::membership::RELEASE_AFTER_MIN_MS),
        ..xj
    };
    let two = super::bench_ack::OneSyncFallback::of_membership(2);
    assert!(two.process.is_none() && two.multi_holder);
    two.apply(&xa);
    map.now_ms.store(now_ms, Ordering::SeqCst);
    let ((), lines) = mode_lines(|| {
        let _ = renew_and_join(&xl, &GenRows::at(generation), Some(&xj));
    });
    (xa, xl, xj, lines)
}

/// q150 P3-2, DENY (the SEAM-11 co-owner's condition 1): a peer that only misses heartbeats, with no release, keeps
/// the survivor two-sync. Y stops; X's passes up to 1 ms before T (60 s) release nothing and X answers no PUT
/// one-sync; a restart of X (a new generation) before any release still answers none; and an administrator's DELETE
/// of Y is refused while Y is Active (`removed_record`: OtherState), so it is no way around the release.
#[test]
fn q150_p3_2_deny_a_peer_missing_heartbeats_without_release_keeps_the_survivor_two_sync() {
    use nv_stx_metadata::records::cluster_membership::{AdminStep, removed_record};
    let map = Arc::new(Map::default());
    let y = id(0x52);
    let (xa, xl, xj, xr) = x_beside_a_stopped_y(&map, true);
    for now in [1, 30_000, super::membership::RELEASE_AFTER_MIN_MS - 1] {
        map.now_ms.store(now, Ordering::SeqCst);
        let _ = renew_and_join(&xl, &xr, Some(&xj));
        assert_eq!(xl.releases().0, 0, "released at {now} ms, before T");
        assert!(
            xa.admit(bucket_of(0x42), b"k").is_none(),
            "one-sync at {now} ms"
        );
    }
    // Y joined alone and went Active; silent, it stays so until a release
    let rec = map.record.lock().unwrap().clone().unwrap().0;
    assert_eq!(
        rec.member(y.as_bytes()).unwrap().member_state(),
        MemberState::Active
    );
    assert!(matches!(
        removed_record(Some(&rec), y.as_bytes()),
        AdminStep::OtherState(MemberState::Active)
    ));
    // the next start, Y still unreleased
    let (xa2, xl2, xj2, lines) =
        x_restarts(&map, 9, 2, super::membership::RELEASE_AFTER_MIN_MS - 1);
    assert!(xl2.held_for_ack());
    assert!(
        xa2.admit(bucket_of(0x42), b"k").is_none(),
        "the survivor went one-sync with an unreleased peer"
    );
    let (on, n, why) = mode_of(&map, &xl2, &xj2);
    assert_eq!((on, n), (false, Some(2)));
    assert!(why.contains("missing heartbeats"), "{why}");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("one_sync=false"), "{lines:?}");
}

/// q150 P3-2, ALLOW (XO condition 2, second bullet; the SEAM-11 co-owner's condition 1): after the dead peer (a
/// reader-only node, its entry declaring no windowless acks: q162 option A keeps a flagged one, see
/// `q162_a_deny_a_silent_flagged_member_is_never_released_and_the_newcomer_never_serves_its_prior_version`) is
/// released after T (60 s, the floor: not 1 ms before it), or then removed by the DELETE member path (its record
/// state: a Removed tombstone), the survivor answers one-sync from its NEXT start, with the catalog's `holders[]` = 2.
/// The running process stays two-sync (no re-flag without a restart). Each start's INFO line names N 1 and the sole
/// reason.
#[test]
fn q150_p3_2_allow_a_released_or_removed_peer_makes_the_survivor_one_sync_from_its_next_start() {
    use nv_stx_metadata::records::cluster_membership::{AdminStep, removed_record};
    let map = Arc::new(Map::default());
    let y = id(0x52);
    let (xa, xl, xj, xr) = x_beside_a_stopped_y(&map, false);
    let t = super::membership::RELEASE_AFTER_MIN_MS;
    for now in [t - 1, t] {
        map.now_ms.store(now, Ordering::SeqCst);
        let _ = renew_and_join(&xl, &xr, Some(&xj));
    }
    assert_eq!(xl.releases().0, 1, "X released Y at T");
    let rec = map.record.lock().unwrap().clone().unwrap().0;
    assert_eq!(
        rec.member(y.as_bytes()).unwrap().member_state(),
        MemberState::Fenced
    );
    // the running process keeps two-sync
    let _ = renew_and_join(&xl, &xr, Some(&xj));
    assert!(
        xa.admit(bucket_of(0x42), b"k").is_none(),
        "re-flagged without a restart"
    );
    let (on, _, why) = mode_of(&map, &xl, &xj);
    assert!(!on && why.contains("next start"), "{why}");
    // ALLOW: the next start, Y released
    let (xa2, xl2, xj2, lines) = x_restarts(&map, 9, 2, t + 1);
    assert!(
        xa2.admit(bucket_of(0x42), b"k").is_some(),
        "the survivor stayed two-sync after the release"
    );
    assert_eq!(
        mode_of(&map, &xl2, &xj2),
        (
            true,
            Some(1),
            "the sole ack-capable member, under its own windowless flag"
        )
    );
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("one_sync=true") && lines[0].contains("ack_members=1"),
        "{lines:?}"
    );
    // ALLOW: the administrator's DELETE of the Fenced peer (a Removed tombstone), then the next start
    let (rec, rev) = map.record.lock().unwrap().clone().unwrap();
    let AdminStep::Write(removed) = removed_record(Some(&rec), y.as_bytes()) else {
        panic!("DELETE of a Fenced member refused");
    };
    assert_eq!(
        removed.member(y.as_bytes()).unwrap().member_state(),
        MemberState::Removed
    );
    *map.record.lock().unwrap() = Some((removed, rev + 1));
    let (xa3, _, _, lines) = x_restarts(&map, 10, 3, t + 2);
    assert!(
        xa3.admit(bucket_of(0x42), b"k").is_some(),
        "the survivor stayed two-sync after the removal"
    );
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("one_sync=true"), "{lines:?}");
}

/// q162 option A, DENY (the READ side of the S1 window, XO 20 Nov 2026): X answers a PUT one-sync as the sole member
/// (its entry declares windowless acks) and stops with that ack unpublished; Y joins beside it. Y's passes up to and
/// well past T (60 s) never release X: X stays Active and flagged, Y's barrier keeps refusing (retryable) at every
/// pass, so Y never serves the key at its prior version, and an administrator's DELETE is refused while X is Active.
/// ALLOW twin: a silent X whose entry declares no windowless acks (a reader-only node) is released at T and Y's
/// barrier passes. q163: X is a pre-list member (protocol 2, floor 2, no list), where option A still holds.
#[test]
fn q162_a_deny_a_silent_flagged_member_is_never_released_and_the_newcomer_never_serves_its_prior_version()
 {
    use super::bench_ack::cross_node_barrier;
    use nv_stx_metadata::records::cluster_membership::{AdminStep, removed_record};
    let scope = nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x22; 16]).unwrap(),
    };
    let b = bucket_of(0x42);
    let t = super::membership::RELEASE_AFTER_MIN_MS;
    for x_one_sync in [true, false] {
        let map = Arc::new(Map::default());
        let (x, y) = (id(0x51), id(0x52));
        let (xa, xl, xj) = product_node(&map, x, 7, x_one_sync);
        let xr = Rows::default();
        map.now_ms.store(0, Ordering::SeqCst);
        let _ = renew_and_join(&xl, &xr, Some(&xj));
        if x_one_sync {
            // the ack stays unpublished: X stops before it publishes
            let _ack = xa.admit(b, b"k").expect("X alone answers one-sync");
            // q163 (C2 implements B instead of the A default, 20 Nov 2026): option A now holds where no list covers
            // the acks, so X is set back to the pre-list shape a pre-C2 X writes (protocol 2, floor 2, no list). Its
            // list-capable twin (released, only the listed bucket refused) is
            // `q162_c2_after_a_release_the_newcomer_refuses_only_the_listed_bucket`.
            let mut g = map.record.lock().unwrap();
            let (mut rec, rev) = g.clone().unwrap();
            rec.protocol_floor = 2;
            for m in rec
                .members
                .iter_mut()
                .filter(|m| m.node.as_slice() == x.as_bytes())
            {
                m.protocol = 2;
                m.pending_buckets.clear();
                m.pending_all = false;
            }
            *g = Some((rec, rev + 1));
        }
        let flagged = |map: &Map| {
            map.record
                .lock()
                .unwrap()
                .clone()
                .unwrap()
                .0
                .member(x.as_bytes())
                .unwrap()
                .windowless_acks
        };
        assert_eq!(flagged(&map), x_one_sync, "harness: X's flag");
        // X stops: its lease row is never renewed again
        stale_row(&map, x);
        let (ya, yl, yj) = product_node(&map, y, 8, true);
        let yj = Join {
            release_after: Duration::from_millis(t),
            ..yj
        };
        let yr = Rows::default();
        for now in [0, t - 1, t, t + 1, 10 * t] {
            map.now_ms.store(now, Ordering::SeqCst);
            let _ = renew_and_join(&yl, &yr, Some(&yj));
            if x_one_sync {
                assert_eq!(
                    yl.releases().0,
                    0,
                    "a flagged member was released at {now} ms"
                );
                assert!(
                    !cross_node_barrier(&ya, &scope, b),
                    "Y read past X's unpublished ack at {now} ms"
                );
            }
        }
        let rec = map.record.lock().unwrap().clone().unwrap().0;
        if !x_one_sync {
            // ALLOW: an unflagged silent member is released at T, and the newcomer's reads pass
            assert_eq!(yl.releases().0, 1, "an unflagged member was not released");
            assert_eq!(
                rec.member(x.as_bytes()).unwrap().member_state(),
                MemberState::Fenced
            );
            let _ = renew_and_join(&yl, &yr, Some(&yj));
            assert!(cross_node_barrier(&ya, &scope, b));
        } else {
            assert_eq!(
                rec.member(x.as_bytes()).unwrap().member_state(),
                MemberState::Active
            );
            assert!(flagged(&map), "X's flag was cleared without X");
            assert!(matches!(
                removed_record(Some(&rec), x.as_bytes()),
                AdminStep::OtherState(MemberState::Active)
            ));
        }
    }
}

/// q150 P3-2 (XO condition 2, third bullet): the T >= 60 s release floor is enforced in a product build, against the
/// writer lease's default TTL (its only TTL there): 60 000 ms is taken, 59 999 and 0 are refused
/// (`membership::check_release_after`, the config's load-time rule). The observer side (no release 1 ms before T) is
/// `q150_p3_2_allow_a_released_or_removed_peer_makes_the_survivor_one_sync_from_its_next_start`.
#[test]
fn q150_p3_2_the_release_after_floor_is_60_s_in_a_product_build() {
    use super::membership::{RELEASE_AFTER_MIN_MS, check_release_after};
    use super::writer_lease::DEFAULT_TTL_MS;
    assert_eq!(RELEASE_AFTER_MIN_MS, 60_000);
    assert!(check_release_after(RELEASE_AFTER_MIN_MS, DEFAULT_TTL_MS).is_ok());
    assert!(check_release_after(DEFAULT_RELEASE_AFTER_MS, DEFAULT_TTL_MS).is_ok());
    for refused in [RELEASE_AFTER_MIN_MS - 1, 0] {
        assert!(
            check_release_after(refused, DEFAULT_TTL_MS).is_err(),
            "{refused}"
        );
    }
}

/// q150 P3-2 (the SEAM-11 co-owner's condition 3) as S6.24 slice 2 changes it: on a sole-member product node (one-sync
/// for an Unversioned bucket) a PUT to an Enabled-versioning bucket is one-sync only when the catalog names one holder
/// (`OneSyncFallback::of_membership` then the versioning rule: slice 2 lifts a single holder's Enabled PUTs in every
/// data-path build, its Completes two-sync); with two holders it stays two-sync.
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn q150_p3_2_an_enabled_bucket_on_a_sole_member_node_is_one_sync_only_on_one_holder() {
    use super::bench_ack::OneSyncFallback;
    use nv_stx_metadata::records::policy_state::Versioning;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let scope = nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x22; 16]).unwrap(),
    };
    for holders in [1, 2] {
        let map = Arc::new(Map::default());
        let (xa, xl, xj) = product_node(&map, id(0x51), 7, true);
        let mut f = OneSyncFallback::of_membership(holders);
        rt.block_on(
            f.read_versioning(true, &[scope], Duration::from_secs(1), |_| async {
                Ok(vec![
                    ([0x0B; 16].to_vec(), Versioning::Unversioned as i32),
                    ([0x0E; 16].to_vec(), Versioning::Enabled as i32),
                ])
            }),
        );
        assert!(f.process.is_none());
        // S6.24 slice 2: one holder lifts an Enabled bucket's PUTs (its Completes two-sync); two keep it two-sync
        let lifted = vec![bucket_of(0x0E)];
        assert_eq!(
            f.puts_only,
            if holders == 1 { lifted } else { Vec::new() },
            "{holders}: the Enabled bucket's PUT rule"
        );
        f.apply(&xa);
        let _ = renew_and_join(&xl, &Rows::default(), Some(&xj));
        assert!(
            xl.held_for_ack(),
            "harness: the sole member holds its lease"
        );
        assert!(
            xa.admit(bucket_of(0x0B), b"k").is_some(),
            "{holders}: harness: the sole member answers an Unversioned PUT one-sync"
        );
        assert_eq!(
            xa.admit(bucket_of(0x0E), b"k").is_some(),
            holders == 1,
            "{holders}: an Enabled bucket's PUT on a sole-member node is one-sync only on one catalog holder"
        );
    }
}

/// A clock the test moves.
#[derive(Default)]
struct StepClock(Mutex<Duration>);

impl super::member_clock::WindowClock for StepClock {
    fn now(&self) -> Duration {
        *self.0.lock().unwrap()
    }
    fn sleep(&self, d: Duration) {
        *self.0.lock().unwrap() += d;
    }
}

/// q150 P3-2: a lapsed lease means two-sync; a fenced lease row means two-sync for good. X, the sole member, answers
/// one-sync; its renewals then fail until the lease lapses (two-sync, one INFO line naming the lapsed lease); a
/// committed renewal brings one-sync back (one line); a fenced row then ends it: no one-sync at any later pass or
/// clock reading (one line naming the lease lost or fenced).
#[test]
fn q150_p3_2_a_lapsed_lease_is_two_sync_and_a_fenced_row_is_two_sync_for_good() {
    let map = Arc::new(Map::default());
    let clock = Arc::new(StepClock::default());
    let lease = Arc::new(
        WriterLease::with_clock(
            true,
            id(0x51),
            [7; 16],
            20_000,
            5_000,
            Arc::clone(&clock) as _,
        )
        .require_join(),
    );
    let (xa, xl, xj) = product_node_on(&map, lease, true);
    let rows = GenRows::at(1);
    let b = bucket_of(0x42);
    let pass = || mode_lines(|| renew_and_join(&xl, &rows, Some(&xj))).1;
    let lines = pass();
    assert!(
        xa.admit(b, b"k").is_some(),
        "harness: the sole member answers one-sync"
    );
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("one_sync=true"), "{lines:?}");
    // DENY: the renewals fail until the lease lapses
    rows.fail.store(true, Ordering::Release);
    *clock.0.lock().unwrap() += Duration::from_millis(19_500);
    let lines = pass();
    assert!(!xl.held_for_ack());
    assert!(xa.admit(b, b"k2").is_none(), "one-sync on a lapsed lease");
    let (on, _, why) = mode_of(&map, &xl, &xj);
    assert!(!on && why.contains("lapsed"), "{why}");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("one_sync=false"), "{lines:?}");
    // a committed renewal: one-sync again
    rows.fail.store(false, Ordering::Release);
    let lines = pass();
    assert!(
        xa.admit(b, b"k3").is_some(),
        "a renewed lease stayed two-sync"
    );
    assert_eq!(lines.len(), 1, "{lines:?}");
    // DENY for good: the row is fenced
    rows.fence.store(true, Ordering::Release);
    let lines = pass();
    assert!(xa.admit(b, b"k4").is_none(), "one-sync on a fenced row");
    let (on, _, why) = mode_of(&map, &xl, &xj);
    assert!(!on && why.contains("fenced"), "{why}");
    assert_eq!(lines.len(), 1, "{lines:?}");
    rows.fence.store(false, Ordering::Release);
    for _ in 0..3 {
        *clock.0.lock().unwrap() += Duration::from_secs(5);
        let _ = renew_and_join(&xl, &rows, Some(&xj));
        assert!(
            xa.admit(b, b"k5").is_none(),
            "a fenced lease answered one-sync again"
        );
    }
}

/// q162 C1, the per-bucket read gate (product build), from the record through `windowless_pass` to the three barriers
/// (`meta_barrier` for a ResolveRead, `read_barrier` for a holder-hinted GET, `cross_node_barrier`):
/// - (a) DENY: another flagged member that lists bucket B: this node refuses B.
/// - (b) ALLOW: it serves bucket C, which no member lists.
/// - (c) DENY (today's behaviour kept): a flagged member with an empty list, with `pending_all`, or below protocol 3
///   blocks every bucket.
/// - (d) DENY: a Fenced member's kept list keeps B refused (C served); a Fenced `pending_all` blocks every bucket.
/// - ALLOW: no other listing member, or only this node's own list: Clear.
#[test]
fn skew_q162_c1_the_peer_gate_refuses_only_the_buckets_other_members_list() {
    use super::bench_ack::{cross_node_barrier, read_barrier};
    use super::membership::{GateState, peer_buckets_of, peer_gate_of, windowless_pass};
    use nv_stx_cp_019_tikv_metadata::lb_adapter::method as m;
    use nv_stx_rpc::proto::exec as px;
    use nv_stx_types::id::BucketId;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_time()
        .build()
        .unwrap();
    let map = Arc::new(Map::default());
    let (x, y) = (id(0x51), id(0x52));
    let (ack, lease, join) = product_node(&map, x, 8, true);
    let gate = &join.windowless.as_ref().unwrap().gate;
    let scope = nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x22; 16]).unwrap(),
    };
    let (b, c) = (
        BucketId::from_bytes([0x42; 16]).unwrap(),
        BucketId::from_bytes([0x43; 16]).unwrap(),
    );
    let get = px::target_identity::Kind::Read(px::ReadTarget {
        key: b"k".to_vec(),
        ..Default::default()
    });
    let served = |bucket: BucketId| {
        [
            rt.block_on(ack.meta_barrier(
                m::RESOLVE_READ,
                &resolve_read(bucket, b"k"),
                Duration::from_millis(50),
            )),
            read_barrier(&ack, Some(&get), Some(bucket), &scope),
            cross_node_barrier(&ack, &scope, bucket),
        ]
    };
    let mine = Member {
        state: MemberState::Active as i32,
        instance_generation: 8,
        protocol: MEMBERSHIP_PROTOCOL,
        ..declared(0x51)
    };
    let peer = |buckets: &[BucketId], protocol: u32, all: bool| Member {
        state: MemberState::Active as i32,
        instance_generation: 4,
        protocol,
        windowless_acks: true,
        pending_buckets: buckets.iter().map(|b| b.as_bytes().to_vec()).collect(),
        pending_all: all,
        ..declared(0x52)
    };
    let rec = |members: Vec<Member>| ClusterMembership {
        protocol_floor: 3,
        ..record(members)
    };
    let apply = |r: &ClusterMembership| windowless_pass(&lease, &join, &(r.clone(), 9), true);
    // (a) and (b)
    let listing = rec(vec![mine.clone(), peer(&[b], 3, false)]);
    assert_eq!(peer_gate_of(&listing, x), (GateState::Listed, vec![y]));
    assert_eq!(
        peer_buckets_of(&listing, x),
        std::collections::BTreeSet::from([*b.as_bytes()])
    );
    apply(&listing);
    assert_eq!(gate.state(), GateState::Listed);
    assert_eq!(served(b), [false; 3], "(a) a listed bucket was served");
    assert_eq!(served(c), [true; 3], "(b) an unlisted bucket was refused");
    // (c) Blocked-all, as before q162 C
    for (what, p) in [
        ("an empty list", peer(&[], 3, false)),
        ("pending_all", peer(&[], 3, true)),
        ("protocol 2", peer(&[b], 2, false)),
    ] {
        let r = rec(vec![mine.clone(), p]);
        assert_eq!(peer_gate_of(&r, x), (GateState::Blocked, vec![y]), "{what}");
        apply(&r);
        assert_eq!(
            served(c),
            [false; 3],
            "(c) {what}: an unlisted bucket served"
        );
        assert_eq!(served(b), [false; 3], "(c) {what}");
        apply(&listing);
        assert_eq!(served(c), [true; 3]);
    }
    // (d) a released member keeps its list
    let fenced = released_record(&listing, y.as_bytes(), 4).unwrap();
    assert_eq!(
        fenced.member(y.as_bytes()).unwrap().member_state(),
        MemberState::Fenced
    );
    apply(&fenced);
    assert_eq!(gate.state(), GateState::Listed);
    assert_eq!(
        served(b),
        [false; 3],
        "(d) a Fenced member's kept bucket served"
    );
    assert_eq!(served(c), [true; 3]);
    let fenced_all = released_record(
        &rec(vec![mine.clone(), peer(&[], 3, true)]),
        y.as_bytes(),
        4,
    )
    .unwrap();
    apply(&fenced_all);
    assert_eq!(gate.state(), GateState::Blocked);
    assert_eq!(served(c), [false; 3], "(d) a Fenced pending_all");
    // ALLOW: no other listing member; this node's own list never refuses its own reads
    apply(&rec(vec![mine.clone()]));
    assert_eq!(gate.state(), GateState::Clear);
    assert_eq!(served(b), [true; 3]);
    let own_list = Member {
        windowless_acks: true,
        pending_buckets: vec![b.as_bytes().to_vec()],
        ..mine.clone()
    };
    apply(&rec(vec![own_list]));
    assert_eq!(gate.state(), GateState::Clear);
    assert_eq!(served(b), [true; 3]);
}

// ---- q162 C2: list before the ack (SEAM-05 owner conditions 1-6, SEAM-11 co-owner conditions) ----

/// q162 C2: a windowless product node over `map` with `ack`, its lease, gate and listing port set as `serve.rs` and
/// `start_lease` set them.
fn listing_node(
    map: &Arc<Map>,
    me: NodeId,
    inst: u8,
    ack: Arc<super::bench_ack::BenchAck>,
) -> (Arc<super::bench_ack::BenchAck>, Arc<WriterLease>, Join) {
    listing_node_hooked(map, me, inst, ack, None)
}

/// Run right after a `settled` read that answered true (a PUT admitted at that moment).
type SettledHook = Arc<dyn Fn(&super::bench_ack::BenchAck) + Send + Sync>;

/// [`listing_node`], with `hook` run right after each settled read that answered true.
fn listing_node_hooked(
    map: &Arc<Map>,
    me: NodeId,
    inst: u8,
    ack: Arc<super::bench_ack::BenchAck>,
    hook: Option<SettledHook>,
) -> (Arc<super::bench_ack::BenchAck>, Arc<WriterLease>, Join) {
    let lease = Arc::new(WriterLease::new(true, me, [inst; 16], 20_000, 5_000).require_join());
    ack.set_lease(Arc::clone(&lease));
    let weak = Arc::downgrade(&ack);
    let w = Arc::new(super::membership::Windowless {
        gate: super::membership::PeerGate::unread(),
        flaggable: true,
        settled: Arc::new(move || {
            let Some(a) = weak.upgrade() else {
                return false;
            };
            let ok = a.windowless_settled();
            if let Some(h) = hook.as_ref().filter(|_| ok) {
                h(&a);
            }
            ok
        }),
        list: super::membership::PendingList::default(),
    });
    w.list.set_port(Arc::clone(map) as Arc<dyn MembershipPort>);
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

/// The own entry of `node` in `map`'s record.
fn own_of(map: &Map, node: NodeId) -> Member {
    let (r, _) = map.record.lock().unwrap().clone().unwrap();
    r.member(node.as_bytes()).unwrap().clone()
}

/// q162 C2 (a), and the floor raise (L2). ALLOW: a lone product node (protocol 4 since S4.32 S5a) joins a record at
/// floor 2 and raises it to 3 ([`FLOOR_TARGET`], never 4 in S5a) with its flag; its first one-sync PUT into bucket B
/// lists B with one CAS that committed before the place is returned; a second PUT into B makes no CAS; the first into C makes one more; the list is sorted and the ticket holds.
#[test]
fn q162_c2_the_first_one_sync_put_in_a_bucket_lists_it_before_the_ack() {
    use super::bench_ack::BenchAck;
    let map = Arc::new(Map::default());
    let x = id(0x51);
    *map.record.lock().unwrap() = Some((
        ClusterMembership {
            protocol_floor: 2,
            ..record(vec![declared(0x51)])
        },
        4,
    ));
    let (ack, lease, join) = listing_node(&map, x, 7, Arc::new(BenchAck::default()));
    let _ = renew_and_join(&lease, &Rows::default(), Some(&join));
    assert!(lease.held_for_ack());
    let (r, _) = map.record.lock().unwrap().clone().unwrap();
    assert_eq!(
        r.protocol_floor, FLOOR_TARGET,
        "the lone joiner raised the floor to 3, never 4"
    );
    assert_eq!(FLOOR_TARGET, 3);
    assert!(own_of(&map, x).windowless_acks, "flagged, sole");
    assert!(own_of(&map, x).pending_buckets.is_empty());
    let (b, c) = (bucket_of(0x42), bucket_of(0x41));
    let t1 = ack.admit(b, b"k1").expect("one-sync after the listing");
    assert_eq!(map.adds.load(Ordering::SeqCst), 1, "one CAS before the ack");
    assert_eq!(
        own_of(&map, x).pending_buckets,
        vec![b.as_bytes().to_vec()],
        "listed (committed) before the place was returned"
    );
    assert!(t1.listed_still());
    let t2 = ack.admit(b, b"k2").expect("one-sync");
    assert_eq!(
        map.adds.load(Ordering::SeqCst),
        1,
        "a listed bucket costs nothing"
    );
    let t3 = ack.admit(c, b"k3").expect("one-sync");
    assert_eq!(map.adds.load(Ordering::SeqCst), 2);
    assert_eq!(
        own_of(&map, x).pending_buckets,
        vec![c.as_bytes().to_vec(), b.as_bytes().to_vec()]
    );
    assert!(t2.listed_still() && t3.listed_still());
    assert_eq!(ack.unlisted_count(), 0);
    for t in [t1, t2, t3] {
        ack.finish(&t);
    }
}

/// q162 C2 (b) DENY (the SEAM-05 owner's condition 3): a listing that fails (a store error), whose outcome is unknown
/// (committed, answered an error), or that loses its CAS every time ([`super::membership::LIST_TRIES`] attempts) gives
/// that PUT no one-sync place (it takes the full two-sync path), counted, its place released. The unknown outcome
/// over-lists (safe). ALLOW: once the store answers, the next PUT lists (or finds the bucket listed) and is one-sync.
#[test]
fn q162_c2_a_failed_or_unknown_or_exhausted_listing_takes_two_sync() {
    use super::bench_ack::BenchAck;
    let map = Arc::new(Map::default());
    let x = id(0x51);
    *map.record.lock().unwrap() = Some((record(vec![declared(0x51)]), 4));
    let (ack, lease, join) = listing_node(&map, x, 7, Arc::new(BenchAck::default()));
    let _ = renew_and_join(&lease, &Rows::default(), Some(&join));
    assert!(lease.held_for_ack());
    let b = bucket_of(0x42);
    for (n, fault) in [AddFault::Fail, AddFault::Changed, AddFault::Unknown]
        .into_iter()
        .enumerate()
    {
        *map.add_fault.lock().unwrap() = Some(fault);
        let before = map.adds.load(Ordering::SeqCst);
        assert!(ack.admit(b, b"k").is_none(), "{fault:?}: a one-sync place");
        assert_eq!(ack.unlisted_count(), n as u64 + 1, "{fault:?}: counted");
        assert_eq!(ack.pending_all(), 0, "{fault:?}: the place is released");
        let tries = map.adds.load(Ordering::SeqCst) - before;
        match fault {
            AddFault::Changed => assert_eq!(tries, u64::from(super::membership::LIST_TRIES)),
            _ => assert_eq!(tries, 1, "{fault:?}"),
        }
    }
    assert_eq!(
        own_of(&map, x).pending_buckets,
        vec![b.as_bytes().to_vec()],
        "the unknown outcome committed: over-listed"
    );
    *map.add_fault.lock().unwrap() = None;
    let t = ack.admit(b, b"k").expect("one-sync once the store answers");
    assert!(t.listed_still());
    ack.finish(&t);
}

/// q162 C2 (c) RACE DENY (the SEAM-05 owner's condition 2): a PUT listed its bucket (its place returned), then before
/// its ack the flag period ends: the flag cleared, the entry released (Fenced), or the entry at another generation.
/// Its ticket no longer holds (the ack path then takes the full two-sync path, `route_put`/`serve` publish before the
/// answer) and a new PUT gets no place until a pass loads the mirror again. ALLOW: an unchanged record keeps it.
#[test]
fn q162_c2_a_flag_clear_or_release_between_the_listing_and_the_ack_takes_two_sync() {
    use super::bench_ack::BenchAck;
    use super::membership::windowless_pass;
    let x = id(0x51);
    let b = bucket_of(0x42);
    for what in ["flag cleared", "released", "another generation"] {
        let map = Arc::new(Map::default());
        *map.record.lock().unwrap() = Some((record(vec![declared(0x51)]), 4));
        let (ack, lease, join) = listing_node(&map, x, 7, Arc::new(BenchAck::default()));
        let _ = renew_and_join(&lease, &Rows::default(), Some(&join));
        let t = ack.admit(b, b"k").expect("listed");
        let (rec, rev) = map.record.lock().unwrap().clone().unwrap();
        // ALLOW: the same record again changes nothing
        windowless_pass(&lease, &join, &(rec.clone(), rev), true);
        assert!(t.listed_still(), "{what}: an unchanged record");
        let mut moved = rec.clone();
        let m = moved
            .members
            .iter_mut()
            .find(|m| m.node.as_slice() == x.as_bytes())
            .unwrap();
        match what {
            "flag cleared" => {
                m.windowless_acks = false;
                m.pending_buckets.clear();
            }
            "another generation" => m.instance_generation += 1,
            _ => moved = released_record(&rec, x.as_bytes(), 1).unwrap(),
        }
        windowless_pass(&lease, &join, &(moved, rev + 1), true);
        assert!(!t.listed_still(), "{what}: the ack would be one-sync");
        assert!(
            ack.admit(b, b"k2").is_none(),
            "{what}: a new one-sync place"
        );
        ack.finish(&t);
    }
}

/// q162 C2 (d), end to end through `renew_and_join` and the barriers (`meta_barrier`, `read_barrier`,
/// `cross_node_barrier`), and (g). X starts alone, lists bucket B before its one-sync ack and stops with the PUT
/// unpublished; Y joins beside it and, after T (60 s of TiKV time) with X silent, releases X. DENY: Y refuses B, before
/// and after the release (X's Fenced entry keeps its list), and an administrator's remove of the Fenced, listing X is
/// refused (`StillListed`). ALLOW: Y serves bucket C, which X never listed, right after the release.
#[test]
fn q162_c2_after_a_release_the_newcomer_refuses_only_the_listed_bucket() {
    use super::bench_ack::{BenchAck, cross_node_barrier, read_barrier};
    use nv_stx_cp_019_tikv_metadata::lb_adapter::method as m;
    use nv_stx_metadata::records::cluster_membership::{AdminStep, removed_record};
    use nv_stx_rpc::proto::exec as px;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_time()
        .build()
        .unwrap();
    let (x, y) = (id(0x51), id(0x52));
    let (b, c) = (bucket_of(0x42), bucket_of(0x43));
    let map = Arc::new(Map::default());
    *map.record.lock().unwrap() = Some((record(vec![declared(0x51), declared(0x52)]), 4));
    let (xa, xl, xj) = listing_node(&map, x, 7, Arc::new(BenchAck::default()));
    let _ = renew_and_join(&xl, &Rows::default(), Some(&xj));
    let _held = xa
        .admit(b, b"k")
        .expect("X alone lists B and answers one-sync");
    assert_eq!(own_of(&map, x).pending_buckets, vec![b.as_bytes().to_vec()]);
    // X stops: its lease row is never renewed again
    stale_row(&map, x);
    let (ya, yl, yj) = listing_node(&map, y, 8, Arc::new(BenchAck::default()));
    let yj = Join {
        release_after: Duration::from_millis(super::membership::RELEASE_AFTER_MIN_MS),
        ..yj
    };
    let yr = GenRows::at(1);
    let scope = nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x22; 16]).unwrap(),
    };
    let get = px::target_identity::Kind::Read(px::ReadTarget {
        key: b"k".to_vec(),
        ..Default::default()
    });
    let served = |bucket: nv_stx_types::id::BucketId| {
        [
            rt.block_on(ya.meta_barrier(
                m::RESOLVE_READ,
                &resolve_read(bucket, b"k"),
                Duration::from_millis(50),
            )),
            read_barrier(&ya, Some(&get), Some(bucket), &scope),
            cross_node_barrier(&ya, &scope, bucket),
        ]
    };
    map.now_ms.store(0, Ordering::SeqCst);
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    assert!(yl.joined());
    assert!(
        ya.admit(c, b"y").is_none(),
        "Y beside a flagged X: two-sync"
    );
    assert_eq!(served(b), [false; 3], "DENY before the release: B served");
    assert_eq!(served(c), [true; 3], "ALLOW before the release: C refused");
    // T passes with X silent: Y releases it, then its next pass reads the Fenced entry
    map.now_ms.store(
        super::membership::RELEASE_AFTER_MIN_MS + 1,
        Ordering::SeqCst,
    );
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    assert_eq!(yl.releases().0, 1, "Y released X");
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    let fenced = own_of(&map, x);
    assert_eq!(fenced.member_state(), MemberState::Fenced);
    assert_eq!(
        fenced.pending_buckets,
        vec![b.as_bytes().to_vec()],
        "the release keeps X's list"
    );
    assert_eq!(
        served(b),
        [false; 3],
        "DENY after the release: B served (a stale read)"
    );
    assert_eq!(served(c), [true; 3], "ALLOW after the release: C refused");
    // (g) the default dead-disk policy: the listing Fenced X is never removed
    let (r, _) = map.record.lock().unwrap().clone().unwrap();
    assert_eq!(
        removed_record(Some(&r), x.as_bytes()),
        AdminStep::StillListed
    );
}

/// q162 C2 (e) (the SEAM-11 co-owner's condition 3): a renew-time write racing an add keeps the bucket. X joined and its
/// pass read the record at revision R; X's PUT then lists B (R + 1); the Active CAS over R is refused (`MD_CONFLICT`,
/// nothing written); the next pass, over R + 1, writes Active and the entry still lists B.
#[test]
fn q162_c2_a_renew_racing_an_add_keeps_the_bucket() {
    use super::bench_ack::BenchAck;
    use super::membership::{activate, windowless_pass};
    let map = Arc::new(Map::default());
    map.cas.store(true, Ordering::SeqCst);
    let x = id(0x51);
    *map.record.lock().unwrap() = Some((record(vec![declared(0x51)]), 4));
    let (ack, lease, join) = listing_node(&map, x, 7, Arc::new(BenchAck::default()));
    let rows = Rows::default();
    // the pass by hand, stopped before its Active CAS: renew, join, read, gate and mirror
    let _ = lease.renew_once(&rows);
    join_once(&join, x, lease.generation(), &Boottime).unwrap();
    lease.note_joined();
    let stale = map.record.lock().unwrap().clone().unwrap();
    assert_eq!(own_of(&map, x).member_state(), MemberState::Joining);
    windowless_pass(&lease, &join, &stale, true);
    let b = bucket_of(0x42);
    let t = ack.admit(b, b"k").expect("listed");
    let puts = map.puts.load(Ordering::SeqCst);
    activate(&lease, &join, Some(&stale));
    let (now, rev) = map.record.lock().unwrap().clone().unwrap();
    assert_eq!(rev, stale.1 + 1, "the stale Active CAS wrote nothing");
    assert_eq!(map.puts.load(Ordering::SeqCst), puts + 1, "it was tried");
    assert_eq!(
        now.member(x.as_bytes()).unwrap().pending_buckets,
        vec![b.as_bytes().to_vec()]
    );
    let _ = renew_and_join(&lease, &rows, Some(&join));
    let own = own_of(&map, x);
    assert_eq!(own.member_state(), MemberState::Active);
    assert_eq!(
        own.pending_buckets,
        vec![b.as_bytes().to_vec()],
        "the renew kept B"
    );
    assert!(t.listed_still());
    ack.finish(&t);
}

/// q162 C2 (f) (the SEAM-05 owner's condition 4; the SEAM-11 co-owner's start shrink). X restarts over its own entry
/// that lists B from its last process. DENY: while its start replay is pending, and while an answered PUT holds a
/// place, the list is kept (and B costs no CAS: the mirror is loaded from the record, never assumed empty). ALLOW: once
/// settled, one pass rewrites the list to empty with the flag kept; an ack listed before that takes two-sync; the next
/// PUT into B lists it again; a later pass never shrinks again (once per start).
#[test]
fn q162_c2_the_start_shrink_waits_for_the_replay_and_every_place() {
    use super::bench_ack::object_meta_gate;
    let map = Arc::new(Map::default());
    let x = id(0x51);
    let b = bucket_of(0x42);
    let earlier = Member {
        state: MemberState::Active as i32,
        instance_generation: 3,
        protocol: MEMBERSHIP_PROTOCOL,
        windowless_acks: true,
        pending_buckets: vec![b.as_bytes().to_vec()],
        ..declared(0x51)
    };
    *map.record.lock().unwrap() = Some((record(vec![earlier]), 4));
    let ack = object_meta_gate(None, true).expect("one-sync");
    let (ack, lease, join) = listing_node(&map, x, 9, ack);
    let rows = GenRows::at(5);
    let _ = renew_and_join(&lease, &rows, Some(&join));
    let own = own_of(&map, x);
    assert_eq!(own.instance_generation, 5);
    assert!(own.windowless_acks, "the flag kept across the restart");
    assert_eq!(
        own.pending_buckets,
        vec![b.as_bytes().to_vec()],
        "the join carried the list"
    );
    assert!(ack.replay_pending());
    let _ = renew_and_join(&lease, &rows, Some(&join));
    assert_eq!(
        own_of(&map, x).pending_buckets.len(),
        1,
        "DENY: shrunk with the replay pending"
    );
    let t = ack.admit(b, b"k").expect("listed from the loaded mirror");
    assert_eq!(
        map.adds.load(Ordering::SeqCst),
        0,
        "no CAS: the mirror was loaded"
    );
    ack.mark_replayed();
    let _ = renew_and_join(&lease, &rows, Some(&join));
    assert_eq!(
        own_of(&map, x).pending_buckets.len(),
        1,
        "DENY: shrunk under an answered PUT"
    );
    assert!(t.listed_still(), "an unsettled pass leaves the period");
    ack.finish(&t);
    let _ = renew_and_join(&lease, &rows, Some(&join));
    let own = own_of(&map, x);
    assert!(
        own.pending_buckets.is_empty() && !own.pending_all,
        "ALLOW: settled, emptied"
    );
    assert!(own.windowless_acks, "the flag kept");
    assert!(!t.listed_still(), "a listing from before the shrink");
    let t2 = ack.admit(b, b"k2").expect("listed again");
    assert_eq!(map.adds.load(Ordering::SeqCst), 1);
    assert_eq!(own_of(&map, x).pending_buckets, vec![b.as_bytes().to_vec()]);
    ack.finish(&t2);
    let _ = renew_and_join(&lease, &rows, Some(&join));
    assert_eq!(
        own_of(&map, x).pending_buckets,
        vec![b.as_bytes().to_vec()],
        "once per start"
    );
}

/// q163 review M1 (XO 20 Nov 2026, DENY): X restarts over its entry that lists B; its start replay gives up on the
/// earlier process's answered PUT into B and keeps it unpublished for a later start (`GivenUp`), then finishes. The
/// start shrink must keep B listed while that kept ack exists (its only copy is on X). X then lists bucket C for a new
/// one-sync PUT and goes silent; Y releases the listing X after T (q163) and must still refuse B, the kept ack's bucket.
/// With `settled` blind to `GivenUp` the shrink empties the list, the release leaves only C listed, and Y serves B at
/// its prior version.
#[test]
fn q163_m1_a_kept_given_up_ack_keeps_its_bucket_listed_through_the_shrink_and_the_release() {
    use super::bench_ack::{BenchAck, cross_node_barrier, object_meta_gate};
    let (x, y) = (id(0x51), id(0x52));
    let (b, c) = (bucket_of(0x42), bucket_of(0x43));
    let map = Arc::new(Map::default());
    let earlier = Member {
        state: MemberState::Active as i32,
        instance_generation: 3,
        protocol: MEMBERSHIP_PROTOCOL,
        windowless_acks: true,
        pending_buckets: vec![b.as_bytes().to_vec()],
        ..declared(0x51)
    };
    *map.record.lock().unwrap() = Some((record(vec![earlier, declared(0x52)]), 4));
    let ack = object_meta_gate(None, true).expect("one-sync");
    // the start replay gave up on the earlier process's answered PUT into B: kept for a later start
    let given = Arc::new(super::bench_replay::GivenUp::default());
    given.note(
        b,
        &nv_stx_types::name::ObjectKey::from_wire_bytes(b"k").unwrap(),
        nv_stx_types::id::CommitId::from_bytes([0xC9; 16]).unwrap(),
        nv_stx_types::id::InternalGenerationId::from_bytes([0x07; 16]).unwrap(),
        None,
    );
    ack.set_given_up(Arc::clone(&given));
    let (xa, xl, xj) = listing_node(&map, x, 9, ack);
    let xr = GenRows::at(5);
    map.now_ms.store(0, Ordering::SeqCst);
    let _ = renew_and_join(&xl, &xr, Some(&xj));
    xa.mark_replayed();
    let _ = renew_and_join(&xl, &xr, Some(&xj));
    assert_eq!(
        own_of(&map, x).pending_buckets,
        vec![b.as_bytes().to_vec()],
        "DENY: the shrink emptied the list under a kept GivenUp ack"
    );
    let _held = xa.admit(c, b"k2").expect("X lists C and answers one-sync");
    assert!(
        own_of(&map, x)
            .pending_buckets
            .contains(&c.as_bytes().to_vec())
    );
    // X stops: its lease row is never renewed again; Y joins and releases the listing X after T
    stale_row(&map, x);
    let (ya, yl, yj) = listing_node(&map, y, 8, Arc::new(BenchAck::default()));
    let yj = Join {
        release_after: Duration::from_millis(super::membership::RELEASE_AFTER_MIN_MS),
        ..yj
    };
    let yr = GenRows::at(1);
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    map.now_ms.store(
        super::membership::RELEASE_AFTER_MIN_MS + 1,
        Ordering::SeqCst,
    );
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    assert_eq!(yl.releases().0, 1, "harness: Y released the listing X");
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    let scope = nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x22; 16]).unwrap(),
    };
    assert!(
        !cross_node_barrier(&ya, &scope, b),
        "DENY after the release: Y serves B, where X keeps an unpublished ack"
    );
    assert!(
        !cross_node_barrier(&ya, &scope, c),
        "DENY after the release: C stays listed"
    );
}

/// q162 C2 review H1 (RACE DENY, the SEAM-05 owner's condition 4): X restarts over its entry that lists B, settles, and
/// its shrink pass reads `settled` a second time (after emptying its mirror); right after that read, before the shrink's
/// CAS, a PUT into B is admitted. CP-019 answers `Listed` over the same revision the shrink then commits over, so that
/// answer is no proof: the PUT takes two-sync, and the shrink empties the list. ALLOW: the next PUT into B lists it with
/// a committed add and is one-sync.
#[test]
fn q162_c2_a_put_admitted_inside_the_shrink_window_takes_two_sync() {
    use super::bench_ack::{Ticket, object_meta_gate};
    let map = Arc::new(Map::default());
    map.cas.store(true, Ordering::SeqCst);
    let x = id(0x51);
    let b = bucket_of(0x42);
    let earlier = Member {
        state: MemberState::Active as i32,
        instance_generation: 3,
        protocol: MEMBERSHIP_PROTOCOL,
        windowless_acks: true,
        pending_buckets: vec![b.as_bytes().to_vec()],
        ..declared(0x51)
    };
    *map.record.lock().unwrap() = Some((record(vec![earlier]), 4));
    // armed with 2: the PUT is admitted right after the armed pass's second true settled read (the shrink's, after
    // `empty`)
    let armed = Arc::new(AtomicU64::new(0));
    let got: Arc<Mutex<Vec<Option<Ticket>>>> = Arc::default();
    let hook: SettledHook = {
        let (armed, got) = (Arc::clone(&armed), Arc::clone(&got));
        Arc::new(move |a| {
            if armed.load(Ordering::SeqCst) > 0 && armed.fetch_sub(1, Ordering::SeqCst) == 1 {
                got.lock().unwrap().push(a.admit(b, b"race"));
            }
        })
    };
    let ack = object_meta_gate(None, true).expect("one-sync");
    let (ack, lease, join) = listing_node_hooked(&map, x, 9, ack, Some(hook));
    let rows = GenRows::at(5);
    let _ = renew_and_join(&lease, &rows, Some(&join));
    assert_eq!(
        own_of(&map, x).pending_buckets.len(),
        1,
        "the join carried the list"
    );
    ack.mark_replayed();
    armed.store(2, Ordering::SeqCst);
    let _ = renew_and_join(&lease, &rows, Some(&join));
    assert_eq!(
        armed.load(Ordering::SeqCst),
        0,
        "the shrink read settled twice"
    );
    let raced = got
        .lock()
        .unwrap()
        .pop()
        .expect("a PUT admitted inside the shrink window");
    let own = own_of(&map, x);
    assert!(
        own.pending_buckets.is_empty() && !own.pending_all,
        "the shrink committed over the revision the PUT's Listed answer was read at"
    );
    assert!(
        raced.is_none(),
        "DENY: a one-sync place in B, which the record no longer lists"
    );
    assert_eq!(ack.unlisted_count(), 1, "counted as an unlisted two-sync");
    assert_eq!(ack.pending_all(), 0, "its place released");
    // ALLOW: after the shrink, B is listed by a committed add before the next one-sync ack
    let adds = map.adds.load(Ordering::SeqCst);
    let t = ack.admit(b, b"k2").expect("listed again, one-sync");
    assert_eq!(map.adds.load(Ordering::SeqCst), adds + 1);
    assert_eq!(own_of(&map, x).pending_buckets, vec![b.as_bytes().to_vec()]);
    assert!(t.listed_still());
    ack.finish(&t);
}

/// q162 C2 (h) (C1 review M1): leaving `Listed` swaps the state and keeps the set, so a reader never sees `Listed` with a
/// set that lacks a bucket the record lists. A reader thread checks `serves(A)` while the gate flips between
/// `Listed{A}` and `Blocked`/`Unread` (never Clear): it must never answer true.
#[test]
fn q162_c2_the_gate_never_shows_listed_without_its_set() {
    use super::membership::{GateState, PeerGate};
    use std::collections::BTreeSet;
    let gate = Arc::new(PeerGate::unread());
    let a = [0x42u8; 16];
    let stop = Arc::new(AtomicBool::new(false));
    let reader = {
        let (gate, stop) = (Arc::clone(&gate), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut served = 0u64;
            while !stop.load(Ordering::Relaxed) {
                served += u64::from(gate.serves(&a));
            }
            served
        })
    };
    let deadline = Instant::now() + Duration::from_millis(300);
    while Instant::now() < deadline {
        gate.set_listed(GateState::Listed, &[], BTreeSet::from([a]));
        gate.set(GateState::Blocked, &[]);
        gate.set_listed(GateState::Listed, &[], BTreeSet::from([a]));
        gate.set(GateState::Unread, &[]);
    }
    stop.store(true, Ordering::Relaxed);
    assert_eq!(
        reader.join().unwrap(),
        0,
        "A served while the record listed it"
    );
    // the deterministic half: after Listed{A} -> Blocked -> Listed{B}, A is served (the new set) and B is not
    gate.set_listed(GateState::Listed, &[], BTreeSet::from([[0x43; 16]]));
    assert!(gate.serves(&a) && !gate.serves(&[0x43; 16]));
}

/// q162 C2 (i) (L2, the SEAM-11 co-owner's mixed-version condition). DENY: beside an old member at protocol 2 that may
/// hold an ack (here flagged, the old sole node), a protocol-3 node's join keeps the floor at 2, so no list can be written
/// (CP-019's rule refuses any add under it), the old node's empty-list flag keeps the newcomer Blocked on every bucket,
/// and the newcomer makes no listing (it is not sole: two-sync). ALLOW (pure): the floor rises once every member that may
/// hold an ack runs at least 3, and only to 3 ([`FLOOR_TARGET`]; S4.32 S5a: a mixed 3/4 cluster too, never to 4); a
/// Declared-seeded member keeps it.
#[test]
fn q162_c2_a_protocol_2_member_keeps_the_floor_and_no_list_is_written() {
    use super::bench_ack::BenchAck;
    use super::membership::{GateState, raise_floor};
    let map = Arc::new(Map::default());
    let (x, y) = (id(0x51), id(0x52));
    let old = Member {
        state: MemberState::Active as i32,
        instance_generation: 2,
        protocol: 2,
        windowless_acks: true,
        ..declared(0x52)
    };
    *map.record.lock().unwrap() = Some((
        ClusterMembership {
            protocol_floor: 2,
            ..record(vec![declared(0x51), old.clone()])
        },
        4,
    ));
    let (xa, xl, xj) = listing_node(&map, x, 7, Arc::new(BenchAck::default()));
    let _ = renew_and_join(&xl, &Rows::default(), Some(&xj));
    assert!(xl.joined());
    let (r, rev) = map.record.lock().unwrap().clone().unwrap();
    assert_eq!(
        r.protocol_floor, 2,
        "kept below 3 beside a protocol-2 member"
    );
    assert!(!r.member(x.as_bytes()).unwrap().windowless_acks);
    assert!(
        xa.admit(bucket_of(0x42), b"k").is_none(),
        "not sole: two-sync"
    );
    assert_eq!(map.adds.load(Ordering::SeqCst), 0, "no listing tried");
    assert_eq!(
        xj.windowless.as_ref().unwrap().gate.state(),
        GateState::Blocked
    );
    assert!(
        map.add_pending_bucket(y, bucket_of(0x42), rev).is_err(),
        "an add under floor 2 is refused"
    );
    assert!(r.members.iter().all(|m| !m.lists_pending()));
    // the pure raise rule (S4.32 S5a: to FLOOR_TARGET, 3, once every member that may hold an ack runs 3 or 4)
    let mut two = ClusterMembership {
        protocol_floor: 2,
        ..record(vec![
            Member {
                protocol: MEMBERSHIP_PROTOCOL,
                ..old.clone()
            },
            Member::seeded([0x53; 16]),
        ])
    };
    raise_floor(&mut two);
    assert_eq!(
        two.protocol_floor, 2,
        "a Declared-seeded member keeps the floor"
    );
    two.members.pop();
    let mut mixed = two.clone();
    mixed.members.push(Member {
        node: vec![0x54; 16],
        protocol: 3,
        windowless_acks: false,
        ..old.clone()
    });
    raise_floor(&mut mixed);
    assert_eq!(
        mixed.protocol_floor, 3,
        "a mixed 3/4 cluster is raised to 3"
    );
    let mut at_three = two.clone();
    at_three.members[0].protocol = 3;
    raise_floor(&mut at_three);
    assert_eq!(
        at_three.protocol_floor, 3,
        "a protocol-3 member raises it to 3"
    );
    raise_floor(&mut two);
    assert_eq!(two.protocol_floor, FLOOR_TARGET, "never above 3 in S5a");
}

// ---- q163 = B: a dead member's listed buckets serve again after the unblock timeout, audited ----

/// q163 = B: X starts alone, lists bucket 0x42 before its one-sync ack and stops with the PUT unpublished; Y joins
/// beside it with the product's unblock timeout (24 h), releases X after T (60 s of TiKV time) and goes Active, and
/// its next pass (at the answered TiKV time) first observes X's Fenced, listing entry. Answers Y's node, lease, join
/// and lease port, and that time.
fn y_beside_a_released_listing_x(
    map: &Arc<Map>,
) -> (
    Arc<super::bench_ack::BenchAck>,
    Arc<WriterLease>,
    Join,
    GenRows,
    u64,
) {
    use super::bench_ack::BenchAck;
    let (x, y) = (id(0x51), id(0x52));
    let b = bucket_of(0x42);
    *map.record.lock().unwrap() = Some((record(vec![declared(0x51), declared(0x52)]), 4));
    let (xa, xl, xj) = listing_node(map, x, 7, Arc::new(BenchAck::default()));
    let _ = renew_and_join(&xl, &Rows::default(), Some(&xj));
    let held = xa
        .admit(b, b"k")
        .expect("X alone lists B and answers one-sync");
    drop(held);
    assert_eq!(own_of(map, x).pending_buckets, vec![b.as_bytes().to_vec()]);
    stale_row(map, x);
    let (ya, yl, yj) = listing_node(map, y, 8, Arc::new(BenchAck::default()));
    let yj = Join {
        release_after: Duration::from_millis(super::membership::RELEASE_AFTER_MIN_MS),
        unblock_after: Duration::from_millis(super::membership::DEFAULT_UNBLOCK_AFTER_MS),
        ..yj
    };
    let yr = GenRows::at(1);
    map.now_ms.store(0, Ordering::SeqCst);
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    assert!(yl.joined());
    let t = super::membership::RELEASE_AFTER_MIN_MS + 1;
    map.now_ms.store(t, Ordering::SeqCst);
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    assert_eq!(yl.releases().0, 1, "harness: Y released X");
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    assert!(yl.active(), "harness: Y is Active beside the Fenced X");
    assert_eq!(own_of(map, x).member_state(), MemberState::Fenced);
    (ya, yl, yj, yr, t)
}

/// The q163 WARN lines among captured `events`.
fn unblock_warns(events: &str) -> Vec<&str> {
    events
        .lines()
        .filter(|l| l.starts_with("WARN ") && l.contains("q163: a released member stayed absent"))
        .collect()
}

/// q163 = B, the operator's ruling, end to end through `renew_and_join` and the barriers (`meta_barrier`,
/// `read_barrier`, `cross_node_barrier`). DENY: until X has been silent for the unblock timeout (24 h, the product
/// default) after Y first saw its Fenced, listing entry, bucket B stays refused at all three barriers (retryable), up to
/// 1 ms before it, and an administrator's remove of X is still refused (`StillListed`); no record, no WARN. ALLOW: at the
/// timeout Y expires X's list: exactly ONE LIST_EXPIRED record (naming B, not `pending_all`) and exactly ONE WARN naming
/// X, B in hex, `pending_all` false and the key range "the whole bucket"; X stays Fenced with its list empty; from the
/// next pass B serves at all three barriers, and the remove is allowed. Later passes write and warn nothing more.
#[test]
fn q163_b_a_dead_members_buckets_serve_again_after_the_timeout_with_one_record_and_one_warn() {
    use super::bench_ack::{cross_node_barrier, read_barrier};
    use nv_stx_cp_019_tikv_metadata::lb_adapter::method as m;
    use nv_stx_metadata::records::cluster_membership::{AdminStep, removed_record};
    use nv_stx_rpc::proto::exec as px;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_time()
        .build()
        .unwrap();
    let map = Arc::new(Map::default());
    let (ya, yl, yj, yr, seen_at) = y_beside_a_released_listing_x(&map);
    let (x, b, c) = (id(0x51), bucket_of(0x42), bucket_of(0x43));
    let scope = nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x22; 16]).unwrap(),
    };
    let get = px::target_identity::Kind::Read(px::ReadTarget {
        key: b"k".to_vec(),
        ..Default::default()
    });
    let served = |bucket: nv_stx_types::id::BucketId| {
        [
            rt.block_on(ya.meta_barrier(
                m::RESOLVE_READ,
                &resolve_read(bucket, b"k"),
                Duration::from_millis(50),
            )),
            read_barrier(&ya, Some(&get), Some(bucket), &scope),
            cross_node_barrier(&ya, &scope, bucket),
        ]
    };
    let timeout = super::membership::DEFAULT_UNBLOCK_AFTER_MS;
    assert_eq!(timeout, 86_400_000, "the product default is 24 h");
    let removal = || {
        let (r, _) = map.record.lock().unwrap().clone().unwrap();
        removed_record(Some(&r), x.as_bytes())
    };
    // DENY: before the timeout
    let (_, events) = super::tests::captured(|| {
        for at in [seen_at + 1, seen_at + timeout / 2, seen_at + timeout - 1] {
            map.now_ms.store(at, Ordering::SeqCst);
            let _ = renew_and_join(&yl, &yr, Some(&yj));
            assert_eq!(
                served(b),
                [false; 3],
                "DENY at {at}: B served before the timeout"
            );
            assert_eq!(served(c), [true; 3], "C refused at {at}");
        }
    });
    assert_eq!(yl.unblocks().0, 0);
    assert!(
        map.expiries.lock().unwrap().is_empty(),
        "a record before the timeout"
    );
    assert!(unblock_warns(&events).is_empty(), "{events}");
    assert_eq!(
        removal(),
        AdminStep::StillListed,
        "Remove before the timeout"
    );
    // ALLOW: at the timeout, then two more passes
    let (_, events) = super::tests::captured(|| {
        map.now_ms.store(seen_at + timeout, Ordering::SeqCst);
        let _ = renew_and_join(&yl, &yr, Some(&yj));
        for _ in 0..2 {
            let _ = renew_and_join(&yl, &yr, Some(&yj));
        }
    });
    assert_eq!(
        *map.expiries.lock().unwrap(),
        vec![(x, vec![*b.as_bytes()], false)],
        "exactly one record, naming B"
    );
    let (n, report) = yl.unblocks();
    assert_eq!(n, 1);
    let report = report.unwrap();
    assert_eq!(
        (
            report.victim,
            report.buckets.clone(),
            report.all,
            report.audit_seq
        ),
        (x, vec![*b.as_bytes()], false, 1)
    );
    let warns = unblock_warns(&events);
    assert_eq!(warns.len(), 1, "exactly one WARN: {events}");
    let hex_b: String = b.as_bytes().iter().map(|v| format!("{v:02x}")).collect();
    for want in [
        hex_b.as_str(),
        "key_range=\"the whole bucket\"",
        "pending_all=false",
        "audit_status=\"LIST_EXPIRED\"",
        x.to_text().as_str(),
    ] {
        assert!(warns[0].contains(want), "{want} missing: {}", warns[0]);
    }
    let fenced = own_of(&map, x);
    assert_eq!(fenced.member_state(), MemberState::Fenced);
    assert!(!fenced.lists_pending(), "the list expired");
    assert_eq!(served(b), [true; 3], "ALLOW after the timeout: B refused");
    assert_eq!(served(c), [true; 3]);
    assert!(
        matches!(removal(), AdminStep::Write(_)),
        "Remove after the expiry"
    );
}

/// q163 = B: a member that returns before the timeout resolves as before and no loss is recorded. X's new process
/// (lease generation 2: a new lease row, as its rejoin writes; its start replay settled) rejoins Joining over its Fenced
/// entry beside Y, so the same pass demotes it and clears its flag and list itself, and B serves on Y. Y's later passes,
/// long past the timeout, find no Fenced listing member: no LIST_EXPIRED record, no WARN, no report.
#[test]
fn q163_b_a_member_that_returns_before_the_timeout_resolves_with_no_loss_record() {
    use super::bench_ack::{BenchAck, cross_node_barrier};
    let map = Arc::new(Map::default());
    let (ya, yl, yj, yr, seen_at) = y_beside_a_released_listing_x(&map);
    let (x, b) = (id(0x51), bucket_of(0x42));
    let scope = nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x22; 16]).unwrap(),
    };
    let timeout = super::membership::DEFAULT_UNBLOCK_AFTER_MS;
    map.now_ms.store(seen_at + timeout / 2, Ordering::SeqCst);
    let _ = renew_and_join(&yl, &yr, Some(&yj));
    // X returns: its rejoin's new lease row, then its join over the Fenced entry carries the list
    map.rows.lock().unwrap().insert(
        *x.as_bytes(),
        MemberLease {
            node: x.as_bytes().to_vec(),
            instance: vec![9; 16],
            generation: 2,
            renew_seq: 0,
            ttl_ms: 20_000,
            renew_ms: 5_000,
            fenced_at_generation: 0,
        },
    );
    let (_xa, xl, xj) = listing_node(&map, x, 9, Arc::new(BenchAck::default()));
    // its start replay left nothing pending: it may rejoin over its Fenced entry (as `serve.rs` sets it)
    xl.allow_rejoin(super::bench_replay::FinalCounts::default());
    let xr = GenRows::at(2);
    let (renewal, events) = super::tests::captured(|| renew_and_join(&xl, &xr, Some(&xj)));
    let back = own_of(&map, x);
    assert_eq!(
        back.member_state(),
        MemberState::Joining,
        "X's return did not join: {renewal:?} joined={} {events}",
        xl.joined()
    );
    // X's start settled (nothing pending), and it joined beside Y: the same pass demotes it and clears its own flag
    // and list (its own CAS), so the list is resolved by the member itself
    let resolved = back;
    assert!(
        !resolved.windowless_acks && !resolved.lists_pending(),
        "{resolved:?}"
    );
    // long past the timeout: Y finds nothing to expire
    let (_, events) = super::tests::captured(|| {
        for at in [seen_at + timeout, seen_at + 2 * timeout] {
            map.now_ms.store(at, Ordering::SeqCst);
            let _ = renew_and_join(&yl, &yr, Some(&yj));
        }
    });
    assert!(map.expiries.lock().unwrap().is_empty(), "a loss record");
    assert_eq!(yl.unblocks().0, 0);
    assert!(unblock_warns(&events).is_empty(), "{events}");
    assert!(
        cross_node_barrier(&ya, &scope, b),
        "B refused after X resolved"
    );
}

/// q163 = B, idempotence. A record with X Fenced and listing B, Y and W Active, X silent. Y's expiry commits but its
/// answer is lost (a crash after the commit): one record, and Y reports nothing (no WARN: the durable record is the
/// report). Y's retry (its next pass, fresh read) finds no listing member; Y's retry over the revision it read is
/// `Changed`; W, a second member observing the same silence over the old revision, gets `Changed`, and over the new
/// one finds nothing: no duplicate record, no WARN, and the record ends exactly as one clean expiry leaves it.
#[test]
fn q163_b_a_crash_during_the_expiry_or_a_second_member_writes_no_duplicate() {
    use nv_stx_metadata::records::cluster_membership::expired_list_record;
    let (x, y, w) = (id(0x51), id(0x52), id(0x53));
    let b = bucket_of(0x42);
    let member = |n: u8, s: MemberState| Member {
        node: vec![n; 16],
        state: s as i32,
        instance_generation: 1,
        protocol: MEMBERSHIP_PROTOCOL,
        fenced_at_generation: u64::from(s == MemberState::Fenced),
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
    };
    let listed = record(vec![
        Member {
            windowless_acks: true,
            pending_buckets: vec![b.as_bytes().to_vec()],
            ..member(0x51, MemberState::Fenced)
        },
        member(0x52, MemberState::Active),
        member(0x53, MemberState::Active),
    ]);
    let map = Arc::new(Map::default());
    *map.record.lock().unwrap() = Some((listed.clone(), 9));
    stale_row(&map, x);
    let node = |n: NodeId, inst: u8| {
        Arc::new(WriterLease::new(true, n, [inst; 16], 20_000, 5_000).require_join())
    };
    let (yl, wl) = (node(y, 8), node(w, 9));
    let j = Join {
        unblock_after: Duration::from_millis(super::membership::DEFAULT_UNBLOCK_AFTER_MS),
        ..product_join(&map)
    };
    let stored = map.read().unwrap().unwrap();
    // both observe the silence from 0; at the timeout Y commits and loses the answer
    map.now_ms.store(0, Ordering::SeqCst);
    super::membership::unblock_pass(&yl, &j, &stored);
    super::membership::unblock_pass(&wl, &j, &stored);
    map.now_ms.store(
        super::membership::DEFAULT_UNBLOCK_AFTER_MS,
        Ordering::SeqCst,
    );
    map.expire_unknown.store(true, Ordering::SeqCst);
    let (_, events) = super::tests::captured(|| {
        super::membership::unblock_pass(&yl, &j, &stored);
        // Y's retry over the revision it read, and W over the same old read: Changed
        super::membership::unblock_pass(&yl, &j, &stored);
        super::membership::unblock_pass(&wl, &j, &stored);
        // both over a fresh read: nothing lists any more
        let fresh = map.read().unwrap().unwrap();
        super::membership::unblock_pass(&yl, &j, &fresh);
        super::membership::unblock_pass(&wl, &j, &fresh);
    });
    assert_eq!(
        *map.expiries.lock().unwrap(),
        vec![(x, vec![*b.as_bytes()], false)],
        "exactly one record"
    );
    assert_eq!((yl.unblocks().0, wl.unblocks().0), (0, 0));
    assert!(unblock_warns(&events).is_empty(), "{events}");
    assert_eq!(
        map.read().unwrap().unwrap(),
        (expired_list_record(&listed, x.as_bytes()).unwrap(), 10),
        "the record ends as one clean expiry leaves it"
    );
}
