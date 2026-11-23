//! S6.23 membership slices M1 and M2 (`membership`, `writer_lease`, `node_window`) over in-memory ports: the record is
//! created from the seed once under a race, this process's own entry is Joining before its first one-sync ack, and a
//! ONE-holder bed node holds its lease and lists its bucket before its first ack.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_cp_019_tikv_metadata::authority::{MemberActivity, ReleaseOutcome};
use nv_stx_cp_019_tikv_metadata::membership_audit::ReleaseAuditIds;
use nv_stx_errors::{ErrorCode, NvStxError, md};
use nv_stx_metadata::records::cluster_membership::{
    ClusterMembership, Member, MemberState, check_own_change, check_release, released_record,
};
use nv_stx_metadata::records::member_lease::MemberLease;
use nv_stx_metadata::records::node_window::NodeWindow;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, NamespaceId, NodeId, TenantId};

use super::bench_ack::{BenchAck, object_meta_gate, starts_window};
use super::membership::{
    FLOOR_TARGET, Join, MEMBERSHIP_PROTOCOL, MembershipPort, join_once, joined_record,
};
use super::node_window::{NodeWindows, WindowClock};
use super::node_window_tests::MapPort;
use super::writer_lease::{
    DEFAULT_RENEW_MS, DEFAULT_TTL_MS, LeaseCas, LeasePort, Renewal, WriterLease, renew_and_join,
};

const X: [u8; 16] = [0x58; 16];
const Y: [u8; 16] = [0x59; 16];
const Z: [u8; 16] = [0x5A; 16];

fn id(n: [u8; 16]) -> NodeId {
    NodeId::from_bytes(n).unwrap()
}

/// A clock that moves only when slept on.
#[derive(Default)]
struct Clock(Mutex<Duration>);

impl WindowClock for Clock {
    fn now(&self) -> Duration {
        *self.0.lock().unwrap()
    }
    fn sleep(&self, d: Duration) {
        *self.0.lock().unwrap() += d;
    }
}

/// The ClusterMembership record in memory under CP-019's rules: a revision CAS (`MD_CONFLICT`) and the own-entry rule
/// (`MD_SCOPE_VIOLATION`), nothing written on either.
#[derive(Default)]
struct Record {
    rec: Mutex<Option<(ClusterMembership, u64)>>,
    /// The next reads answer "no record" (a read that raced another node's create).
    stale: Mutex<usize>,
    /// Every read and write fails with this code (the store unavailable).
    fail: Mutex<Option<ErrorCode>>,
    /// Committed creations (writes expecting no record).
    creates: AtomicUsize,
    conflicts: AtomicUsize,
    /// S6.23 M4: the other members' MemberLease rows.
    leases: Mutex<BTreeMap<[u8; 16], MemberLease>>,
    /// S6.23 M4: the next committed write answers an error (an ambiguous commit).
    lose_answer: Mutex<bool>,
    /// S6.23 M6a: TiKV time (ms) and the members' window rows (one namespace) with their revisions.
    now_ms: Mutex<u64>,
    windows: Mutex<BTreeMap<[u8; 16], (NodeWindow, u64)>>,
    /// S6.23 M6b-1: the infrastructure audit stream, one (victim, epoch, N, event ID) per committed release, seq =
    /// index + 1; and whether its head is at the mutation-floor (a release then writes nothing).
    audit: Mutex<Vec<AuditRow>>,
    audit_full: Mutex<bool>,
}

/// One record of the in-memory infrastructure stream: (member, cluster epoch, N, event ID).
type AuditRow = (NodeId, u64, usize, [u8; 16]);

impl Record {
    fn get(&self) -> (ClusterMembership, u64) {
        self.rec.lock().unwrap().clone().expect("a record")
    }
}

impl MembershipPort for Record {
    fn read(&self) -> Result<Option<(ClusterMembership, u64)>, NvStxError> {
        if let Some(c) = *self.fail.lock().unwrap() {
            return Err(NvStxError::builder(c).build());
        }
        let mut stale = self.stale.lock().unwrap();
        if *stale > 0 {
            *stale -= 1;
            return Ok(None);
        }
        Ok(self.rec.lock().unwrap().clone())
    }

    fn put(
        &self,
        writer: NodeId,
        expected: Option<u64>,
        new: &ClusterMembership,
    ) -> Result<u64, NvStxError> {
        if let Some(c) = *self.fail.lock().unwrap() {
            return Err(NvStxError::builder(c).build());
        }
        let mut rec = self.rec.lock().unwrap();
        if rec.as_ref().map(|(_, r)| *r) != expected {
            self.conflicts.fetch_add(1, Ordering::SeqCst);
            return Err(NvStxError::builder(md::MD_CONFLICT).build());
        }
        check_own_change(rec.as_ref().map(|(r, _)| r), new, writer.as_bytes())
            .map_err(NvStxError::from)?;
        nv_stx_metadata::records::publication::encode_body(new).map_err(NvStxError::from)?;
        let revision = expected.unwrap_or(0) + 1;
        if expected.is_none() {
            self.creates.fetch_add(1, Ordering::SeqCst);
        }
        *rec = Some((new.clone(), revision));
        if std::mem::take(&mut *self.lose_answer.lock().unwrap()) {
            return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
        }
        Ok(revision)
    }

    fn leases(&self, nodes: &[NodeId]) -> Result<Vec<Option<MemberLease>>, NvStxError> {
        if let Some(c) = *self.fail.lock().unwrap() {
            return Err(NvStxError::builder(c).build());
        }
        let rows = self.leases.lock().unwrap();
        Ok(nodes
            .iter()
            .map(|n| rows.get(n.as_bytes()).cloned())
            .collect())
    }

    // a lease row's revision is its renew_seq + 1 here (each renewal writes it once)
    fn activity(&self, nodes: &[NodeId]) -> Result<(u64, Vec<MemberActivity>), NvStxError> {
        if let Some(c) = *self.fail.lock().unwrap() {
            return Err(NvStxError::builder(c).build());
        }
        let (rows, wins) = (self.leases.lock().unwrap(), self.windows.lock().unwrap());
        let acts = nodes
            .iter()
            .map(|n| MemberActivity {
                lease: rows.get(n.as_bytes()).map(|r| (r.clone(), r.renew_seq + 1)),
                windows: vec![wins.get(n.as_bytes()).cloned()],
            })
            .collect();
        Ok((*self.now_ms.lock().unwrap(), acts))
    }

    // CP-019's `release_apply` rule over the in-memory rows
    fn release(
        &self,
        writer: NodeId,
        victim: NodeId,
        expected: u64,
        seen: &MemberActivity,
        ids: &ReleaseAuditIds,
    ) -> Result<ReleaseOutcome, NvStxError> {
        let now = self.activity(&[victim])?.1.remove(0);
        let mut rec = self.rec.lock().unwrap();
        let (old, rev) = rec.clone().expect("a record");
        if rev != expected || now.revisions() != seen.revisions() {
            return Ok(ReleaseOutcome::Changed);
        }
        // the per-victim rule over the rows read here, never the observer's word
        if !nv_stx_cp_019_tikv_metadata::authority::release_allowed(
            old.created_on_empty,
            now.lease.is_some(),
            now.windows.iter().any(Option::is_some),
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
        // S6.23 M6b-1: the stream at its mutation-floor refuses the whole release
        if *self.audit_full.lock().unwrap() {
            return Err(NvStxError::builder(nv_stx_errors::tel::TEL_AUDIT_RESERVE_FULL).build());
        }
        *rec = Some((new.clone(), rev + 1));
        if let Some(r) = self.leases.lock().unwrap().get_mut(victim.as_bytes()) {
            r.fenced_at_generation = r.generation;
            r.renew_seq += 1;
        }
        let mut pending_buckets = 0;
        if let Some((w, wrev)) = self.windows.lock().unwrap().get_mut(victim.as_bytes()) {
            pending_buckets = w.buckets.len();
            *w = w.settled_by_release(w.s + 1);
            *wrev += 1;
        }
        let mut audit = self.audit.lock().unwrap();
        audit.push((
            victim,
            new.cluster_epoch,
            pending_buckets,
            *ids.event_id.as_bytes(),
        ));
        Ok(ReleaseOutcome::Released {
            cluster_epoch: new.cluster_epoch,
            pending_buckets,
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
        let mut rec = self.rec.lock().unwrap();
        let (out, new) = nv_stx_cp_019_tikv_metadata::authority::pending_bucket_step(
            rec.as_ref().map(|(r, rev)| (r, *rev)),
            writer.as_bytes(),
            bucket.as_bytes(),
            expected,
        )?;
        if let Some(new) = new {
            *rec = Some((new, expected + 1));
        }
        Ok(out)
    }
}

impl Record {
    /// `node`'s lease row written (acquired, or renewed once more) by its holder.
    fn renew(&self, node: [u8; 16]) {
        let mut rows = self.leases.lock().unwrap();
        let r = rows.entry(node).or_insert_with(|| MemberLease {
            node: node.to_vec(),
            instance: vec![0xB7; 16],
            generation: 1,
            renew_seq: 0,
            ttl_ms: DEFAULT_TTL_MS,
            renew_ms: DEFAULT_RENEW_MS,
            fenced_at_generation: 0,
        });
        r.renew_seq += 1;
    }
}

/// A metadata store that grants every write of the lease row at `generation`.
struct Grant(u64);

impl LeasePort for Grant {
    fn acquire(&self, _: NodeId, _: [u8; 16], _: u32, _: u32) -> Result<LeaseCas, NvStxError> {
        Ok(LeaseCas::Written {
            generation: self.0,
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
        Ok(LeaseCas::Written {
            generation,
            revision: 2,
            took_over: false,
        })
    }
}

fn join(port: &Arc<Record>, holders: &[[u8; 16]], empty: bool) -> Join {
    Join {
        port: Arc::clone(port) as Arc<dyn MembershipPort>,
        holders: holders.iter().copied().map(id).collect(),
        empty,
        create: true,
        release_after: T,
        unblock_after: Duration::from_millis(super::membership::DEFAULT_UNBLOCK_AFTER_MS),
        pending: None,
        windowless: None,
        demote: None,
    }
}

/// S6.23 M6a: T in these tests (the floor).
const T: Duration = Duration::from_secs(60);

/// The lease `start_lease` installs on a bed (required on any number of nodes, S6.23 M1; held for an ack only once
/// joined, M2), on a fake clock, set on a one-sync `BenchAck`.
fn bed_lease(node: [u8; 16], clock: &Arc<Clock>) -> (Arc<BenchAck>, Arc<WriterLease>) {
    let lease = Arc::new(
        WriterLease::with_clock(
            true,
            id(node),
            [0xA1; 16],
            DEFAULT_TTL_MS,
            DEFAULT_RENEW_MS,
            Arc::clone(clock) as Arc<dyn WindowClock>,
        )
        .require_join(),
    );
    let ack = object_meta_gate(None, true).expect("one-sync");
    ack.set_lease(Arc::clone(&lease));
    (ack, lease)
}

fn bucket(n: u8) -> BucketId {
    BucketId::from_bytes([n; 16]).unwrap()
}

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
}

/// M2, the record from the seed (pure): every holder once, Declared-seeded, this node Joining at its generation and
/// protocol; a node the seed does not name adds itself; over a stored record only this node's entry changes; nothing
/// to write when this node is already Joining at its generation and protocol.
#[test]
fn s623_m2_the_joined_record_is_the_seed_with_only_this_nodes_entry_written() {
    let created = joined_record(None, id(X), 4, &[id(Y), id(X), id(Y)], true).unwrap();
    // q162 C2 (L2): created at floor 2; the Declared-seeded Y (protocol 0) keeps it below this binary's protocol
    assert_eq!(
        (
            created.cluster_epoch,
            created.protocol_floor,
            created.created_on_empty
        ),
        (
            1,
            nv_stx_metadata::records::cluster_membership::WINDOWLESS_PROTOCOL,
            true
        )
    );
    assert_eq!(created.members.len(), 2, "each holder once");
    let y = created.member(&Y).unwrap();
    assert_eq!(
        (y.member_state(), y.instance_generation, y.protocol),
        (MemberState::DeclaredSeeded, 0, 0)
    );
    let x = created.member(&X).unwrap();
    assert_eq!(
        (x.member_state(), x.instance_generation, x.protocol),
        (MemberState::Joining, 4, MEMBERSHIP_PROTOCOL)
    );
    assert!(check_own_change(None, &created, &X).is_ok());
    // a node outside the seed (declared by the config it started from) adds itself
    let z = joined_record(Some(&created), id(Z), 1, &[], false).unwrap();
    assert_eq!(z.members.len(), 3);
    assert_eq!(z.member(&Z).unwrap().member_state(), MemberState::Joining);
    assert!(check_own_change(Some(&created), &z, &Z).is_ok());
    assert!(
        joined_record(None, id(Z), 1, &[id(X)], false)
            .unwrap()
            .member(&Z)
            .is_some()
    );
    // already Joining at this generation and protocol: nothing to write; a restart's next generation rewrites it
    assert!(joined_record(Some(&created), id(X), 4, &[], true).is_none());
    let next = joined_record(Some(&created), id(X), 5, &[], true).unwrap();
    assert_eq!(next.member(&X).unwrap().instance_generation, 5);
    assert_eq!(next.member(&Y), created.member(&Y), "Y's entry untouched");
}

/// M2 race: Y and X both start on an empty store and both find no record. Y's creation commits; X's creation, built on
/// its stale read, is refused `MD_CONFLICT` with nothing written, and X re-reads and joins over Y's record. ALLOW:
/// one creation, both nodes Joining, every other field as Y created it. DENY: a second creation never commits.
#[test]
fn s623_m2_the_record_is_created_from_the_seed_once_under_a_race() {
    let store = Arc::new(Record::default());
    let clock = Clock::default();
    let seed = [X, Y];
    join_once(&join(&store, &seed, true), id(Y), 3, &clock).unwrap();
    let (by_y, rev) = store.get();
    assert_eq!(rev, 1);
    // X's first read raced Y's create
    *store.stale.lock().unwrap() = 1;
    join_once(&join(&store, &seed, true), id(X), 7, &clock).unwrap();
    assert_eq!(store.creates.load(Ordering::SeqCst), 1, "created once");
    assert_eq!(
        store.conflicts.load(Ordering::SeqCst),
        1,
        "the loser's creation was refused"
    );
    assert!(
        clock.now() > Duration::ZERO,
        "the loser backed off before it re-read"
    );
    let (rec, rev) = store.get();
    assert_eq!(rev, 2);
    assert_eq!(rec.members.len(), 2);
    assert_eq!(rec.member(&Y), by_y.member(&Y), "Y's entry as Y wrote it");
    let x = rec.member(&X).unwrap();
    assert_eq!(
        (x.member_state(), x.instance_generation),
        (MemberState::Joining, 7)
    );
    assert_eq!(
        (rec.cluster_epoch, rec.protocol_floor, rec.created_on_empty),
        (1, FLOOR_TARGET, true)
    );
    // a join that keeps losing gives up after its bounded attempts (MD_CONFLICT), never loops
    *store.stale.lock().unwrap() = 100;
    let e = join_once(&join(&store, &seed, true), id(Z), 1, &clock).unwrap_err();
    assert_eq!(e.code(), md::MD_CONFLICT);
}

/// M2 DENY: before this process's own entry is Joining, its one-sync PUTs take no place (two-sync, counted), even with
/// the lease row written: before any pass, and after a pass whose join failed (the store unavailable, or the own-entry
/// rule refusing a Fenced node's rewrite). ALLOW: the next pass joins (its entry Joining at the lease generation and
/// [`MEMBERSHIP_PROTOCOL`]) and the PUT takes its place.
#[test]
fn s623_m2_own_entry_is_joining_before_the_first_one_sync_ack() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let j = join(&store, &[X, Y], false);
    let (ack, lease) = bed_lease(X, &clock);
    assert!(ack.admit(bucket(1), b"k").is_none(), "no lease, no entry");
    // the lease row is written but the store refuses the join
    *store.fail.lock().unwrap() = Some(md::MD_QUORUM_UNAVAILABLE);
    assert_eq!(
        renew_and_join(&lease, &Grant(6), Some(&j)),
        Renewal::Renewed
    );
    assert!(!lease.joined());
    assert!(
        ack.admit(bucket(1), b"k").is_none(),
        "DENY: no own Joining entry yet"
    );
    assert_eq!(ack.no_lease_count(), 2, "counted");
    assert!(store.rec.lock().unwrap().is_none());
    // ALLOW: the next pass joins; the entry carries this process's lease generation
    *store.fail.lock().unwrap() = None;
    assert_eq!(
        renew_and_join(&lease, &Grant(6), Some(&j)),
        Renewal::Renewed
    );
    assert!(lease.joined());
    let (rec, _) = store.get();
    let x = rec.member(&X).unwrap();
    assert_eq!(
        (x.member_state(), x.instance_generation, x.protocol),
        (MemberState::Joining, 6, MEMBERSHIP_PROTOCOL)
    );
    assert_eq!(
        rec.member(&Y).unwrap().member_state(),
        MemberState::DeclaredSeeded
    );
    assert!(
        ack.admit(bucket(1), b"k").is_some(),
        "ALLOW: joined and leased"
    );
    // DENY: a node whose own entry is Fenced never rejoins by its own write (M8), so it never acks one-sync
    let fenced = Arc::new(Record::default());
    let mut rec = rec.clone();
    let y_entry = rec
        .members
        .iter_mut()
        .find(|m| m.node.as_slice() == Y)
        .unwrap();
    y_entry.state = MemberState::Fenced as i32;
    *fenced.rec.lock().unwrap() = Some((rec, 9));
    let (ack_y, lease_y) = bed_lease(Y, &clock);
    let jy = join(&fenced, &[X, Y], false);
    assert_eq!(
        renew_and_join(&lease_y, &Grant(2), Some(&jy)),
        Renewal::Renewed
    );
    assert!(!lease_y.joined());
    assert!(ack_y.admit(bucket(1), b"k").is_none());
    assert_eq!(fenced.get().1, 9, "nothing written");
}

/// M1 (universal participation), a ONE-holder bed: the node starts its window (no single-node exemption), holds its
/// lease and joins, and its first one-sync PUT lists its bucket in a committed row before the PUT's order is read: a
/// second node's barrier reading the same rows refuses the bucket while the PUT is pending (DENY stale), and passes once
/// its place is released and the row rewritten (ALLOW). DENY: before the lease and the join, no place is taken.
#[test]
fn s623_m1_a_one_holder_node_leases_and_lists_before_its_first_ack() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (ack, lease) = bed_lease(X, &clock);
    assert!(starts_window(&ack, 1), "a one-holder bed starts its window");
    let map = Arc::new(MapPort::with(|_| {}));
    let w = Arc::new(NodeWindows::new(id(X), Arc::clone(&map) as _));
    w.ready();
    ack.set_window(Arc::clone(&w));
    assert!(ack.admit(bucket(1), b"k").is_none(), "DENY: no lease yet");
    assert_eq!(
        renew_and_join(&lease, &Grant(1), Some(&join(&store, &[X], true))),
        Renewal::Renewed
    );
    assert_eq!(store.get().0.members.len(), 1);
    let ticket = ack
        .admit(bucket(1), b"k")
        .expect("leased and joined: a place");
    assert!(w.ensure_listed(&ns(), bucket(1), &*ack));
    let (row, _) = map.row(&ns()).expect("a committed row");
    assert_eq!(row.buckets, vec![bucket(1).as_bytes().to_vec()]);
    // a second node reading the same rows: the pending PUT's bucket is held there
    let y = NodeWindows::new(id(Y), Arc::clone(&map) as _);
    y.ready();
    assert!(!y.hold_for(&ns(), bucket(1), Duration::ZERO, &|_| {}));
    // published and released: the next rewrite settles the row past the reader's arrival
    ack.finish(&ticket);
    w.tick(&*ack, std::time::Instant::now() + Duration::from_secs(3600));
    assert!(y.hold_for(&ns(), bucket(1), Duration::ZERO, &|_| {}));
}

/// S6.23 M3 (c): every `writer-lease` pass reads the membership record into the advisory count
/// (`WriterLease::ack_members`): Joining, Active, Draining and Declared-seeded entries count, Declared-api, Drained,
/// Fenced and Removed do not. DENY: before the first pass, and after a pass whose read fails, there is no count (the
/// advertise check then fails closed).
#[test]
fn s623_m3_the_lease_thread_caches_the_records_ack_capable_members() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (_ack, lease) = bed_lease(X, &clock);
    assert_eq!(lease.ack_members(), None, "no pass yet");
    let j = join(&store, &[X, Y], false);
    assert_eq!(
        renew_and_join(&lease, &Grant(1), Some(&j)),
        Renewal::Renewed
    );
    assert_eq!(lease.ack_members(), Some(2), "X Joining, Y Declared-seeded");
    {
        let mut rec = store.rec.lock().unwrap();
        let (r, _) = rec.as_mut().unwrap();
        for (n, state) in [
            (0x61u8, MemberState::Active),
            (0x62, MemberState::Draining),
            (0x63, MemberState::DeclaredApi),
            (0x64, MemberState::Drained),
            (0x65, MemberState::Fenced),
            (0x66, MemberState::Removed),
        ] {
            r.members.push(Member {
                state: state as i32,
                ..Member::seeded([n; 16])
            });
        }
    }
    assert_eq!(
        renew_and_join(&lease, &Grant(1), Some(&j)),
        Renewal::Renewed
    );
    assert_eq!(lease.ack_members(), Some(4), "+ Active and Draining only");
    *store.fail.lock().unwrap() = Some(md::MD_QUORUM_UNAVAILABLE);
    renew_and_join(&lease, &Grant(1), Some(&j));
    assert_eq!(
        lease.ack_members(),
        None,
        "an unreadable record clears the count"
    );
}

/// The window `start_window` builds on a bed: its barrier gated on `lease` (S6.23 M4), set on `ack`.
fn gated_window(ack: &BenchAck, lease: &Arc<WriterLease>) -> Arc<NodeWindows> {
    let w = Arc::new(NodeWindows::new(
        id(X),
        Arc::new(MapPort::with(|_| {})) as _,
    ));
    w.ready();
    w.gate_on(Arc::clone(lease));
    ack.set_window(Arc::clone(&w));
    w
}

fn state_of(store: &Record, node: [u8; 16]) -> MemberState {
    store.get().0.member(&node).unwrap().member_state()
}

/// S6.23 M4: a lone node (the record names only itself) goes Joining -> Active in one pass and is never gated: its
/// cross-node barrier passes. Active stays Active (no further write) across the next renewals.
#[test]
fn s623_m4_a_lone_node_goes_active_in_one_pass_and_serves() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (ack, lease) = bed_lease(X, &clock);
    let w = gated_window(&ack, &lease);
    assert!(
        lease.cross_node_gated(),
        "DENY: not judged before the first pass"
    );
    assert!(!w.hold_for(&ns(), bucket(1), Duration::ZERO, &|_| {}));
    let j = join(&store, &[X], true);
    assert_eq!(
        renew_and_join(&lease, &Grant(3), Some(&j)),
        Renewal::Renewed
    );
    assert!(lease.active());
    let (rec, rev) = store.get();
    let x = rec.member(&X).unwrap();
    assert_eq!(
        (x.member_state(), x.instance_generation, x.protocol),
        (MemberState::Active, 3, MEMBERSHIP_PROTOCOL)
    );
    assert_eq!(lease.serving_refusal(), None);
    assert!(w.hold_for(&ns(), bucket(1), Duration::ZERO, &|_| {}));
    assert!(super::bench_ack::cross_node_barrier(&ack, &ns(), bucket(1)));
    renew_and_join(&lease, &Grant(3), Some(&j));
    assert_eq!(store.get().1, rev, "Active stays Active: nothing written");
}

/// S6.23 M4 DENY: a Declared-seeded member with no live lease (UNKNOWN) keeps the joiner Joining, and the joiner's
/// cross-node barrier (read, DELETE, Complete) answers refused, naming the member; a lease row seen only once is not
/// live, nor one that stopped changing for a TTL on this node's clock. ALLOW: once the member's lease row changes
/// between two reads it is no longer UNKNOWN (reads serve), and once it also joined at the protocol floor the joiner
/// CASes Active.
#[test]
fn s623_m4_an_unknown_seeded_member_keeps_the_joiner_joining_and_its_reads_refused() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (ack, lease) = bed_lease(X, &clock);
    let w = gated_window(&ack, &lease);
    let j = join(&store, &[X, Y], false);
    assert_eq!(
        renew_and_join(&lease, &Grant(1), Some(&j)),
        Renewal::Renewed
    );
    assert!(lease.joined());
    assert_eq!(state_of(&store, X), MemberState::Joining);
    assert!(!lease.active());
    assert_eq!(lease.serving_refusal(), Some(vec![id(Y)]), "Y named");
    assert!(!w.fast_pass(&ns(), bucket(1)));
    assert!(!w.hold_for(&ns(), bucket(1), Duration::ZERO, &|_| {}));
    assert!(
        !super::bench_ack::cross_node_barrier(&ack, &ns(), bucket(1)),
        "DENY: the read answers 503"
    );
    // Y's row seen once: its age is unknown, still UNKNOWN
    store.renew(Y);
    renew_and_join(&lease, &Grant(1), Some(&j));
    assert_eq!(lease.serving_refusal(), Some(vec![id(Y)]));
    // Y renews, but this node reads again only after a TTL: the write may be a TTL old, still UNKNOWN
    store.renew(Y);
    clock.sleep(Duration::from_millis(u64::from(DEFAULT_TTL_MS)));
    renew_and_join(&lease, &Grant(1), Some(&j));
    assert_eq!(lease.serving_refusal(), Some(vec![id(Y)]));
    // ALLOW: Y's row changes between two reads less than a TTL apart: live, so Y is no longer UNKNOWN
    store.renew(Y);
    clock.sleep(Duration::from_millis(u64::from(DEFAULT_RENEW_MS)));
    renew_and_join(&lease, &Grant(1), Some(&j));
    assert_eq!(lease.serving_refusal(), None);
    assert!(
        super::bench_ack::cross_node_barrier(&ack, &ns(), bucket(1)),
        "ALLOW: served"
    );
    assert!(
        !lease.active(),
        "Y Declared-seeded carries no protocol: not Active yet"
    );
    assert_eq!(state_of(&store, X), MemberState::Joining);
    // Y stops renewing for a TTL: not live, UNKNOWN again
    clock.sleep(Duration::from_millis(u64::from(DEFAULT_TTL_MS)));
    renew_and_join(&lease, &Grant(1), Some(&j));
    assert_eq!(lease.serving_refusal(), Some(vec![id(Y)]));
    // ALLOW: Y joins (its own entry Joining at the protocol) and renews: X CASes Active
    join_once(&join(&store, &[X, Y], false), id(Y), 2, &*clock).unwrap();
    store.renew(Y);
    renew_and_join(&lease, &Grant(1), Some(&j));
    assert!(lease.active());
    assert_eq!(state_of(&store, X), MemberState::Active);
    assert_eq!(state_of(&store, Y), MemberState::Joining);
    assert!(super::bench_ack::cross_node_barrier(&ack, &ns(), bucket(1)));
}

/// S6.23 M4: an Active CAS whose answer is lost is decided by the next pass's read (Active, no second write); a
/// failed lease read is not Active that pass (fail closed: refused, unjudged).
#[test]
fn s623_m4_an_ambiguous_active_cas_and_a_failed_lease_read() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (_ack, lease) = bed_lease(X, &clock);
    let j = join(&store, &[X, Y], false);
    renew_and_join(&lease, &Grant(4), Some(&j));
    join_once(&j, id(Y), 2, &*clock).unwrap();
    store.renew(Y);
    renew_and_join(&lease, &Grant(4), Some(&j));
    store.renew(Y);
    *store.lose_answer.lock().unwrap() = true;
    renew_and_join(&lease, &Grant(4), Some(&j));
    assert_eq!(state_of(&store, X), MemberState::Active, "committed");
    assert!(!lease.active(), "its answer was lost");
    let rev = store.get().1;
    renew_and_join(&lease, &Grant(4), Some(&j));
    assert!(lease.active(), "the next read decides");
    assert_eq!(store.get().1, rev);
    // a fresh process of X, with the store failing every read: not Active, not judged
    let (_ack2, lease2) = bed_lease(X, &clock);
    *store.fail.lock().unwrap() = Some(md::MD_QUORUM_UNAVAILABLE);
    renew_and_join(&lease2, &Grant(5), Some(&j));
    assert!(!lease2.active());
    assert_eq!(lease2.serving_refusal(), Some(Vec::new()));
}

/// S6.23 M4 (pure): Fenced, Removed, Drained and Declared-api members never block Active; a Joining, Active or
/// Draining member blocks without a live lease or below the protocol floor, and only a Declared-seeded one with no
/// live lease is UNKNOWN.
#[test]
fn s623_m4_the_active_check_by_member_state() {
    use super::membership::{active_check, lease_subjects};
    let entry = |n: [u8; 16], state: MemberState, protocol: u32| Member {
        state: state as i32,
        instance_generation: u64::from(protocol != 0),
        protocol,
        ..Member::seeded(n)
    };
    let rec = |others: Vec<Member>| ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: MEMBERSHIP_PROTOCOL,
        created_on_empty: false,
        members: [
            vec![entry(X, MemberState::Joining, MEMBERSHIP_PROTOCOL)],
            others,
        ]
        .concat(),
    };
    let none = std::collections::BTreeSet::new();
    let passing = rec(vec![
        entry(Y, MemberState::Fenced, 0),
        entry(Z, MemberState::Removed, 0),
        entry([0x61; 16], MemberState::Drained, 1),
        entry([0x62; 16], MemberState::DeclaredApi, 0),
    ]);
    let c = active_check(&passing, id(X), &none);
    assert!(c.active && c.unknown.is_empty());
    assert!(lease_subjects(&passing, id(X)).is_empty(), "no lease read");
    for state in [
        MemberState::Joining,
        MemberState::Active,
        MemberState::Draining,
    ] {
        let r = rec(vec![entry(Y, state, MEMBERSHIP_PROTOCOL)]);
        let c = active_check(&r, id(X), &none);
        assert!(
            !c.active && c.unknown.is_empty(),
            "{state:?} without a live lease"
        );
        let live: std::collections::BTreeSet<[u8; 16]> = [Y].into_iter().collect();
        assert!(active_check(&r, id(X), &live).active, "{state:?} live");
        let mut high = r.clone();
        high.protocol_floor = MEMBERSHIP_PROTOCOL + 1;
        assert!(
            !active_check(&high, id(X), &live).active,
            "{state:?} below the floor"
        );
    }
    let seeded = rec(vec![entry(Y, MemberState::DeclaredSeeded, 0)]);
    assert_eq!(active_check(&seeded, id(X), &none).unknown, vec![id(Y)]);
    let live: std::collections::BTreeSet<[u8; 16]> = [Y].into_iter().collect();
    let c = active_check(&seeded, id(X), &live);
    assert!(!c.active && c.unknown.is_empty(), "live but never joined");
}

/// S6.23 M7: a record whose protocol floor is above this binary's: the process neither joins nor acks one-sync (DENY),
/// writes nothing, logs one ERROR, and its cross-node reads are refused as with an unreadable record.
#[test]
fn s623_m7_a_protocol_floor_above_the_binary_refuses_join_and_ack() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    *store.rec.lock().unwrap() = Some((
        ClusterMembership {
            cluster_epoch: 1,
            protocol_floor: MEMBERSHIP_PROTOCOL + 1,
            created_on_empty: false,
            members: vec![Member::seeded(X), Member::seeded(Y)],
        },
        5,
    ));
    let (ack, lease) = bed_lease(X, &clock);
    let w = gated_window(&ack, &lease);
    let j = join(&store, &[X, Y], false);
    let err = join_once(&j, id(X), 1, &*clock).unwrap_err();
    assert_eq!(err.code(), md::MD_SCHEMA_TOO_NEW);
    assert_eq!(
        renew_and_join(&lease, &Grant(1), Some(&j)),
        Renewal::Renewed
    );
    assert!(!lease.joined() && !lease.active());
    assert!(lease.protocol_refused(), "the ERROR line's flag");
    assert!(ack.admit(bucket(1), b"k").is_none(), "DENY: two-sync");
    assert_eq!(store.get().1, 5, "nothing written");
    assert_eq!(lease.serving_refusal(), Some(Vec::new()));
    assert!(!w.hold_for(&ns(), bucket(1), Duration::ZERO, &|_| {}));
}

/// S6.23 M6a: one pass of X at TiKV time `ms`.
fn pass_at(store: &Record, lease: &WriterLease, j: &Join, ms: u64) {
    *store.now_ms.lock().unwrap() = ms;
    assert_eq!(renew_and_join(lease, &Grant(3), Some(j)), Renewal::Renewed);
}

fn t_ms() -> u64 {
    u64::try_from(T.as_millis()).unwrap()
}

/// S6.23 M6a (R2 q136): on a `created_on_empty` cluster a seeded member that never boots keeps X Joining with its reads
/// refused until T has passed on TiKV time (DENY: not released at T - 1 ms), then X releases it with no operator step
/// (Fenced at generation 0, the epoch + 1, one PROVISIONAL loss report with N = 0), goes Active and serves.
#[test]
fn s623_m6a_a_never_booted_seed_is_released_after_t_and_the_peer_goes_active() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (ack, lease) = bed_lease(X, &clock);
    let w = gated_window(&ack, &lease);
    let j = join(&store, &[X, Y], true);
    pass_at(&store, &lease, &j, 1_000);
    assert_eq!(lease.serving_refusal(), Some(vec![id(Y)]));
    pass_at(&store, &lease, &j, 1_000 + t_ms() - 1);
    assert_eq!(
        state_of(&store, Y),
        MemberState::DeclaredSeeded,
        "DENY: not before T"
    );
    assert!(!super::bench_ack::cross_node_barrier(
        &ack,
        &ns(),
        bucket(1)
    ));
    pass_at(&store, &lease, &j, 1_000 + t_ms());
    let (rec, _) = store.get();
    let y = rec.member(&Y).unwrap();
    assert_eq!(
        (y.member_state(), y.fenced_at_generation, rec.cluster_epoch),
        (MemberState::Fenced, 0, 2)
    );
    let (n, report) = lease.releases();
    assert_eq!(n, 1);
    let report = report.unwrap();
    assert_eq!(
        (report.victim, report.cluster_epoch, report.pending_buckets),
        (id(Y), 2, 0)
    );
    assert_eq!(super::membership::LossReport::STATUS, "PROVISIONAL");
    // S6.23 M6b-1: the report names the durable record the release committed: the stream's one row, seq 1
    let audit = store.audit.lock().unwrap().clone();
    assert_eq!(report.audit_seq, 1);
    assert_eq!(audit.len(), 1);
    assert_eq!((audit[0].0, audit[0].1, audit[0].2), (id(Y), 2, 0));
    pass_at(&store, &lease, &j, 2_000 + t_ms());
    assert!(lease.active(), "Active with no operator step");
    assert!(w.hold_for(&ns(), bucket(1), Duration::ZERO, &|_| {}));
    assert!(super::bench_ack::cross_node_barrier(&ack, &ns(), bucket(1)));
    assert_eq!(store.audit.lock().unwrap().len(), 1, "no second record");
}

/// S6.23 M6b-1 (nv-stx3's condition): DENY: with the infrastructure audit stream at its mutation-floor the release is
/// refused `TEL_AUDIT_RESERVE_FULL` and nothing changes (the seed stays Declared-seeded, no loss report, no record, a
/// fresh event ID minted per attempt); ALLOW: once the stream has room, the next pass releases it with its record.
#[test]
fn s623_m6b1_a_release_at_the_audit_floor_changes_nothing() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    *store.audit_full.lock().unwrap() = true;
    let (_ack, lease) = bed_lease(X, &clock);
    let j = join(&store, &[X, Y], true);
    pass_at(&store, &lease, &j, 1_000);
    pass_at(&store, &lease, &j, 1_000 + t_ms());
    pass_at(&store, &lease, &j, 2_000 + t_ms());
    assert_eq!(state_of(&store, Y), MemberState::DeclaredSeeded);
    assert_eq!(
        lease.releases().0,
        0,
        "no loss report for a refused release"
    );
    assert!(store.audit.lock().unwrap().is_empty());
    *store.audit_full.lock().unwrap() = false;
    pass_at(&store, &lease, &j, 3_000 + t_ms());
    assert_eq!(state_of(&store, Y), MemberState::Fenced);
    let (n, report) = lease.releases();
    assert_eq!((n, report.unwrap().audit_seq), (1, 1));
    assert_eq!(store.audit.lock().unwrap().len(), 1);
}

/// S6.23 M6a DENY: a member that keeps heartbeating (its lease row renewed, or only its window row rewritten, or its
/// entry rejoined at a new generation) is never released, however long it runs; ALLOW: a crashed one (lease and row
/// unchanged for T) is released, its lease row fenced at its generation, its window row settled, N = its listed
/// buckets.
#[test]
fn s623_m6a_a_heartbeating_member_is_never_released_and_a_silent_one_is() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (_ack, lease) = bed_lease(X, &clock);
    let j = join(&store, &[X, Y], true);
    pass_at(&store, &lease, &j, 0);
    join_once(&j, id(Y), 2, &*clock).unwrap();
    store.renew(Y);
    let row = |seq: u64| NodeWindow {
        node: Y.to_vec(),
        s: 10 + seq,
        mark: 5,
        buckets: vec![vec![1; 16], vec![2; 16]],
        epoch: 1,
        seen: 0,
        features: 0,
    };
    store.windows.lock().unwrap().insert(Y, (row(0), 1));
    let mut ms = 0;
    for k in 0..10u64 {
        ms += t_ms() / 2 + 1;
        if k < 5 {
            store.renew(Y);
        } else {
            let mut w = store.windows.lock().unwrap();
            let e = w.get_mut(&Y).unwrap();
            *e = (row(k), e.1 + 1);
        }
        pass_at(&store, &lease, &j, ms);
        assert_eq!(state_of(&store, Y), MemberState::Joining, "DENY at {k}");
    }
    assert_eq!(lease.releases().0, 0);
    // Y crashes: nothing changes for T
    pass_at(&store, &lease, &j, ms + 1);
    pass_at(&store, &lease, &j, ms + 1 + t_ms());
    let y = store.get().0.member(&Y).unwrap().clone();
    assert_eq!(
        (
            y.member_state(),
            y.fenced_at_generation,
            y.instance_generation
        ),
        (MemberState::Fenced, 1, 2)
    );
    assert_eq!(store.leases.lock().unwrap()[&Y].fenced_at_generation, 1);
    let (w, _) = store.windows.lock().unwrap()[&Y].clone();
    assert!(
        w.buckets.is_empty()
            && w.features & nv_stx_metadata::records::node_window::NODE_WINDOW_DEPARTED != 0
    );
    assert_eq!(lease.releases().1.unwrap().pending_buckets, 2);
}

/// S6.23 M6a, the decided per-victim rule (XO MAJOR, nv-stx3 option 2) on a record NOT `created_on_empty` (the bed
/// source names its namespaces, as every normal bed's does): the observer's filter, and the store's release decides it
/// again over what it reads.
#[test]
fn s623_m6a_the_per_victim_rule_both_ways() {
    use super::membership::release_allowed;
    assert!(release_allowed(true, false, true, false));
    assert!(
        release_allowed(false, true, true, false) && release_allowed(false, false, false, false)
    );
    assert!(!release_allowed(false, false, true, false));
    // q162 option A: a member declaring windowless acks is never released
    assert!(
        !release_allowed(true, true, false, true) && !release_allowed(false, true, false, true)
    );
}

/// S6.23 M6a XO test (1): a named-namespace bed (record `created_on_empty` false) whose seeded member never booted (no
/// lease row, no window row) releases it after T (DENY: not at T - 1 ms), and the peer goes Active and serves.
#[test]
fn s623_m6a_a_named_namespace_bed_releases_a_never_booted_seed_and_goes_active() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (ack, lease) = bed_lease(X, &clock);
    let w = gated_window(&ack, &lease);
    let j = join(&store, &[X, Y], false);
    pass_at(&store, &lease, &j, 1_000);
    assert!(!store.get().0.created_on_empty);
    pass_at(&store, &lease, &j, 1_000 + t_ms() - 1);
    assert_eq!(
        state_of(&store, Y),
        MemberState::DeclaredSeeded,
        "DENY: not before T"
    );
    pass_at(&store, &lease, &j, 1_000 + t_ms());
    assert_eq!(state_of(&store, Y), MemberState::Fenced);
    assert_eq!(lease.releases().0, 1);
    pass_at(&store, &lease, &j, 2_000 + t_ms());
    assert!(lease.active(), "Active with no operator step");
    assert!(w.hold_for(&ns(), bucket(1), Duration::ZERO, &|_| {}));
}

/// S6.23 M6a XO test (2) DENY: on a named-namespace bed a member with a window row from before and no lease row (a
/// possible pre-protocol writer) is never released, however long it stays silent (4 T), and the peer stays Joining;
/// the store's own rule refuses it too when asked directly (`NotAllowed`, nothing written).
#[test]
fn s623_m6a_a_member_with_window_rows_and_no_lease_is_never_released() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (_ack, lease) = bed_lease(X, &clock);
    let j = join(&store, &[X, Y], false);
    let row = NodeWindow {
        node: Y.to_vec(),
        s: 10,
        mark: 5,
        buckets: vec![vec![1; 16]],
        epoch: 1,
        seen: 0,
        features: 0,
    };
    store.windows.lock().unwrap().insert(Y, (row, 1));
    for k in 0..5 {
        pass_at(&store, &lease, &j, k * t_ms());
    }
    assert_eq!(state_of(&store, Y), MemberState::DeclaredSeeded);
    assert_eq!(lease.releases().0, 0);
    assert!(!lease.active());
    let (_, rev) = store.get();
    let seen = store.activity(&[id(Y)]).unwrap().1.remove(0);
    let ids = ReleaseAuditIds {
        event_id: nv_stx_types::id::AuditEventId::from_bytes([0xA7; 16]).unwrap(),
        occurred_ns: 1,
    };
    assert_eq!(
        store.release(id(X), id(Y), rev, &seen, &ids).unwrap(),
        ReleaseOutcome::NotAllowed
    );
    assert_eq!(store.get().1, rev, "nothing written");
    assert!(store.audit.lock().unwrap().is_empty(), "no record");
}

/// S6.23 M6a XO test (3) ALLOW: on a named-namespace bed an M-aware member (its lease row seen, its window row present)
/// that goes silent for T is released: its lease row fenced, its window row settled.
#[test]
fn s623_m6a_an_m_aware_member_on_a_named_namespace_bed_is_released() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (_ack, lease) = bed_lease(X, &clock);
    let j = join(&store, &[X, Y], false);
    pass_at(&store, &lease, &j, 0);
    join_once(&j, id(Y), 2, &*clock).unwrap();
    store.renew(Y);
    let row = NodeWindow {
        node: Y.to_vec(),
        s: 10,
        mark: 5,
        buckets: vec![vec![1; 16]],
        epoch: 1,
        seen: 0,
        features: 0,
    };
    store.windows.lock().unwrap().insert(Y, (row, 1));
    pass_at(&store, &lease, &j, 1);
    pass_at(&store, &lease, &j, 1 + t_ms());
    assert_eq!(state_of(&store, Y), MemberState::Fenced);
    assert_eq!(store.leases.lock().unwrap()[&Y].fenced_at_generation, 1);
    assert!(store.windows.lock().unwrap()[&Y].0.buckets.is_empty());
    assert_eq!(lease.releases().1.unwrap().pending_buckets, 1);
}

/// S6.23 M6a (R2, B2): T's config rule: the floor, and above the self-fence bound L = TTL - 1 s plus 10 s.
#[test]
fn s623_m6a_release_after_floor_and_self_fence_bound() {
    use super::membership::{check_release_after, self_fence_bound_ms};
    assert_eq!(self_fence_bound_ms(DEFAULT_TTL_MS), 19_000);
    assert!(check_release_after(60_000, DEFAULT_TTL_MS).is_ok());
    assert!(check_release_after(59_999, DEFAULT_TTL_MS).is_err());
    assert!(check_release_after(68_000, 58_999).is_ok());
    assert!(check_release_after(67_999, 58_999).is_err());
    // q150 P3-2: the floor itself is 60 s, and nothing below it is taken
    assert_eq!(super::membership::RELEASE_AFTER_MIN_MS, 60_000);
    assert!(check_release_after(0, DEFAULT_TTL_MS).is_err());
}

/// A lease row its release fenced: the acquire answers Fenced; the rejoin takes generation 6 and records the FINAL
/// count it was given (S6.23 M6b-2), or, with `no_final`, answers CP-019's refusal when no PROVISIONAL exists.
#[derive(Default)]
struct FencedRow {
    no_final: bool,
    finals: Mutex<Vec<crate::exec::bench_replay::FinalCounts>>,
}

impl LeasePort for FencedRow {
    fn acquire(&self, _: NodeId, _: [u8; 16], _: u32, _: u32) -> Result<LeaseCas, NvStxError> {
        Ok(LeaseCas::Fenced)
    }
    fn renew(
        &self,
        _: NodeId,
        _: [u8; 16],
        g: u64,
        _: Option<u64>,
    ) -> Result<LeaseCas, NvStxError> {
        Ok(LeaseCas::Written {
            generation: g,
            revision: 9,
            took_over: false,
        })
    }
    fn rejoin(
        &self,
        _: NodeId,
        _: [u8; 16],
        _: u32,
        _: u32,
        counts: crate::exec::bench_replay::FinalCounts,
    ) -> Result<LeaseCas, NvStxError> {
        if self.no_final {
            return Err(NvStxError::builder(nv_stx_errors::err::ERR_FAILED_PREREQUISITE).build());
        }
        self.finals.lock().unwrap().push(counts);
        Ok(LeaseCas::Written {
            generation: 6,
            revision: 8,
            took_over: true,
        })
    }
}

/// S6.23 M6a/M6b-2, the return of a released node (step 5): a start that left a record fenced (a failed withdrawal, no
/// `allow_rejoin`) stops for good as C1 (DENY: never joined, never acks, its entry stays Fenced, no FINAL asked). With
/// its replay's counts (S6.23 XO design B: `allow_rejoin` of 4 held, 2 superseded, 3 dropped, 1 unresolved), it
/// re-acquires at a new generation with exactly one FINAL carrying exactly those four counts and CASes its own entry
/// Fenced -> Joining at it (M4 then runs as for any joiner). DENY (nv-stx3's
/// ruling): when CP-019 has no PROVISIONAL to finish (`ERR_FAILED_PREREQUISITE`), nothing is written and the process
/// stops for good, its entry still Fenced.
#[test]
fn s623_m6b2_a_released_node_rejoins_with_one_final_or_stops() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let j = join(&store, &[X, Y], true);
    join_once(&j, id(Y), 2, &*clock).unwrap();
    join_once(&j, id(X), 5, &*clock).unwrap();
    let (rec, rev) = store.get();
    *store.rec.lock().unwrap() = Some((released_record(&rec, &X, 5).unwrap(), rev + 1));
    let fenced = FencedRow::default();
    let (ack, held) = bed_lease(X, &clock);
    assert_eq!(renew_and_join(&held, &fenced, Some(&j)), Renewal::Fenced);
    assert!(!held.joined() && ack.admit(bucket(1), b"k").is_none());
    assert_eq!(state_of(&store, X), MemberState::Fenced);
    assert!(fenced.finals.lock().unwrap().is_empty(), "no FINAL asked");
    let lease = || {
        Arc::new(
            WriterLease::with_clock(
                true,
                id(X),
                [0xA2; 16],
                DEFAULT_TTL_MS,
                DEFAULT_RENEW_MS,
                Arc::clone(&clock) as Arc<dyn WindowClock>,
            )
            .require_join(),
        )
    };
    // DENY: no PROVISIONAL to finish: stops for good
    let counts = crate::exec::bench_replay::FinalCounts {
        late_published: 4,
        superseded: 2,
        dropped: 3,
        held_unresolved: 1,
    };
    let lost = lease();
    lost.allow_rejoin(counts);
    let refusing = FencedRow {
        no_final: true,
        ..FencedRow::default()
    };
    assert_eq!(renew_and_join(&lost, &refusing, Some(&j)), Renewal::Fenced);
    assert_eq!(renew_and_join(&lost, &refusing, Some(&j)), Renewal::Lost);
    assert!(!lost.joined() && !lost.held_for_ack());
    assert_eq!(
        lost.acquired(),
        Some(false),
        "no second pass: kept for the next start"
    );
    assert_eq!(state_of(&store, X), MemberState::Fenced);
    // ALLOW: one FINAL with the replay's count, then the join
    let lease = lease();
    lease.allow_rejoin(counts);
    assert_eq!(lease.acquired(), None, "not acquired before its rejoin");
    assert_eq!(renew_and_join(&lease, &fenced, Some(&j)), Renewal::Renewed);
    assert_eq!(
        *fenced.finals.lock().unwrap(),
        vec![counts],
        "exactly one FINAL"
    );
    assert_eq!(lease.acquired(), Some(true), "the second pass may run");
    assert!(lease.joined());
    let x = store.get().0.member(&X).unwrap().clone();
    assert_eq!(
        (
            x.member_state(),
            x.instance_generation,
            x.fenced_at_generation
        ),
        (MemberState::Joining, 6, 0)
    );
}

/// S6.23 M9-2b: the administrator's change of `node`'s entry to `state` (epoch + `bump`), as CP-019 commits it: the
/// next revision, outside the own-entry rule.
fn admin_sets(store: &Record, node: [u8; 16], state: MemberState, bump: u64) {
    let mut rec = store.rec.lock().unwrap();
    let (mut r, rev) = rec.clone().expect("a record");
    r.cluster_epoch += bump;
    let m = r
        .members
        .iter_mut()
        .find(|m| m.node.as_slice() == node)
        .unwrap();
    m.state = state as i32;
    *rec = Some((r, rev + 1));
}

/// S6.23 M9-2b (pure, and over the own-entry rule; the SEAM-03 owner's condition 2): a restart over an
/// administrator's Draining entry keeps it Draining at the new generation, never Joining; over Drained, Drained; at the
/// same generation there is nothing to write. DENY: the pre-M9-2b form (Joining over Draining) is refused
/// `MD_SCOPE_VIOLATION` with nothing written.
#[test]
fn s623_m9_2b_a_restart_over_an_admin_drain_stays_draining() {
    let clock = Clock::default();
    let store = Arc::new(Record::default());
    join_once(&join(&store, &[X, Y], false), id(X), 3, &clock).unwrap();
    join_once(&join(&store, &[X, Y], false), id(Y), 2, &clock).unwrap();
    admin_sets(&store, X, MemberState::Draining, 1);
    let (draining, rev) = store.get();
    for (state, want) in [
        (MemberState::Draining, MemberState::Draining),
        (MemberState::Drained, MemberState::Drained),
    ] {
        let mut stored = draining.clone();
        stored.members[0].state = state as i32;
        let next = joined_record(Some(&stored), id(X), 6, &[], false).unwrap();
        let x = next.member(&X).unwrap();
        assert_eq!(
            (x.member_state(), x.instance_generation, x.protocol),
            (want, 6, MEMBERSHIP_PROTOCOL)
        );
        assert_eq!(next.cluster_epoch, stored.cluster_epoch);
        assert!(joined_record(Some(&next), id(X), 6, &[], false).is_none());
    }
    // DENY: the old restart (X Joining over its Draining entry) writes nothing
    let mut undo = draining.clone();
    undo.members[0].state = MemberState::Joining as i32;
    undo.members[0].instance_generation = 6;
    let e = store.put(id(X), Some(rev), &undo).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    assert_eq!(store.get().1, rev);
    // ALLOW: the restart's join keeps Draining at generation 6
    join_once(&join(&store, &[X, Y], false), id(X), 6, &clock).unwrap();
    let x = store.get().0.member(&X).unwrap().clone();
    assert_eq!(
        (x.member_state(), x.instance_generation),
        (MemberState::Draining, 6)
    );
}

/// S6.23 M9-2b (plan §3; the SEAM-03 owner's conditions 3a and 3b). A joined X holds one admitted one-sync PUT; the
/// administrator drains it. DENY: from the pass that reads Draining, X admits no new one-sync PUT (two-sync, counted),
/// and it never marks itself Drained while a PUT admitted before the flag is unpublished, nor on the pass that first
/// set the flag, nor on a pass whose renewal failed; a CAS over a stale read conflicts and writes nothing. ALLOW: the
/// next renewed pass after the PUT finished CASes X Draining -> Drained at the revision it read, nothing else moving.
#[test]
fn s623_m9_2b_a_drained_node_marks_itself_only_once_nothing_is_pending() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (ack, lease) = bed_lease(X, &clock);
    let mut j = join(&store, &[X, Y], false);
    let counted = Arc::clone(&ack);
    j.pending = Some(Arc::new(move || counted.pending_all()));
    assert_eq!(
        renew_and_join(&lease, &Grant(6), Some(&j)),
        Renewal::Renewed
    );
    assert!(lease.joined());
    let early = ack.admit(bucket(1), b"k").expect("ALLOW before the drain");
    admin_sets(&store, X, MemberState::Draining, 1);
    // the pass that reads Draining sets the flag and writes nothing
    assert_eq!(
        renew_and_join(&lease, &Grant(6), Some(&j)),
        Renewal::Renewed
    );
    assert!(lease.draining());
    let n = ack.no_lease_count();
    assert!(
        ack.admit(bucket(1), b"k2").is_none(),
        "DENY: no new one-sync PUT"
    );
    assert_eq!(ack.no_lease_count(), n + 1, "counted");
    assert_eq!(
        ack.pending_all(),
        1,
        "the PUT admitted before the flag is counted"
    );
    let draining_rev = store.get().1;
    // a renewed pass with the PUT still unpublished: not Drained
    assert_eq!(
        renew_and_join(&lease, &Grant(6), Some(&j)),
        Renewal::Renewed
    );
    assert_eq!(
        store.get().0.member(&X).unwrap().member_state(),
        MemberState::Draining
    );
    ack.finish(&early);
    assert_eq!(ack.pending_all(), 0);
    // a CAS over a stale read conflicts and writes nothing (the next pass re-reads)
    let stale = (store.get().0, draining_rev - 1);
    super::membership::drain_pass(&lease, &j, &stale, true);
    assert_eq!(store.get().1, draining_rev);
    assert!(store.conflicts.load(Ordering::SeqCst) >= 1);
    // a pass whose renewal failed does not mark it either
    super::membership::drain_pass(&lease, &j, &store.get(), false);
    assert_eq!(store.get().1, draining_rev);
    // ALLOW: the next renewed pass, nothing pending: Drained at the next revision, every other field kept
    let before = store.get().0;
    assert_eq!(
        renew_and_join(&lease, &Grant(6), Some(&j)),
        Renewal::Renewed
    );
    let (after, rev) = store.get();
    assert_eq!(rev, draining_rev + 1);
    let mut want = before.clone();
    want.members[0].state = MemberState::Drained as i32;
    assert_eq!(after, want);
    // Drained stays: later passes write nothing more
    assert_eq!(
        renew_and_join(&lease, &Grant(6), Some(&j)),
        Renewal::Renewed
    );
    assert_eq!(store.get().1, rev);
}

/// S6.23 M9-2b: a node with no pending count to read (`Join::pending` `None`) never marks itself Drained (fail closed),
/// and the flag is set on the very first pass after a restart over Draining, before its first one-sync ack.
#[test]
fn s623_m9_2b_without_a_pending_count_nothing_is_drained_and_a_restart_is_draining_at_once() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let c = Clock::default();
    join_once(&join(&store, &[X, Y], false), id(X), 3, &c).unwrap();
    join_once(&join(&store, &[X, Y], false), id(Y), 2, &c).unwrap();
    admin_sets(&store, X, MemberState::Draining, 1);
    let (ack, lease) = bed_lease(X, &clock);
    let j = join(&store, &[X, Y], false);
    assert_eq!(
        renew_and_join(&lease, &Grant(6), Some(&j)),
        Renewal::Renewed
    );
    assert!(lease.joined() && lease.draining());
    assert!(
        ack.admit(bucket(1), b"k").is_none(),
        "DENY: draining from the first ack on"
    );
    for _ in 0..3 {
        assert_eq!(
            renew_and_join(&lease, &Grant(6), Some(&j)),
            Renewal::Renewed
        );
    }
    let x = store.get().0.member(&X).unwrap().clone();
    assert_eq!(
        (x.member_state(), x.instance_generation),
        (MemberState::Draining, 6)
    );
}

/// S6.23 M9-2b (the SEAM-03 owner's condition 4b): a removed node that is still running never acks again. ALLOW: a
/// joined X admits a one-sync PUT. DENY: once its entry is Removed, the next pass loses its lease for good (no admit,
/// `held_for_ack` false, the thread's next pass is `Lost`), and a restart's join over the tombstone is refused
/// `MD_SCOPE_VIOLATION` with nothing written.
#[test]
fn s623_m9_2b_a_removed_node_still_running_never_acks_again() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (ack, lease) = bed_lease(X, &clock);
    let j = join(&store, &[X, Y], false);
    assert_eq!(
        renew_and_join(&lease, &Grant(6), Some(&j)),
        Renewal::Renewed
    );
    assert!(ack.admit(bucket(1), b"k").is_some(), "ALLOW: joined");
    admin_sets(&store, X, MemberState::Removed, 0);
    assert_eq!(
        renew_and_join(&lease, &Grant(6), Some(&j)),
        Renewal::Renewed
    );
    assert!(!lease.held_for_ack());
    assert!(ack.admit(bucket(1), b"k2").is_none());
    assert_eq!(renew_and_join(&lease, &Grant(6), Some(&j)), Renewal::Lost);
    assert!(!lease.held_for_ack(), "never again");
    let rev = store.get().1;
    let e = join_once(&j, id(X), 7, &*clock).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    assert_eq!(store.get().1, rev);
}

// ---- SKEW-STALE-READ: the SEAM-03 co-owners' conditions (nv-stx 1-5, Q3; nv-stx5 Q2 (b), Q3) ----

/// A windowless (product) `Join` over `store` (a product start's: it seeds or adds itself), with its gate and settled
/// check set on `ack` as `serve.rs` sets them.
fn windowless_join(store: &Arc<Record>, ack: &Arc<BenchAck>) -> Join {
    let weak = Arc::downgrade(ack);
    let w = Arc::new(super::membership::Windowless {
        gate: super::membership::PeerGate::unread(),
        flaggable: true,
        settled: Arc::new(move || weak.upgrade().is_some_and(|a| a.windowless_settled())),
        list: super::membership::PendingList::default(),
    });
    // q162 C2: the listing port, as `start_lease` sets it
    w.list
        .set_port(Arc::clone(store) as Arc<dyn MembershipPort>);
    ack.set_windowless(Arc::clone(&w));
    let a = Arc::clone(ack);
    Join {
        pending: Some(Arc::new(move || a.pending_all())),
        windowless: Some(w),
        demote: Some(super::bench_ack::demote_hook(ack)),
        ..join(store, &[], false)
    }
}

/// nv-stx5 Q2 (b): two windowless processes find the record absent at once. The flag is decided at the CAS revision
/// and decided again on the retry: exactly one entry declares windowless acks (the creator's, the sole member then);
/// the loser re-reads, sees the winner Joining, and joins without the flag.
#[test]
fn skew_two_sole_joins_on_an_empty_record_give_exactly_one_flag() {
    let store = Arc::new(Record::default());
    let clock = Clock::default();
    let (ya, _) = bed_lease(Y, &Arc::new(Clock::default()));
    let (xa, _) = bed_lease(X, &Arc::new(Clock::default()));
    let y = super::membership::join_once_as(&windowless_join(&store, &ya), id(Y), 3, &clock, true)
        .unwrap();
    // X's first read raced Y's create
    *store.stale.lock().unwrap() = 1;
    let x = super::membership::join_once_as(&windowless_join(&store, &xa), id(X), 7, &clock, true)
        .unwrap();
    assert_eq!(store.conflicts.load(Ordering::SeqCst), 1, "X's create lost");
    let (rec, _) = store.get();
    assert_eq!(rec.protocol_floor, FLOOR_TARGET);
    assert!(rec.member(&Y).unwrap().windowless_acks, "the creator, sole");
    assert!(!rec.member(&X).unwrap().windowless_acks, "the loser");
    assert!(y.windowless && !x.windowless);
}

/// nv-stx condition 5: a window-keeping process (a bed's `Join`, `windowless` `None`) never sets the flag, sole or not;
/// a windowless one sets it only as the sole ack-capable member of a record at floor 2 (a Declared-api entry, which
/// never ran, does not count; a Declared-seeded one, which may be a process from before the protocol, does).
#[test]
fn skew_only_a_sole_windowless_join_at_floor_2_sets_the_flag() {
    use super::membership::joined_record_as;
    let own = |r: &ClusterMembership| r.member(&X).unwrap().windowless_acks;
    // window-keeping: never
    let store = Arc::new(Record::default());
    join_once(&join(&store, &[X], true), id(X), 1, &Clock::default()).unwrap();
    assert!(!own(&store.get().0), "a bed join set the flag");
    assert!(!own(&joined_record_as(
        None,
        id(X),
        1,
        &[X].map(id),
        true,
        false
    )
    .unwrap()));
    // windowless: sole -> set; a Declared-api other -> still sole; a seeded or joined other -> not set
    assert!(own(&joined_record_as(
        None,
        id(X),
        1,
        &[X].map(id),
        true,
        true
    )
    .unwrap()));
    let with = |m: Member, floor: u32| ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: floor,
        created_on_empty: false,
        members: vec![m],
    };
    let api = with(Member::declared_api(Y), MEMBERSHIP_PROTOCOL);
    assert!(own(&joined_record_as(
        Some(&api),
        id(X),
        1,
        &[],
        false,
        true
    )
    .unwrap()));
    let seeded = with(Member::seeded(Y), MEMBERSHIP_PROTOCOL);
    assert!(!own(&joined_record_as(
        Some(&seeded),
        id(X),
        1,
        &[],
        false,
        true
    )
    .unwrap()));
    // q162 C2 (L2): a sole join lifts a floor-1 record to FLOOR_TARGET (3; S4.32 S5a: never this binary's protocol 4)
    // first (no member that may hold an ack runs below it), so the flag is never set under floor 2: it is set at floor 3
    let low = with(Member::declared_api(Y), 1);
    let raised = joined_record_as(Some(&low), id(X), 1, &[], false, true).unwrap();
    assert_eq!(raised.protocol_floor, FLOOR_TARGET);
    assert!(own(&raised));
}

/// nv-stx condition 4 and Q3 (pure, `peer_gate_of`, then the gate itself). ALLOW: no other member flagged -> Clear;
/// a Fenced (or Removed, Drained) member with the flag left on leaves the gate Clear (its acks are the release's to
/// account for, M6b). DENY: an ack-capable member flagged -> Blocked, naming it; this node's own entry missing (a record
/// deleted or re-created), Removed or Fenced -> Unread, so a Clear gate reverts (a sole node of a fresh record could
/// be windowless again).
#[test]
fn skew_the_read_gate_follows_the_record_and_reverts_to_unread_without_its_own_entry() {
    use super::membership::{GateState, PeerGate, peer_gate_of};
    let mine = Member {
        state: MemberState::Active as i32,
        instance_generation: 2,
        protocol: MEMBERSHIP_PROTOCOL,
        ..Member::seeded(X)
    };
    let flagged = |s: MemberState| Member {
        state: s as i32,
        instance_generation: 4,
        protocol: MEMBERSHIP_PROTOCOL,
        fenced_at_generation: if s == MemberState::Fenced { 4 } else { 0 },
        windowless_acks: true,
        ..Member::seeded(Y)
    };
    let rec = |members: Vec<Member>| ClusterMembership {
        cluster_epoch: 2,
        protocol_floor: MEMBERSHIP_PROTOCOL,
        created_on_empty: false,
        members,
    };
    let gate = PeerGate::unread();
    let apply = |r: &ClusterMembership| {
        let (g, b) = peer_gate_of(r, id(X));
        gate.set(g, &b);
        (g, b)
    };
    assert_eq!(apply(&rec(vec![mine.clone()])).0, GateState::Clear);
    assert!(gate.clear());
    for s in [
        MemberState::Fenced,
        MemberState::Removed,
        MemberState::Drained,
    ] {
        assert_eq!(
            apply(&rec(vec![mine.clone(), flagged(s)])).0,
            GateState::Clear,
            "{s:?} with the flag"
        );
    }
    for s in [
        MemberState::Joining,
        MemberState::Active,
        MemberState::Draining,
    ] {
        assert_eq!(
            apply(&rec(vec![mine.clone(), flagged(s)])),
            (GateState::Blocked, vec![id(Y)]),
            "{s:?} with the flag"
        );
        assert!(!gate.clear());
    }
    assert_eq!(apply(&rec(vec![mine.clone()])).0, GateState::Clear);
    // a Clear gate reverts without this node's own ack-capable entry
    for own in [
        None,
        Some(MemberState::Removed),
        Some(MemberState::Fenced),
        Some(MemberState::DeclaredApi),
    ] {
        let members = own
            .map(|s| Member {
                state: s as i32,
                fenced_at_generation: if s == MemberState::Fenced { 2 } else { 0 },
                ..if s == MemberState::DeclaredApi {
                    Member::declared_api(X)
                } else {
                    mine.clone()
                }
            })
            .into_iter()
            .collect();
        assert_eq!(apply(&rec(members)).0, GateState::Unread, "own {own:?}");
        assert!(!gate.clear());
        assert_eq!(apply(&rec(vec![mine.clone()])).0, GateState::Clear);
    }
}

/// A lease row whose renewals all fail (the node cut off from TiKV); the first acquire is granted.
struct Partitioned;

impl LeasePort for Partitioned {
    fn acquire(&self, _: NodeId, _: [u8; 16], _: u32, _: u32) -> Result<LeaseCas, NvStxError> {
        Ok(LeaseCas::Written {
            generation: 1,
            revision: 1,
            took_over: false,
        })
    }
    fn renew(
        &self,
        _: NodeId,
        _: [u8; 16],
        _: u64,
        _: Option<u64>,
    ) -> Result<LeaseCas, NvStxError> {
        Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build())
    }
}

/// nv-stx5 Q3 (i): a windowless node's acks are bounded by its writer lease. X joins alone and answers one-sync; then
/// it is cut off (every renewal fails, so it never sees a joiner and never demotes). DENY: once its own clock passes
/// the lease's TTL less the ack margin, it answers no PUT one-sync, so a member released after T (> L) never had a
/// windowless ack outstanding past L. ALLOW: within the TTL it still answers one-sync.
#[test]
fn skew_a_partitioned_windowless_node_stops_one_sync_within_its_lease() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (ack, lease) = bed_lease(X, &clock);
    let j = windowless_join(&store, &ack);
    assert_eq!(
        renew_and_join(&lease, &Grant(1), Some(&j)),
        Renewal::Renewed
    );
    assert!(store.get().0.member(&X).unwrap().windowless_acks);
    let t = ack.admit(bucket(1), b"k").expect("alone: one-sync");
    ack.finish(&t);
    // cut off: renewals fail; within the TTL the lease still holds
    assert_eq!(
        renew_and_join(&lease, &Partitioned, Some(&j)),
        Renewal::Failed
    );
    clock.sleep(Duration::from_millis(u64::from(DEFAULT_TTL_MS) / 2));
    let t = ack.admit(bucket(1), b"k2").expect("within the TTL");
    ack.finish(&t);
    // past ttl - ACK_MARGIN on its own clock: no one-sync answer
    clock.sleep(Duration::from_millis(u64::from(DEFAULT_TTL_MS)));
    let _ = renew_and_join(&lease, &Partitioned, Some(&j));
    assert!(!lease.held_for_ack());
    assert!(
        ack.admit(bucket(1), b"k3").is_none(),
        "a cut-off windowless node answered one-sync past its lease"
    );
}

/// nv-stx Q4 (C8d/C10 pin): a windowless node keeps no NodeWindow rows, so its Complete never takes one-sync, whatever
/// the cross-node barrier says (`one_sync_membership(window: false, _)` is false).
#[test]
fn skew_a_windowless_node_completes_two_sync() {
    assert!(!super::complete_sync::one_sync_membership(false, true));
    assert!(!super::complete_sync::one_sync_membership(false, false));
}

/// The S6.24 demotion WARN lines in `text` (`BenchAck::demote_lifted`).
fn demote_warns(text: &str) -> usize {
    text.lines()
        .filter(|l| {
            l.starts_with("WARN ")
                && l.contains("S6.24: the Enabled buckets whose PUTs kept one-sync")
        })
        .count()
}

/// S6.24 slice 2 on a BED (the gap #3234 left: its demotion fired only on a windowless, product start). X starts as
/// its bed source's single holder (its window kept) and lifts a bucket changed to Enabled at run time. PRESERVE: X's
/// pass while alone keeps the lift. DENY: once Y joins the record (Joining, ack-capable), X's next pass puts the lifted
/// bucket back on two-sync: listed two-sync and its PUT refused a place, while the same lease still admits an
/// unversioned bucket's PUT (so the refusal is the bucket's state, not the lease), with one WARN. A later pass moves
/// nothing and logs nothing (idempotent), and no later change lifts until the next start.
#[test]
fn s624_slice2_bed_a_join_puts_a_bucket_lifted_at_run_time_back_on_two_sync() {
    use super::bench_ack::{OneSyncFallback, versioning_drain};
    use nv_stx_metadata::records::policy_state::Versioning;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (xa, xl) = bed_lease(X, &clock);
    // X's bed start: one holder (`meta_host::build`'s fallback over the bed source), its window kept, and the
    // demotion hook `start_lease` sets on its join
    assert!(starts_window(&xa, 1));
    let _w = gated_window(&xa, &xl);
    OneSyncFallback::of_holders(true, 1, "the bed source", true).apply(&xa);
    let xj = Join {
        demote: Some(super::bench_ack::demote_hook(&xa)),
        ..join(&store, &[X], true)
    };
    assert_eq!(renew_and_join(&xl, &Grant(1), Some(&xj)), Renewal::Renewed);
    assert_eq!(xl.ack_members(), Some(1), "X alone");
    let b = bucket(0x43);
    let change = || {
        let soon =
            nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_millis(200));
        rt.block_on(versioning_drain(Some(&xa), true, b, soon))
            .unwrap()
            .expect("a change to hold")
    };
    // the bucket changed to Enabled at run time, its commit known: lifted
    assert!(change().lift(Versioning::Enabled), "X alone: lifted");
    assert!(xa.puts_only(b) && !xa.two_sync_listed(b));
    let t = xa
        .admit(b, b"k")
        .expect("X alone answers the lifted bucket one-sync");
    xa.finish(&t);
    // PRESERVE: X's pass while alone keeps the lift
    assert_eq!(renew_and_join(&xl, &Grant(1), Some(&xj)), Renewal::Renewed);
    assert!(!xa.two_sync_listed(b), "a lone pass demoted");
    // Y's bed start joins the same record: its own Joining entry
    let (_ya, yl) = bed_lease(Y, &clock);
    assert_eq!(
        renew_and_join(&yl, &Grant(1), Some(&join(&store, &[X, Y], true))),
        Renewal::Renewed
    );
    assert!(yl.joined(), "Y joined");
    assert_eq!(state_of(&store, Y), MemberState::Joining);
    // DENY: X's next pass reads the record naming Y and demotes the lifted bucket
    let (r, text) = super::tests::captured(|| renew_and_join(&xl, &Grant(1), Some(&xj)));
    assert_eq!(r, Renewal::Renewed);
    assert_eq!(xl.ack_members(), Some(2), "X and Y");
    assert!(xa.two_sync_listed(b), "still lifted after Y joined");
    assert!(
        xa.admit(b, b"k2").is_none(),
        "the lifted bucket's PUT still takes one-sync after Y joined"
    );
    let other = xa
        .admit(bucket(0x44), b"k")
        .expect("PRESERVE: the lease still admits an unversioned bucket's PUT");
    xa.finish(&other);
    assert_eq!(demote_warns(&text), 1, "one demotion WARN: {text}");
    // a later pass: nothing moves, nothing is logged
    let (_, text) = super::tests::captured(|| renew_and_join(&xl, &Grant(1), Some(&xj)));
    assert_eq!(demote_warns(&text), 0, "a second demotion: {text}");
    assert!(xa.two_sync_listed(b));
    assert!(
        !change().lift(Versioning::Enabled),
        "a lift after the membership grew"
    );
}

// ---- S4.32 S5a: the coverage protocol floor (RecordDirectory `0x22` field 16, decode only) ----

/// The protocol every storage binary ran before S4.32 S5a (main's `MEMBERSHIP_PROTOCOL`).
const PROTOCOL_BEFORE_S5A: u32 = 3;

fn floor4(members: Vec<Member>) -> ClusterMembership {
    use nv_stx_metadata::records::cluster_membership::COVERAGE_PROTOCOL;
    ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: COVERAGE_PROTOCOL,
        created_on_empty: false,
        members,
    }
}

/// S4.32 S5a (SEAM-03 grant condition (d); SEAM-11 condition 2). DENY: a floor-4 cluster refuses a protocol-3 member:
/// the M7 check a protocol-3 binary runs refuses the record (never joined, never acked on), and a protocol-3 entry
/// that is in the record anyway keeps every other member from going Active (below the floor). ALLOW: a floor-3
/// record still admits protocol 3 (the rollout's start), and this binary (protocol 4 or later; S4.32 S5e part 3 runs
/// 5) joins the floor-4 record at its own protocol.
#[test]
fn s432_s5a_a_floor_4_cluster_refuses_a_protocol_3_member() {
    use super::membership::{active_check, refuse_protocol};
    use nv_stx_metadata::records::cluster_membership::COVERAGE_PROTOCOL;
    // (S4.32 S5e part 3: this binary runs STRIPE_COVERAGE_PROTOCOL 5) decoding field 16 is protocol 4 OR LATER
    const _: () = assert!(
        MEMBERSHIP_PROTOCOL >= COVERAGE_PROTOCOL,
        "this binary decodes field 16"
    );
    // DENY: M7 at protocol 3 over floor 4
    assert!(refuse_protocol(COVERAGE_PROTOCOL, PROTOCOL_BEFORE_S5A));
    // ALLOW: the rollout's start, and this binary
    assert!(!refuse_protocol(PROTOCOL_BEFORE_S5A, PROTOCOL_BEFORE_S5A));
    assert!(!refuse_protocol(COVERAGE_PROTOCOL, MEMBERSHIP_PROTOCOL));
    // ALLOW end to end: this binary joins a floor-4 record at its protocol, the floor kept
    let clock = Clock::default();
    let store = Arc::new(Record::default());
    *store.rec.lock().unwrap() = Some((floor4(vec![Member::seeded(X), Member::seeded(Y)]), 5));
    join_once(&join(&store, &[X, Y], false), id(X), 1, &clock).unwrap();
    let (rec, _) = store.get();
    assert_eq!(rec.protocol_floor, COVERAGE_PROTOCOL);
    assert_eq!(rec.member(&X).unwrap().protocol, MEMBERSHIP_PROTOCOL);
    // DENY: a protocol-3 entry (Joining, its lease live) blocks the other member's Active check under floor 4
    let mut beside = rec.clone();
    *beside
        .members
        .iter_mut()
        .find(|m| m.node.as_slice() == Y)
        .unwrap() = Member {
        state: MemberState::Joining as i32,
        instance_generation: 1,
        protocol: PROTOCOL_BEFORE_S5A,
        ..Member::seeded(Y)
    };
    let live: std::collections::BTreeSet<[u8; 16]> = [Y].into_iter().collect();
    assert!(
        !active_check(&beside, id(X), &live).active,
        "below the floor"
    );
    beside.members[1].protocol = MEMBERSHIP_PROTOCOL;
    assert!(active_check(&beside, id(X), &live).active, "ALLOW at 4");
}

/// S4.32 S5a (SEAM-03 grant condition (d): the floor is monotonic). `raise_floor` never lowers a floor-4 record (made
/// here as S4.32 S5 will), even beside a protocol-3 member; this binary's join over it writes 4; CP-019's own-entry rule
/// refuses any write lowering it (nothing written). S5a itself never raises 3 to 4: `raise_floor` keeps a floor-3
/// record at 3 even once every member runs 4; CP-019 allows the raise from 3 to 4 (S5's write) only once every member
/// that may hold an ack runs 4.
#[test]
fn s432_s5a_the_floor_never_drops() {
    use super::membership::raise_floor;
    use nv_stx_metadata::records::cluster_membership::COVERAGE_PROTOCOL;
    let at = |n: [u8; 16], protocol: u32| Member {
        state: MemberState::Active as i32,
        instance_generation: 1,
        protocol,
        ..Member::seeded(n)
    };
    let mut r = floor4(vec![at(Y, PROTOCOL_BEFORE_S5A)]);
    raise_floor(&mut r);
    assert_eq!(
        r.protocol_floor, COVERAGE_PROTOCOL,
        "raise_floor never lowers"
    );
    let mut all4 = floor4(vec![at(X, MEMBERSHIP_PROTOCOL), at(Y, MEMBERSHIP_PROTOCOL)]);
    raise_floor(&mut all4);
    assert_eq!(
        all4.protocol_floor, COVERAGE_PROTOCOL,
        "a floor-4 record stays 4"
    );
    let joined = joined_record(Some(&r), id(X), 1, &[], false).unwrap();
    assert_eq!(joined.protocol_floor, COVERAGE_PROTOCOL);
    // DENY: a write lowering the floor, by any writer
    for w in [X, Y] {
        let mut lowered = joined.clone();
        lowered.protocol_floor = PROTOCOL_BEFORE_S5A;
        assert!(check_own_change(Some(&joined), &lowered, &w).is_err());
    }
    // DENY: the raise to 4 beside a member at 3; ALLOW once it runs 4 (X's write, its own entry at 4)
    let three = ClusterMembership {
        protocol_floor: PROTOCOL_BEFORE_S5A,
        ..floor4(vec![at(X, PROTOCOL_BEFORE_S5A), at(Y, PROTOCOL_BEFORE_S5A)])
    };
    let mut up = three.clone();
    up.members[0].protocol = MEMBERSHIP_PROTOCOL;
    up.protocol_floor = COVERAGE_PROTOCOL;
    assert!(
        check_own_change(Some(&three), &up, &X).is_err(),
        "Y still at 3"
    );
    let mut y4 = three.clone();
    y4.members[1].protocol = MEMBERSHIP_PROTOCOL;
    let mut up = y4.clone();
    up.members[0].protocol = MEMBERSHIP_PROTOCOL;
    // S5a: every member at 4, and still no raise above FLOOR_TARGET
    raise_floor(&mut up);
    assert_eq!(FLOOR_TARGET, PROTOCOL_BEFORE_S5A);
    assert_eq!(up.protocol_floor, FLOOR_TARGET, "S5a never raises 3 to 4");
    check_own_change(Some(&y4), &up, &X).unwrap();
    // the raise S5 makes behind its own gate is admitted
    up.protocol_floor = COVERAGE_PROTOCOL;
    check_own_change(Some(&y4), &up, &X).unwrap();
}

/// S4.32 S5a PRESERVE (a 1-member cluster): a lone node creates, joins and goes Active in one pass exactly as main
/// does; the record is main's lone-node record (floor 3) but for the protocol number on its own entry (4).
#[test]
fn s432_s5a_preserve_a_lone_node_record_is_unchanged_but_its_protocol() {
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (_ack, lease) = bed_lease(X, &clock);
    let j = join(&store, &[X], true);
    assert_eq!(
        renew_and_join(&lease, &Grant(3), Some(&j)),
        Renewal::Renewed
    );
    assert!(lease.active());
    let (rec, _) = store.get();
    // main's lone-node record (floor 3, created on empty), with this binary's protocol on its own entry
    let expected = ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: PROTOCOL_BEFORE_S5A,
        created_on_empty: true,
        members: vec![Member {
            state: MemberState::Active as i32,
            instance_generation: 3,
            protocol: MEMBERSHIP_PROTOCOL,
            ..Member::seeded(X)
        }],
    };
    assert_eq!(rec, expected);
    assert_eq!(store.creates.load(Ordering::SeqCst), 1);
}

/// S4.32 S5a REGRESSION (the bed case: the fsp01 card keeps its TiKV/PD state between runs). After an S5a node created
/// the record alone, or joined one a protocol-3 binary made, the floor is 3, so a protocol-3 binary's M7 check
/// (`refuse_protocol(floor, 3)`) passes and its own join (an older pinned kit restarting the same node, or the other
/// node rejoining at 3) is admitted by CP-019's rule; the floor stays 3.
#[test]
fn s432_s5a_regression_a_protocol_3_binary_still_joins_after_an_s5a_node() {
    use super::membership::{raise_floor, refuse_protocol};
    let old_join = |rec: &ClusterMembership, n: [u8; 16], generation: u64| {
        let mut next = rec.clone();
        let own = Member {
            state: MemberState::Joining as i32,
            instance_generation: generation,
            protocol: PROTOCOL_BEFORE_S5A,
            ..Member::seeded(n)
        };
        match next.members.iter_mut().find(|m| m.node.as_slice() == n) {
            Some(m) => *m = own,
            None => next.members.push(own),
        }
        raise_floor(&mut next);
        next
    };
    // (1) an S5a node created the record alone (the card's first S5a run)
    let clock = Arc::new(Clock::default());
    let store = Arc::new(Record::default());
    let (_ack, lease) = bed_lease(X, &clock);
    let j = join(&store, &[X], true);
    assert_eq!(
        renew_and_join(&lease, &Grant(3), Some(&j)),
        Renewal::Renewed
    );
    let (rec, rev) = store.get();
    assert_eq!(rec.protocol_floor, PROTOCOL_BEFORE_S5A);
    assert!(
        !refuse_protocol(rec.protocol_floor, PROTOCOL_BEFORE_S5A),
        "a protocol-3 binary still joins"
    );
    // the next run with an older pinned kit: the same node restarts at protocol 3
    let next = old_join(&rec, X, 4);
    store.put(id(X), Some(rev), &next).unwrap();
    let (after, _) = store.get();
    assert_eq!(after.protocol_floor, PROTOCOL_BEFORE_S5A);
    assert_eq!(after.member(&X).unwrap().protocol, PROTOCOL_BEFORE_S5A);
    // (2) an S5a node joined a record a protocol-3 binary created (floor 3, Y at 3)
    let store = Arc::new(Record::default());
    let y3 = ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: PROTOCOL_BEFORE_S5A,
        created_on_empty: false,
        members: vec![
            Member::seeded(X),
            Member {
                state: MemberState::Active as i32,
                instance_generation: 1,
                protocol: PROTOCOL_BEFORE_S5A,
                ..Member::seeded(Y)
            },
        ],
    };
    *store.rec.lock().unwrap() = Some((y3, 5));
    join_once(&join(&store, &[X, Y], false), id(X), 1, &*clock).unwrap();
    let (rec, rev) = store.get();
    assert_eq!(rec.protocol_floor, PROTOCOL_BEFORE_S5A);
    assert_eq!(rec.member(&X).unwrap().protocol, MEMBERSHIP_PROTOCOL);
    assert!(!refuse_protocol(rec.protocol_floor, PROTOCOL_BEFORE_S5A));
    // Y (protocol 3) rejoins at a new generation beside the S5a node
    store.put(id(Y), Some(rev), &old_join(&rec, Y, 2)).unwrap();
    assert_eq!(store.get().0.protocol_floor, PROTOCOL_BEFORE_S5A);
}

/// S4.32 S5a (closes the review's LOW-1): a mixed 3/4 cluster at floor 2 is raised to 3 once every member that may hold
/// an ack runs at least 3, by either binary's write; never to 4, and not while a member that may hold an ack is at 2.
#[test]
fn s432_s5a_a_mixed_3_4_cluster_at_floor_2_is_raised_to_3() {
    use super::membership::raise_floor;
    let at = |n: [u8; 16], protocol: u32| Member {
        state: MemberState::Active as i32,
        instance_generation: 1,
        protocol,
        ..Member::seeded(n)
    };
    let two = |members: Vec<Member>| ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 2,
        created_on_empty: false,
        members,
    };
    // DENY: a member at 2 keeps it
    let mut r = two(vec![at(X, MEMBERSHIP_PROTOCOL), at(Y, 2)]);
    raise_floor(&mut r);
    assert_eq!(r.protocol_floor, 2);
    // ALLOW: 3 and 4 raise it to 3 (FLOOR_TARGET), and CP-019 admits the S5a writer's raise
    let old = two(vec![at(X, PROTOCOL_BEFORE_S5A), at(Y, PROTOCOL_BEFORE_S5A)]);
    let mut r = old.clone();
    r.members[0].protocol = MEMBERSHIP_PROTOCOL;
    raise_floor(&mut r);
    assert_eq!(r.protocol_floor, FLOOR_TARGET);
    assert_eq!(r.protocol_floor, PROTOCOL_BEFORE_S5A);
    check_own_change(Some(&old), &r, &X).unwrap();
    // ALLOW end to end: the S5a node joins the floor-2 record beside Y at 3
    let clock = Clock::default();
    let store = Arc::new(Record::default());
    *store.rec.lock().unwrap() =
        Some((two(vec![Member::seeded(X), at(Y, PROTOCOL_BEFORE_S5A)]), 5));
    join_once(&join(&store, &[X, Y], false), id(X), 1, &clock).unwrap();
    let (rec, _) = store.get();
    assert_eq!(
        rec.protocol_floor, PROTOCOL_BEFORE_S5A,
        "raised to 3, never 4"
    );
    assert_eq!(rec.member(&X).unwrap().protocol, MEMBERSHIP_PROTOCOL);
}
