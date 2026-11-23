//! S6.23 L1: a product cluster drops a dead node. The release observer (`super::membership::release_pass`) in a product
//! build (built in every `data-path` test build, the product's included): two declared product nodes join their
//! entries (`Join::create` false), one stops renewing its writer lease, and after T (the product default,
//! `membership.release_after_ms` = 10 min) on TiKV time the other releases it: Fenced at its lease generation, the
//! cluster epoch + 1, one PROVISIONAL loss report with N = 0 (a product node has no window rows).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_cp_019_tikv_metadata::authority::{MemberActivity, ReleaseOutcome};
use nv_stx_cp_019_tikv_metadata::membership_audit::ReleaseAuditIds;
use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::records::cluster_membership::{
    ClusterMembership, Member, MemberState, check_own_change, check_release, released_record,
};
use nv_stx_metadata::records::member_lease::MemberLease;
use nv_stx_metadata::records::node_window::{NODE_WINDOW_DEPARTED, NodeWindow};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{NamespaceId, NodeId, TenantId};

use super::member_clock::Boottime;
use super::membership::{
    DEFAULT_RELEASE_AFTER_MS, Join, LossReport, MEMBERSHIP_PROTOCOL, MembershipPort, join_once,
};
use super::writer_lease::{
    DEFAULT_RENEW_MS, DEFAULT_TTL_MS, LeaseCas, LeasePort, Renewal, WriterLease, renew_and_join,
};

const X: [u8; 16] = [0x58; 16];
const Y: [u8; 16] = [0x59; 16];

fn id(n: [u8; 16]) -> NodeId {
    NodeId::from_bytes(n).unwrap()
}

/// q150 P3-3: one (namespace, node)'s NodeWindow row and its revision.
type WindowRow = (NamespaceScope, [u8; 16], NodeWindow, u64);

/// The ClusterMembership record, the members' MemberLease rows and the infrastructure audit stream in memory, under
/// CP-019's rules: the revision CAS and the own-entry rule on a put, and `release_member`'s rule on a release (the same
/// record and lease row re-read, the per-victim rule, `check_release`), with a fake TiKV clock in ms.
#[derive(Default)]
struct Store {
    rec: Mutex<Option<(ClusterMembership, u64)>>,
    leases: Mutex<BTreeMap<[u8; 16], MemberLease>>,
    now_ms: Mutex<u64>,
    /// One (victim, cluster epoch, N) per committed release; seq = index + 1.
    audit: Mutex<Vec<(NodeId, u64, usize)>>,
    /// q150 P3-3: each (namespace, node)'s NodeWindow row and its revision.
    windows: Mutex<Vec<WindowRow>>,
    /// q150 P3-3: the release list (`MdMembership::namespaces`): the namespaces whose window rows activity reads and a
    /// release settles.
    namespaces: Vec<NamespaceScope>,
}

impl Store {
    fn get(&self) -> (ClusterMembership, u64) {
        self.rec.lock().unwrap().clone().expect("a record")
    }

    fn state_of(&self, n: [u8; 16]) -> MemberState {
        self.get().0.member(&n).unwrap().member_state()
    }

    /// `node`'s lease row written (acquired at `generation`, or renewed once more) by its holder.
    fn renew(&self, node: [u8; 16], generation: u64) {
        let mut rows = self.leases.lock().unwrap();
        let r = rows.entry(node).or_insert_with(|| MemberLease {
            node: node.to_vec(),
            instance: vec![0xB7; 16],
            generation,
            renew_seq: 0,
            ttl_ms: DEFAULT_TTL_MS,
            renew_ms: DEFAULT_RENEW_MS,
            fenced_at_generation: 0,
        });
        r.renew_seq += 1;
    }

    /// `node`'s window row in `scope`, as its revision `rev` holds it, or `None`.
    fn window(&self, scope: &NamespaceScope, node: [u8; 16]) -> Option<(NodeWindow, u64)> {
        self.windows
            .lock()
            .unwrap()
            .iter()
            .find(|(s, n, _, _)| s == scope && *n == node)
            .map(|(_, _, w, r)| (w.clone(), *r))
    }
}

impl MembershipPort for Store {
    fn read(&self) -> Result<Option<(ClusterMembership, u64)>, NvStxError> {
        Ok(self.rec.lock().unwrap().clone())
    }

    fn put(
        &self,
        writer: NodeId,
        expected: Option<u64>,
        new: &ClusterMembership,
    ) -> Result<u64, NvStxError> {
        let mut rec = self.rec.lock().unwrap();
        if rec.as_ref().map(|(_, r)| *r) != expected {
            return Err(NvStxError::builder(md::MD_CONFLICT).build());
        }
        check_own_change(rec.as_ref().map(|(r, _)| r), new, writer.as_bytes())
            .map_err(NvStxError::from)?;
        let revision = expected.unwrap_or(0) + 1;
        *rec = Some((new.clone(), revision));
        Ok(revision)
    }

    fn leases(&self, nodes: &[NodeId]) -> Result<Vec<Option<MemberLease>>, NvStxError> {
        let rows = self.leases.lock().unwrap();
        Ok(nodes
            .iter()
            .map(|n| rows.get(n.as_bytes()).cloned())
            .collect())
    }

    // a lease row's revision is its renew_seq + 1 here (each renewal writes it once); window rows over the release list
    // only (CP-019 `member_activity`)
    fn activity(&self, nodes: &[NodeId]) -> Result<(u64, Vec<MemberActivity>), NvStxError> {
        let rows = self.leases.lock().unwrap();
        let acts = nodes
            .iter()
            .map(|n| MemberActivity {
                lease: rows.get(n.as_bytes()).map(|r| (r.clone(), r.renew_seq + 1)),
                windows: self
                    .namespaces
                    .iter()
                    .map(|s| self.window(s, *n.as_bytes()))
                    .collect(),
            })
            .collect();
        Ok((*self.now_ms.lock().unwrap(), acts))
    }

    fn release(
        &self,
        writer: NodeId,
        victim: NodeId,
        expected: u64,
        seen: &MemberActivity,
        _ids: &ReleaseAuditIds,
    ) -> Result<ReleaseOutcome, NvStxError> {
        // CP-019 `release_member`: one list for the observation and the release
        if seen.windows.len() != self.namespaces.len() {
            return Err(NvStxError::builder(md::MD_VALUE_MALFORMED).build());
        }
        let now = self.activity(&[victim])?.1.remove(0);
        let mut rec = self.rec.lock().unwrap();
        let (old, rev) = rec.clone().expect("a record");
        if rev != expected || now.revisions() != seen.revisions() {
            return Ok(ReleaseOutcome::Changed);
        }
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
        *rec = Some((new.clone(), rev + 1));
        if let Some(r) = self.leases.lock().unwrap().get_mut(victim.as_bytes()) {
            r.fenced_at_generation = r.generation;
            r.renew_seq += 1;
        }
        // CP-019 `release_apply`: each of the victim's rows over the release list settled at the release's TSO
        let s = *self.now_ms.lock().unwrap();
        let mut pending_buckets = 0usize;
        for (scope, node, w, rev) in self.windows.lock().unwrap().iter_mut() {
            if *node == *victim.as_bytes() && self.namespaces.contains(scope) {
                pending_buckets += w.buckets.len();
                *w = w.settled_by_release(s);
                *rev += 1;
            }
        }
        let mut audit = self.audit.lock().unwrap();
        audit.push((victim, new.cluster_epoch, pending_buckets));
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

/// A metadata store that grants every write of X's lease row at `generation`.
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

fn declared(n: [u8; 16]) -> Member {
    Member {
        node: n.to_vec(),
        state: MemberState::DeclaredApi as i32,
        instance_generation: 0,
        protocol: 0,
        fenced_at_generation: 0,
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
    }
}

/// A product start's join: no record built from nothing, T the product default (no `[membership]` in its config).
fn product_join(store: &Arc<Store>) -> Join {
    Join {
        port: Arc::clone(store) as Arc<dyn MembershipPort>,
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

/// One pass of X's `writer-lease` thread at TiKV time `ms`.
fn pass_at(store: &Store, lease: &WriterLease, j: &Join, ms: u64) {
    *store.now_ms.lock().unwrap() = ms;
    assert_eq!(renew_and_join(lease, &Grant(3), Some(j)), Renewal::Renewed);
}

/// DENY: while Y renews its lease it is never released, however long it runs (several T); after it stops, nothing
/// happens at T - 1 ms. ALLOW: at T (the product default, 10 min) X releases it: Fenced at its lease generation, the
/// cluster epoch + 1, its lease row fenced, one PROVISIONAL loss report with N = 0 naming the release's audit record;
/// a later pass releases nothing more.
#[test]
fn s623_l1_a_product_node_releases_a_dead_peer_after_the_default_t() {
    let t = DEFAULT_RELEASE_AFTER_MS;
    assert_eq!(t, 600_000, "the product default is 10 min");
    let store = Arc::new(Store::default());
    *store.rec.lock().unwrap() = Some((
        ClusterMembership {
            cluster_epoch: 3,
            protocol_floor: MEMBERSHIP_PROTOCOL,
            created_on_empty: false,
            members: vec![declared(X), declared(Y)],
        },
        1,
    ));
    let j = product_join(&store);
    // Y joins its own entry at generation 2 and writes its lease row
    join_once(&j, id(Y), 2, &Boottime).unwrap();
    store.renew(Y, 2);
    assert_eq!(store.state_of(Y), MemberState::Joining);
    // X's lease (generation 3) joins on its first pass
    let lease =
        WriterLease::new(true, id(X), [0xA1; 16], DEFAULT_TTL_MS, DEFAULT_RENEW_MS).require_join();
    pass_at(&store, &lease, &j, 1_000);
    assert!(lease.joined(), "X joined its declared entry");
    assert_ne!(store.state_of(X), MemberState::DeclaredApi);
    // DENY: Y heartbeats for 3 T
    let mut ms = 1_000;
    for k in 0..6 {
        ms += t / 2 + 1;
        store.renew(Y, 2);
        pass_at(&store, &lease, &j, ms);
        assert_eq!(store.state_of(Y), MemberState::Joining, "DENY at {k}");
    }
    assert_eq!(lease.releases().0, 0);
    // Y dies: its row stops changing after the renewal X last saw at `ms` (T runs from that observation)
    let died = ms;
    pass_at(&store, &lease, &j, died + 1);
    pass_at(&store, &lease, &j, died + t - 1);
    assert_eq!(
        store.state_of(Y),
        MemberState::Joining,
        "DENY: not before T"
    );
    assert_eq!(lease.releases().0, 0);
    let epoch = store.get().0.cluster_epoch;
    pass_at(&store, &lease, &j, died + t);
    let (rec, _) = store.get();
    let y = rec.member(&Y).unwrap();
    assert_eq!(
        (y.member_state(), y.fenced_at_generation, rec.cluster_epoch),
        (MemberState::Fenced, 2, epoch + 1)
    );
    assert_eq!(store.leases.lock().unwrap()[&Y].fenced_at_generation, 2);
    let (n, report) = lease.releases();
    assert_eq!(n, 1);
    let report = report.unwrap();
    assert_eq!(
        (
            report.victim,
            report.cluster_epoch,
            report.pending_buckets,
            report.audit_seq
        ),
        (id(Y), epoch + 1, 0, 1)
    );
    assert_eq!(LossReport::STATUS, "PROVISIONAL");
    assert_eq!(store.audit.lock().unwrap().len(), 1);
    // X itself is not released (Joining or, once its Active check passed, Active), and nothing more is released
    assert!(matches!(
        store.state_of(X),
        MemberState::Joining | MemberState::Active
    ));
    pass_at(&store, &lease, &j, died + 3 * t);
    assert_eq!(lease.releases().0, 1, "no second release");
    assert_eq!(store.audit.lock().unwrap().len(), 1);
}

/// A catalog namespace, `n` apart.
fn scope(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x71; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x80 + n; 16]).unwrap(),
    }
}

/// `node`'s row listing `buckets` (unsettled: the survivor's reads of those buckets wait on it).
fn row_listing(node: [u8; 16], buckets: &[u8]) -> NodeWindow {
    NodeWindow {
        node: node.to_vec(),
        s: 50,
        mark: 40,
        buckets: buckets.iter().map(|b| vec![*b; 16]).collect(),
        epoch: 1,
        seen: 1,
        features: 0,
    }
}

/// q150 P3-3 (the SEAM-03 owner's ruling): a product node's release list is its catalog's namespaces, from the same one
/// read its window rows are written from ([`super::serve::product_release_list`]). ALLOW: a dead peer with NodeWindow
/// rows in TWO catalog namespaces is released and both rows are settled (no bucket listed, departed), N counting both
/// rows' buckets; with the old empty list neither row was read or settled. TRAP 1: the product start list stays empty
/// (the record's seed, `created_on_empty`, as before), apart from the release list, which the observation and the
/// release share.
#[test]
fn q150_p3_3_a_product_release_settles_the_peers_rows_in_two_catalog_namespaces() {
    let t = DEFAULT_RELEASE_AFTER_MS;
    let (n1, n2) = (scope(1), scope(2));
    let window = Some((vec![id(X), id(Y)], vec![n1, n2]));
    let store = Arc::new(Store {
        namespaces: super::serve::product_release_list(window.as_ref()).to_vec(),
        ..Store::default()
    });
    *store.rec.lock().unwrap() = Some((
        ClusterMembership {
            cluster_epoch: 3,
            protocol_floor: MEMBERSHIP_PROTOCOL,
            created_on_empty: false,
            members: vec![declared(X), declared(Y)],
        },
        1,
    ));
    store.windows.lock().unwrap().extend([
        (n1, Y, row_listing(Y, &[1]), 4),
        (n2, Y, row_listing(Y, &[2, 3]), 6),
    ]);
    let j = product_join(&store);
    join_once(&j, id(Y), 2, &Boottime).unwrap();
    store.renew(Y, 2);
    let lease =
        WriterLease::new(true, id(X), [0xA1; 16], DEFAULT_TTL_MS, DEFAULT_RENEW_MS).require_join();
    // Y renews no more after X's first observation; at T X releases it
    pass_at(&store, &lease, &j, 1_000);
    assert!(lease.joined());
    pass_at(&store, &lease, &j, 1_000 + t);
    assert_eq!(store.state_of(Y), MemberState::Fenced, "released");
    for n in [n1, n2] {
        let (w, _) = store.window(&n, Y).unwrap();
        assert!(
            w.buckets.is_empty() && w.features & NODE_WINDOW_DEPARTED != 0,
            "settled in {n:?}: {w:?}"
        );
    }
    let (_, report) = lease.releases();
    assert_eq!(report.unwrap().pending_buckets, 3, "both rows' buckets");
    // TRAP 1 and the one catalog read, in serve.rs (comments and whitespace removed)
    let src: String = include_str!("serve.rs")
        .lines()
        .map(|l| l.find("//").map_or(l, |c| &l[..c]))
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    assert_eq!(
        src.matches("self.source.product_window()").count(),
        1,
        "one read"
    );
    assert_eq!(src.matches("namespaces:release.to_vec(),").count(), 1);
    assert_eq!(src.matches("empty:start.is_empty(),").count(), 1);
    assert_eq!(
        src.matches("self.start_lease(bench,node.ok(),&[],release,")
            .count(),
        1,
        "a product start's start list stays empty"
    );
}

/// S6.23 S2: the window rows of [`Store`] as a node's `NodeWindows` port (CP-019's NodeWindow rows), with a counting
/// TSO.
struct StoreRows(Arc<Store>, std::sync::atomic::AtomicU64);

impl super::node_window::WindowPort for StoreRows {
    fn tso(&self) -> Result<u64, NvStxError> {
        Ok(self.1.fetch_add(10, std::sync::atomic::Ordering::SeqCst) + 1_000)
    }
    fn read(
        &self,
        ns: &NamespaceScope,
        node: NodeId,
    ) -> Result<Option<(NodeWindow, u64)>, NvStxError> {
        Ok(self.0.window(ns, *node.as_bytes()))
    }
    fn rows(&self, ns: &NamespaceScope) -> Result<(u64, Vec<NodeWindow>), NvStxError> {
        let t = self.tso()?;
        let rows = self.0.windows.lock().unwrap();
        Ok((
            t,
            rows.iter()
                .filter(|(s, ..)| s == ns)
                .map(|(_, _, w, _)| w.clone())
                .collect(),
        ))
    }
    fn write(
        &self,
        ns: &NamespaceScope,
        row: &NodeWindow,
        expected: Option<u64>,
    ) -> Result<u64, NvStxError> {
        let node = <[u8; 16]>::try_from(row.node.as_slice()).unwrap();
        let mut rows = self.0.windows.lock().unwrap();
        let at = rows.iter().position(|(s, n, ..)| s == ns && *n == node);
        if at.map(|k| rows[k].3) != expected {
            return Err(NvStxError::builder(md::MD_CONFLICT).build());
        }
        let rev = expected.unwrap_or(0) + 1;
        match at {
            Some(k) => rows[k] = (*ns, node, row.clone(), rev),
            None => rows.push((*ns, node, row.clone(), rev)),
        }
        Ok(rev)
    }
}

/// S6.23 S2 test e (XO condition 2, q135; amended: the reports name buckets, not keys): a kill with no return on a
/// windowed cluster (`protection.ack_mode = one-sync-windowed`). Y, Active and keeping its window rows, answers a
/// single-copy PUT one-sync beside X; its bucket is listed in Y's row before the ack (nothing in Y's membership entry),
/// then Y dies with the write unpublished. DENY: nothing before T. ALLOW (reported, never silently missing): at T
/// (`release_after_ms`) X releases Y, and the PROVISIONAL loss report names the BUCKET holding Y's windowed key (N 1,
/// key range the whole bucket); Y's row is settled and departed. Then the unblock path, past `unblock_after_ms`: Y's
/// entry lists no bucket (the window carried it), so there is nothing to expire and no second report; the loss stays
/// reported once.
#[test]
fn s623_e_a_windowed_key_lost_with_its_node_is_reported_by_its_bucket() {
    use nv_stx_metadata::catalog::AckMode;
    let t = DEFAULT_RELEASE_AFTER_MS;
    let ns = scope(1);
    let store = Arc::new(Store {
        namespaces: vec![ns],
        ..Store::default()
    });
    *store.rec.lock().unwrap() = Some((
        ClusterMembership {
            cluster_epoch: 3,
            protocol_floor: MEMBERSHIP_PROTOCOL,
            created_on_empty: false,
            members: vec![declared(X), declared(Y)],
        },
        1,
    ));
    let j = product_join(&store);
    let lease =
        WriterLease::new(true, id(X), [0xA1; 16], DEFAULT_TTL_MS, DEFAULT_RENEW_MS).require_join();
    pass_at(&store, &lease, &j, 1_000);
    assert!(lease.joined(), "X joined");
    // Y: a windowed product node (one-sync on, the case-U setting, its window kept), joining beside X
    let ya = super::bench_ack::object_meta_gate(None, true).expect("on");
    ya.set_ack_mode(AckMode::OneSyncWindowed);
    ya.mark_replayed();
    let yl = Arc::new(
        WriterLease::new(true, id(Y), [0xB7; 16], DEFAULT_TTL_MS, DEFAULT_RENEW_MS).require_join(),
    );
    ya.set_lease(Arc::clone(&yl));
    let weak = Arc::downgrade(&ya);
    let w = Arc::new(super::membership::Windowless {
        gate: super::membership::PeerGate::unread(),
        flaggable: true,
        settled: Arc::new(move || weak.upgrade().is_some_and(|a| a.windowless_settled())),
        list: super::membership::PendingList::default(),
    });
    w.list
        .set_port(Arc::clone(&store) as Arc<dyn MembershipPort>);
    ya.set_windowless(Arc::clone(&w));
    let yj = Join {
        windowless: Some(w),
        ..product_join(&store)
    };
    assert_eq!(renew_and_join(&yl, &Grant(2), Some(&yj)), Renewal::Renewed);
    store.renew(Y, 2);
    assert!(
        yl.joined() && yl.one_sync_off(),
        "Y joined beside X, windowless one-sync off"
    );
    let windows = Arc::new(super::node_window::NodeWindows::new(
        id(Y),
        Arc::new(StoreRows(
            Arc::clone(&store),
            std::sync::atomic::AtomicU64::new(0),
        )),
    ));
    windows.ready();
    ya.set_window(Arc::clone(&windows));
    assert!(ya.windowed_at_start() && yl.windowed());
    // Y's Active CAS committed; its next pass reads it
    {
        let mut r = store.rec.lock().unwrap();
        let (rec, rev) = r.as_mut().unwrap();
        let m = rec
            .members
            .iter_mut()
            .find(|m| m.node == Y.to_vec())
            .unwrap();
        m.state = MemberState::Active as i32;
        *rev += 1;
    }
    assert_eq!(renew_and_join(&yl, &Grant(2), Some(&yj)), Renewal::Renewed);
    store.renew(Y, 2);
    assert!(yl.active() && ya.windowed_route(), "Y Active, windowed");
    // Y answers one PUT one-sync: placed, then its bucket listed in its row before the ack
    let bucket = nv_stx_types::id::BucketId::from_bytes([0x5B; 16]).unwrap();
    let ticket = ya
        .admit(bucket, b"the-windowed-key")
        .expect("Y answered one-sync");
    assert!(
        windows.ensure_listed(&ns, bucket, &*ya),
        "listed before the ack"
    );
    assert_eq!(
        store.window(&ns, Y).unwrap().0.buckets,
        vec![bucket.as_bytes().to_vec()]
    );
    assert!(
        store.get().0.member(&Y).unwrap().pending_buckets.is_empty(),
        "the window, not the entry, lists it"
    );
    // Y dies with the write unpublished; X observes its last activity, then waits T
    let died = 2_000;
    pass_at(&store, &lease, &j, died);
    pass_at(&store, &lease, &j, died + t - 1);
    assert_ne!(store.state_of(Y), MemberState::Fenced, "DENY: not before T");
    assert_eq!(lease.releases().0, 0);
    pass_at(&store, &lease, &j, died + t);
    assert_eq!(store.state_of(Y), MemberState::Fenced, "released at T");
    let (n, report) = lease.releases();
    assert_eq!(n, 1);
    let report = report.unwrap();
    assert_eq!(report.victim, id(Y));
    assert_eq!(report.pending_buckets, 1);
    assert_eq!(
        report.buckets,
        vec![*bucket.as_bytes()],
        "the bucket of the windowed key"
    );
    assert_eq!(report.bucket_text(), vec!["5b".repeat(16)]);
    assert_eq!(LossReport::STATUS, "PROVISIONAL");
    assert_eq!(
        store.audit.lock().unwrap().as_slice(),
        &[(id(Y), report.cluster_epoch, 1)]
    );
    let (row, _) = store.window(&ns, Y).unwrap();
    assert!(
        row.buckets.is_empty() && row.features & NODE_WINDOW_DEPARTED != 0,
        "settled: {row:?}"
    );
    // the unblock path, past unblock_after_ms: Y lists nothing to expire; the loss stays reported once
    let unblock = super::membership::DEFAULT_UNBLOCK_AFTER_MS;
    pass_at(&store, &lease, &j, died + t + 1);
    pass_at(&store, &lease, &j, died + t + unblock + 1);
    assert_eq!(lease.unblocks().0, 0, "nothing listed in the entry");
    assert_eq!(lease.releases().0, 1, "reported once");
    assert_eq!(
        ya.pending_all(),
        1,
        "the acked write stays on Y's disk, unpublished"
    );
    ya.finish(&ticket);
}
