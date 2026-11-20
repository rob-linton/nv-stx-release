//! S5.4 slice 2: the replicated verifier journal (module docs).
//!
//! The three-member cases run every member in this one process over an in-memory network with per-member stop and
//! restart; each member has its own redb files. **Engine evidence only, never quorum or HA evidence** (the members
//! share one host, one clock and one disk). Harness health: a case that does not converge within [`CAP`] panics with
//! "harness unhealthy (NoData)", never a result.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_identity::revocation::{RevocationEntry, RevocationFeed, Subject, encode_unsigned};
use openraft::error::{InstallSnapshotError, RPCError, RaftError, RemoteError, Unreachable};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::storage::RaftStateMachine as _;
use openraft::{EmptyNode, Raft, RaftSnapshotBuilder as _, ServerState};

use super::store::{LOG_FILE, RedbStateMachine, SM_FILE};
use super::*;

pub(super) const TD: &str = "dev-raftj";
pub(super) const CL: [u8; 16] = [0xC1; 16];
/// Any wait of the harness ends here (NoData).
pub(super) const CAP: Duration = Duration::from_secs(60);
pub(super) const POLL: Duration = Duration::from_millis(20);
/// The append timeout of the cases that expect no quorum.
pub(super) const SHORT: Duration = Duration::from_secs(3);

pub(super) type Metrics = openraft::RaftMetrics<u64, EmptyNode>;

pub(super) fn entry(id: u8) -> RevocationEntry {
    RevocationEntry {
        id: [id; 16],
        subject: Subject::Node {
            node_id: [0x2A; 16],
            below_key_epoch: Some(u64::from(id) + 1),
        },
        reason: 1,
        effective_generation: 1_000 + u64::from(id),
        effective_from_ms: 1_000 + u64::from(id),
        issued_by: [0x0B; 16],
    }
}

// -------------------------------------------------------------------------------------------------------------
// scratch directories: the parent is made here, each member directory by `prepare_dir` (0700)

static SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) struct Scratch(pub(super) PathBuf);

impl Scratch {
    pub(super) fn new(tag: &str) -> Scratch {
        let p = std::env::temp_dir().join(format!(
            "nvstx-vraft-{}-{tag}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Scratch(p)
    }
    pub(super) fn member(&self, id: u64) -> PathBuf {
        self.0.join(format!("m{id}"))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// -------------------------------------------------------------------------------------------------------------
// in-memory network: a stopped member is unreachable, and (S5.4 P1) the target refuses every RPC from a removed
// member's node through its state machine's `peer_allowed`, as every peer transport must

#[derive(Clone, Default)]
pub(super) struct Router(Arc<Mutex<BTreeMap<u64, Member>>>);

impl Router {
    /// The target's engine, when it is up and admits an RPC from `from`.
    fn target(&self, from: u64, to: u64) -> Result<Raft<VerifierRaft>, std::io::Error> {
        let m = self
            .0
            .lock()
            .unwrap()
            .get(&to)
            .cloned()
            .ok_or_else(|| std::io::Error::other(format!("member {to} down")))?;
        // SEAM-13 INV-ID-13: a removed member's votes and appends are refused (CT-ID-29)
        if !m.sm.peer_allowed(from) {
            return Err(std::io::Error::other(format!(
                "member {to} refuses removed member {from}"
            )));
        }
        Ok(m.raft)
    }
}

/// One member's view of the router (the transport knows who sends).
#[derive(Clone)]
pub(super) struct Factory {
    from: u64,
    router: Router,
}

pub(super) struct Net {
    pub(super) from: u64,
    pub(super) to: u64,
    pub(super) router: Router,
}

impl RaftNetworkFactory<VerifierRaft> for Factory {
    type Network = Net;
    async fn new_client(&mut self, target: u64, _node: &EmptyNode) -> Net {
        Net {
            from: self.from,
            to: target,
            router: self.router.clone(),
        }
    }
}

impl RaftNetwork<VerifierRaft> for Net {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<VerifierRaft>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, EmptyNode, RaftError<u64>>> {
        let raft = self
            .router
            .target(self.from, self.to)
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?;
        raft.append_entries(rpc)
            .await
            .map_err(|e| RPCError::RemoteError(RemoteError::new(self.to, e)))
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<VerifierRaft>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, EmptyNode, RaftError<u64, InstallSnapshotError>>,
    > {
        let raft = self
            .router
            .target(self.from, self.to)
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?;
        raft.install_snapshot(rpc)
            .await
            .map_err(|e| RPCError::RemoteError(RemoteError::new(self.to, e)))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, EmptyNode, RaftError<u64>>> {
        let raft = self
            .router
            .target(self.from, self.to)
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?;
        raft.vote(rpc)
            .await
            .map_err(|e| RPCError::RemoteError(RemoteError::new(self.to, e)))
    }
}

// -------------------------------------------------------------------------------------------------------------
// the in-process group

pub(super) struct Group {
    pub(super) rt: tokio::runtime::Runtime,
    pub(super) router: Router,
    dirs: Scratch,
    ids: Vec<u64>,
    pub(super) members: BTreeMap<u64, Member>,
}

impl Group {
    fn new(ids: &[u64]) -> Group {
        let g = Group::started(ids);
        let all: BTreeSet<u64> = ids.iter().copied().collect();
        let first = g.members[&ids[0]].raft.clone();
        g.rt.block_on(first.initialize(all)).unwrap();
        g
    }

    /// (S5.4 P1) Every member of `ids` started, none initialized.
    pub(super) fn started(ids: &[u64]) -> Group {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let mut g = Group {
            rt,
            router: Router::default(),
            dirs: Scratch::new("group"),
            ids: ids.to_vec(),
            members: BTreeMap::new(),
        };
        for &id in ids {
            g.start(id);
        }
        g
    }

    pub(super) fn start(&mut self, id: u64) {
        let dir = self.dirs.member(id);
        prepare_dir(&dir).unwrap();
        let cfg = Arc::new(journal_config().unwrap());
        let net = Factory {
            from: id,
            router: self.router.clone(),
        };
        let m = self
            .rt
            .block_on(start_member(id, &dir, TD, CL, cfg, net))
            .unwrap();
        self.router.0.lock().unwrap().insert(id, m.clone());
        self.members.insert(id, m);
    }

    /// Stops member `id` and waits until its databases are closed, so it can be started again on the same files.
    pub(super) fn stop(&mut self, id: u64) {
        let m = self.members.remove(&id).unwrap();
        self.router.0.lock().unwrap().remove(&id);
        self.rt.block_on(m.raft.shutdown()).unwrap();
        let dbs = m.dbs.clone();
        drop(m);
        let start = Instant::now();
        while dbs.iter().any(|w| w.strong_count() > 0) {
            assert!(
                start.elapsed() < CAP,
                "harness unhealthy (NoData): member {id}'s databases still open after shutdown"
            );
            std::thread::sleep(POLL);
        }
    }

    pub(super) fn wait<T>(
        &self,
        what: &str,
        mut done: impl FnMut(&[(u64, Metrics)]) -> Option<T>,
    ) -> T {
        let start = Instant::now();
        loop {
            let ms: Vec<(u64, Metrics)> = self
                .members
                .iter()
                .map(|(i, m)| (*i, m.raft.metrics().borrow().clone()))
                .collect();
            if let Some(t) = done(&ms) {
                return t;
            }
            assert!(start.elapsed() < CAP, "harness unhealthy (NoData): {what}");
            std::thread::sleep(POLL);
        }
    }

    /// The leader every running member agrees on, once every member has applied its log.
    fn leader(&self) -> u64 {
        self.wait("a converged leader", |ms| {
            let l = ms.first()?.1.current_leader?;
            if !ms.iter().all(|(_, m)| m.current_leader == Some(l)) {
                return None;
            }
            let lm = &ms.iter().find(|(i, _)| *i == l)?.1;
            if lm.state != ServerState::Leader {
                return None;
            }
            let last = lm.last_log_index?;
            ms.iter()
                .all(|(_, m)| m.last_applied.map(|a| a.index) >= Some(last))
                .then_some(l)
        })
    }

    pub(super) fn journal(&self, id: u64, timeout: Duration) -> ReplicatedJournal {
        ReplicatedJournal::attach(
            self.members[&id].clone(),
            self.rt.handle().clone(),
            TD,
            CL,
            timeout,
        )
    }

    pub(super) fn applied(&self, id: u64) -> Vec<RevocationEntry> {
        self.journal(id, SHORT).committed().unwrap()
    }

    pub(super) fn wait_applied(&self, id: u64, want: &[RevocationEntry]) {
        self.wait(
            &format!("member {id} applies {} entries", want.len()),
            |_| (self.applied(id) == want).then_some(()),
        );
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        if let Ok(mut r) = self.router.0.lock() {
            r.clear();
        }
        for id in self.members.keys().copied().collect::<Vec<_>>() {
            if let Some(m) = self.members.remove(&id) {
                let _ = self.rt.block_on(m.raft.shutdown());
            }
        }
    }
}

// -------------------------------------------------------------------------------------------------------------
// (a) three members in one process (engine evidence only)

/// ALLOW: an append through the leader is acknowledged once committed, and every member applies it, in order.
/// DENY: an append through a follower is refused (not the leader) and nothing is applied anywhere.
#[test]
fn s54_raft_an_append_commits_and_every_member_applies_it() {
    let g = Group::new(&[1, 2, 3]);
    let l = g.leader();
    let j = g.journal(l, APPEND_TIMEOUT);
    j.append(&entry(1)).unwrap();
    j.append(&entry(2)).unwrap();
    for id in [1, 2, 3] {
        g.wait_applied(id, &[entry(1), entry(2)]);
    }
    let follower = [1, 2, 3].into_iter().find(|&i| i != l).unwrap();
    let refused = g.journal(follower, SHORT).append(&entry(3));
    assert!(
        matches!(refused, Err(JournalError::Unavailable(ref why)) if why.contains("not the leader")),
        "{refused:?}"
    );
    std::thread::sleep(Duration::from_millis(3 * HEARTBEAT_MS));
    for id in [1, 2, 3] {
        assert_eq!(g.applied(id), vec![entry(1), entry(2)], "member {id}");
    }
}

/// DENY: with two of three members stopped the leader cannot commit, so the append is refused and no member applies
/// it. ALLOW (control): the same group committed with all three up.
#[test]
fn s54_raft_without_a_quorum_nothing_is_acknowledged() {
    let mut g = Group::new(&[1, 2, 3]);
    let l = g.leader();
    g.journal(l, APPEND_TIMEOUT).append(&entry(1)).unwrap();
    for f in [1, 2, 3].into_iter().filter(|&i| i != l) {
        g.stop(f);
    }
    let refused = g.journal(l, SHORT).append(&entry(2));
    assert!(
        matches!(refused, Err(JournalError::Unavailable(_))),
        "{refused:?}"
    );
    assert_eq!(
        g.applied(l),
        vec![entry(1)],
        "the uncommitted entry is applied nowhere"
    );
}

/// The leader stops: ALLOW a new leader is elected among the other two, keeps every committed entry and commits new
/// ones; the stopped member, restarted, catches up with everything committed while it was down.
#[test]
fn s54_raft_a_new_leader_keeps_the_committed_entries_and_a_restarted_member_catches_up() {
    let mut g = Group::new(&[1, 2, 3]);
    let old = g.leader();
    let j = g.journal(old, APPEND_TIMEOUT);
    j.append(&entry(1)).unwrap();
    j.append(&entry(2)).unwrap();
    drop(j);
    g.stop(old);
    let new = g.leader();
    assert_ne!(new, old);
    for id in g.members.keys() {
        assert_eq!(g.applied(*id), vec![entry(1), entry(2)], "member {id}");
    }
    g.journal(new, APPEND_TIMEOUT).append(&entry(3)).unwrap();
    let all = [entry(1), entry(2), entry(3)];
    for id in g.members.keys() {
        g.wait_applied(*id, &all);
    }
    // the old leader returns on its own files and catches up
    g.start(old);
    g.wait_applied(old, &all);
    assert_eq!(g.ids.len(), g.members.len());
    // and the group, all three up again, keeps committing
    let l = g.leader();
    g.journal(l, APPEND_TIMEOUT).append(&entry(4)).unwrap();
    let all = [entry(1), entry(2), entry(3), entry(4)];
    for id in [1, 2, 3] {
        g.wait_applied(id, &all);
    }
}

// -------------------------------------------------------------------------------------------------------------
// (b) one member: a restart restores the committed entries in order

/// ALLOW: a new one-member journal is created private, its appends are acknowledged, and a restart returns them in
/// commit order and keeps appending. DENY: the directory opened for another trust domain or cluster is damage (the
/// start is refused); a directory or file readable by others is refused (SEAM-13 INV-ID-58).
#[test]
fn s54_raft_one_member_restart_restores_entries_in_order() {
    let s = Scratch::new("single");
    let d = s.member(1);
    let (j, got) = ReplicatedJournal::open(&d, TD, CL).unwrap();
    assert!(got.is_empty());
    assert_eq!(
        std::fs::metadata(&d).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for f in [LOG_FILE, SM_FILE] {
        assert_eq!(
            std::fs::metadata(d.join(f)).unwrap().permissions().mode() & 0o777,
            0o600,
            "{f}"
        );
    }
    for id in [3, 1, 2] {
        j.append(&entry(id)).unwrap();
    }
    j.close().unwrap();
    let (j, got) = ReplicatedJournal::open(&d, TD, CL).unwrap();
    assert_eq!(got, vec![entry(3), entry(1), entry(2)], "commit order");
    j.append(&entry(4)).unwrap();
    j.close().unwrap();
    assert_eq!(
        ReplicatedJournal::open(&d, TD, CL)
            .and_then(|(j, got)| j.close().map(|()| got))
            .unwrap(),
        vec![entry(3), entry(1), entry(2), entry(4)]
    );
    // DENY: another configuration's directory is never served
    for (td, cl) in [("dev-other", CL), (TD, [0xC2; 16])] {
        let r = ReplicatedJournal::open(&d, td, cl).and_then(|(j, _)| j.close());
        assert!(matches!(r, Err(JournalError::Damaged(_))), "{r:?}");
    }
    // DENY: not private
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        ReplicatedJournal::open(&d, TD, CL).map(|_| ()),
        Err(JournalError::NotPrivate(_))
    ));
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(d.join(LOG_FILE), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        ReplicatedJournal::open(&d, TD, CL).map(|_| ()),
        Err(JournalError::NotPrivate(_))
    ));
    std::fs::set_permissions(d.join(LOG_FILE), std::fs::Permissions::from_mode(0o600)).unwrap();
    // PRESERVE: the same directory still opens for its own domain and cluster
    let (j, got) = ReplicatedJournal::open(&d, TD, CL).unwrap();
    assert_eq!(got.len(), 4);
    j.close().unwrap();
}

// -------------------------------------------------------------------------------------------------------------
// (c) the state machine refuses a record that does not belong to the journal

fn propose(j: &ReplicatedJournal, payload: Vec<u8>) -> Applied {
    let raft = j.member().unwrap().raft.clone();
    run_on(&j.handle, APPEND_TIMEOUT, async move {
        raft.client_write(JournalRecord(payload)).await
    })
    .unwrap()
    .unwrap()
    .data
}

/// DENY: a committed record of another trust domain or cluster, one carrying two entries and bytes that are no feed
/// payload are refused at apply (never stored, never served after a restart). ALLOW: the journal's own record is
/// accepted.
#[test]
fn s54_raft_the_state_machine_refuses_a_foreign_record() {
    let s = Scratch::new("foreign");
    let d = s.member(1);
    let (j, _) = ReplicatedJournal::open(&d, TD, CL).unwrap();
    let two = encode_unsigned(&RevocationFeed {
        cluster_id: CL,
        trust_domain: TD.to_owned(),
        generation: 9_000,
        base_generation: 0,
        issued_at_ms: 9_000,
        entries: vec![entry(7), entry(8)],
        trust_bundle_generation: 0,
        heartbeat: false,
    })
    .unwrap();
    for (what, payload) in [
        (
            "another trust domain",
            encode_record("dev-other", CL, &entry(5)).unwrap(),
        ),
        (
            "another cluster",
            encode_record(TD, [0xC2; 16], &entry(5)).unwrap(),
        ),
        ("two entries", two),
        ("not a feed payload", b"not cbor".to_vec()),
    ] {
        assert!(!propose(&j, payload).accepted, "{what} was accepted");
    }
    assert!(j.committed().unwrap().is_empty());
    let own = propose(&j, encode_record(TD, CL, &entry(6)).unwrap());
    assert!(own.accepted);
    assert_eq!(j.committed().unwrap(), vec![entry(6)]);
    j.close().unwrap();
    let (j, got) = ReplicatedJournal::open(&d, TD, CL).unwrap();
    assert_eq!(
        got,
        vec![entry(6)],
        "only the accepted record survives a restart"
    );
    j.close().unwrap();
}

/// A snapshot built on one member installs on another with the same records (ALLOW); an image carrying a record of
/// another trust domain is damage and is not installed, the target unchanged (DENY).
#[test]
fn s54_raft_a_snapshot_installs_only_the_journals_own_records() {
    let s = Scratch::new("snap");
    let (a, b) = (s.member(1), s.member(2));
    let (j, _) = ReplicatedJournal::open(&a, TD, CL).unwrap();
    j.append(&entry(1)).unwrap();
    j.append(&entry(2)).unwrap();
    let mut sm_a = j.member().unwrap().sm.clone();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let snap = rt
        .block_on(async { sm_a.get_snapshot_builder().await.build_snapshot().await })
        .unwrap();
    let records = sm_a.records().unwrap();
    assert_eq!(records.len(), 2);
    drop(sm_a);
    j.close().unwrap();
    prepare_dir(&b).unwrap();
    let mut sm_b = RedbStateMachine::open(&b, TD, CL).unwrap();
    rt.block_on(sm_b.install_snapshot(&snap.meta, snap.snapshot.clone()))
        .unwrap();
    assert_eq!(sm_b.records().unwrap(), records);
    // DENY: the same image with a foreign record
    let mut img = codec::decode_snapshot(snap.snapshot.get_ref()).unwrap();
    img.applied
        .insert(99, encode_record("dev-other", CL, &entry(9)).unwrap());
    let tampered = Box::new(std::io::Cursor::new(codec::encode_snapshot(&img)));
    assert!(
        rt.block_on(sm_b.install_snapshot(&snap.meta, tampered))
            .is_err()
    );
    assert_eq!(sm_b.records().unwrap(), records, "the target is unchanged");
    // the snapshot file on disk is private too
    assert_eq!(
        std::fs::metadata(b.join(store::SNAPSHOT_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

/// The codec refuses what it cannot read back and every malformed value (no guessing).
#[test]
fn s54_raft_codec_round_trips_and_refuses_malformed_values() {
    use openraft::{CommittedLeaderId, Entry, EntryPayload, LogId, Vote};
    let lid = LogId::new(CommittedLeaderId::new(7, 2), 42);
    let e = Entry::<VerifierRaft> {
        log_id: lid,
        payload: EntryPayload::Normal(JournalRecord(b"rec".to_vec())),
    };
    let bytes = codec::encode_entry(&e).unwrap();
    let back = codec::decode_entry(&bytes).unwrap();
    assert_eq!(back.log_id, lid);
    assert!(matches!(back.payload, EntryPayload::Normal(ref r) if r.0 == b"rec"));
    let v = Vote::new_committed(9, 3);
    assert_eq!(codec::decode_vote(&codec::encode_vote(&v)).unwrap(), v);
    let mut bad = bytes.clone();
    bad[0] = b'K'; // the KMS harness's magic is not this journal's
    assert_eq!(
        codec::decode_entry(&bad).map(|_| ()),
        Err(codec::CodecError::BadMagic)
    );
    assert_eq!(
        codec::decode_entry(&bytes[..bytes.len() - 1]).map(|_| ()),
        Err(codec::CodecError::Truncated)
    );
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(
        codec::decode_entry(&long).map(|_| ()),
        Err(codec::CodecError::TrailingBytes)
    );
    let big = Entry::<VerifierRaft> {
        log_id: lid,
        payload: EntryPayload::Normal(JournalRecord(vec![0; (1 << 20) + 1])),
    };
    assert_eq!(
        codec::encode_entry(&big).map(|_| ()),
        Err(codec::CodecError::TooLarge)
    );
}
