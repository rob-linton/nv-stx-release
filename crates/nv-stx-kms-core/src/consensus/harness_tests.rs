//! Engine harness for the OD-KMS-02 candidate (b) (WP-M0-16 task 1). `#[cfg(test)]` only.
//!
//! Three members run in one process over an in-memory network with per-member isolation; each member has its own
//! redb files in a temporary directory. Child-process cases re-execute this test binary (`std::env::current_exe`)
//! with an environment marker and `SIGKILL` it at an injected point.
//!
//! Honesty labels: several members in one process are **never quorum or HA evidence** (SEAM-22); the kill cases prove
//! crash consistency through the page cache and `fsync` ordering, **not** power-loss durability. Harness health:
//! before each cluster case every member must report the same leader and have applied the leader's log; otherwise
//! the case panics with "harness unhealthy" (NoData, never a result).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use openraft::error::{InstallSnapshotError, RPCError, RaftError, RemoteError, Unreachable};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::storage::RaftLogStorage;
use openraft::testing::{StoreBuilder, Suite};
use openraft::{
    CommittedLeaderId, EmptyNode, Entry, EntryPayload, LogId, Membership, Raft, ServerState,
    StoredMembership,
};

use super::adapter::{
    ELECTION_TIMEOUT_MAX_MS, KmsCommand, KmsRaftConfig, MAX_EPOCH, RedbLogStore, RedbStateMachine,
    SNAPSHOT_TMP, StoreError, epoch_term, kms_config, seed_initial_vote,
};
use super::codec::SnapshotImage;
use super::engine::{ConsensusEngine, EngineError, OpenraftEngine};

type C = KmsRaftConfig;

const CHILD_ENV: &str = "NVSTX_KMS_HARNESS_CHILD";
/// A wait is NoData only after this long with no progress (no change in any member's term, state, leader, last log
/// index or last applied index), so a slow but advancing group under workspace load is never cut off by a fixed
/// budget.
const STALL: Duration = Duration::from_secs(30);
/// Hard cap on any one wait (endless election churn counts as progress and ends here, as NoData).
const CAP: Duration = Duration::from_secs(300);
const POLL: Duration = Duration::from_millis(20);
/// Injected per-RPC latency of the load-proxy cases (milliseconds; 2× the heartbeat interval).
const PROXY_LATENCY_MS: u64 = 100;

pub(super) type Metrics = openraft::RaftMetrics<u64, EmptyNode>;
type Signature = Vec<(u64, u64, Option<u64>, Option<u64>, Option<u64>, ServerState)>;

/// Polls the members' metrics every 20 ms until `done` returns a value. Fails as NoData after [`STALL`] without
/// progress or at [`CAP`]; never fails a case on a fixed deadline. Shared with the peer-network cases.
pub(super) async fn wait_progress<T>(
    rafts: &[(u64, Raft<C>)],
    what: &str,
    mut done: impl FnMut(&[(u64, Metrics)]) -> Option<T>,
) -> T {
    let start = std::time::Instant::now();
    let mut last_change = start;
    let mut last_sig: Option<Signature> = None;
    loop {
        let ms: Vec<(u64, Metrics)> = rafts
            .iter()
            .map(|(i, r)| (*i, r.metrics().borrow().clone()))
            .collect();
        if let Some(t) = done(&ms) {
            return t;
        }
        let sig: Signature = ms
            .iter()
            .map(|(i, m)| {
                (
                    *i,
                    m.current_term,
                    m.current_leader,
                    m.last_log_index,
                    m.last_applied.map(|l| l.index),
                    m.state,
                )
            })
            .collect();
        if last_sig.as_ref() != Some(&sig) {
            last_sig = Some(sig);
            last_change = std::time::Instant::now();
        }
        if last_change.elapsed() > STALL {
            panic!("harness unhealthy (NoData): {what}: no progress for {STALL:?}: {last_sig:?}");
        }
        if start.elapsed() > CAP {
            panic!("harness unhealthy (NoData): {what}: not reached within {CAP:?}: {last_sig:?}");
        }
        tokio::time::sleep(POLL).await;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// temporary directories

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) struct TempDir(PathBuf);

impl TempDir {
    pub(super) fn new(tag: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!(
            "nvstx-kms-harness-{}-{tag}-{}",
            std::process::id(),
            DIR_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
    pub(super) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// in-memory network with isolation

#[derive(Clone, Default)]
struct Router {
    inner: Arc<Mutex<RouterInner>>,
}

#[derive(Default)]
struct RouterInner {
    nodes: BTreeMap<u64, Raft<C>>,
    isolated: HashSet<u64>,
    /// Test-only latency added before every RPC (load proxy; 0 by default).
    delay_ms: u64,
}

impl Router {
    fn set_delay_ms(&self, ms: u64) {
        self.inner.lock().unwrap().delay_ms = ms;
    }
    async fn delay(&self) {
        let ms = self.inner.lock().unwrap().delay_ms;
        if ms > 0 {
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
    }
    fn add(&self, id: u64, raft: Raft<C>) {
        self.inner.lock().unwrap().nodes.insert(id, raft);
    }
    fn remove(&self, id: u64) {
        self.inner.lock().unwrap().nodes.remove(&id);
    }
    fn isolate(&self, id: u64) {
        self.inner.lock().unwrap().isolated.insert(id);
    }
    fn target(&self, from: u64, to: u64) -> Result<Raft<C>, std::io::Error> {
        let g = self.inner.lock().unwrap();
        if g.isolated.contains(&from) || g.isolated.contains(&to) {
            return Err(std::io::Error::other(format!("link {from}->{to} dropped")));
        }
        g.nodes
            .get(&to)
            .cloned()
            .ok_or_else(|| std::io::Error::other(format!("member {to} down")))
    }
}

struct NetFactory {
    from: u64,
    router: Router,
}

struct Net {
    from: u64,
    to: u64,
    router: Router,
}

impl RaftNetworkFactory<C> for NetFactory {
    type Network = Net;
    async fn new_client(&mut self, target: u64, _node: &EmptyNode) -> Net {
        Net {
            from: self.from,
            to: target,
            router: self.router.clone(),
        }
    }
}

impl RaftNetwork<C> for Net {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<C>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, EmptyNode, RaftError<u64>>> {
        self.router.delay().await;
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
        rpc: InstallSnapshotRequest<C>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, EmptyNode, RaftError<u64, InstallSnapshotError>>,
    > {
        self.router.delay().await;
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
        self.router.delay().await;
        let raft = self
            .router
            .target(self.from, self.to)
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))?;
        raft.vote(rpc)
            .await
            .map_err(|e| RPCError::RemoteError(RemoteError::new(self.to, e)))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// cluster

struct Member {
    raft: Raft<C>,
    sm: RedbStateMachine,
    /// Weak handles to the member's two databases; `stop` waits until both are gone.
    dbs: [std::sync::Weak<redb::Database>; 2],
}

struct Cluster {
    router: Router,
    dirs: BTreeMap<u64, TempDir>,
    members: BTreeMap<u64, Member>,
}

impl Cluster {
    fn new(ids: &[u64]) -> Cluster {
        Cluster {
            router: Router::default(),
            dirs: ids
                .iter()
                .map(|&i| (i, TempDir::new(&format!("m{i}"))))
                .collect(),
            members: BTreeMap::new(),
        }
    }

    fn log_path(&self, id: u64) -> PathBuf {
        self.dirs[&id].path().join("log.redb")
    }

    async fn start(&mut self, id: u64, sealed: bool) {
        let log = RedbLogStore::open(&self.log_path(id)).unwrap();
        let sm = RedbStateMachine::open(&self.dirs[&id].path().join("sm")).unwrap();
        let cfg = Arc::new(kms_config(sealed).unwrap());
        let net = NetFactory {
            from: id,
            router: self.router.clone(),
        };
        let dbs = [log.db_handle(), sm.db_handle()];
        let raft = Raft::new(id, cfg, net, log, sm.clone()).await.unwrap();
        self.router.add(id, raft.clone());
        self.members.insert(id, Member { raft, sm, dbs });
    }

    /// Shuts the member down and waits until every handle to its databases is dropped, so the files can be reopened
    /// (openraft's replication tasks may hold log-reader clones after `shutdown()` returns, longer under load).
    async fn stop(&mut self, id: u64) {
        if let Some(m) = self.members.remove(&id) {
            self.router.remove(id);
            m.raft.shutdown().await.unwrap();
            let dbs = m.dbs.clone();
            drop(m);
            let start = std::time::Instant::now();
            while dbs.iter().any(|w| w.strong_count() > 0) {
                if start.elapsed() > STALL {
                    panic!(
                        "harness unhealthy (NoData): member {id}'s databases still open {STALL:?} after shutdown"
                    );
                }
                tokio::time::sleep(POLL).await;
            }
        }
    }

    fn raft(&self, id: u64) -> &Raft<C> {
        &self.members[&id].raft
    }

    fn engine(&self, id: u64) -> OpenraftEngine {
        OpenraftEngine::new(self.raft(id).clone())
    }

    fn applied(&self, id: u64) -> Vec<Vec<u8>> {
        self.members[&id]
            .sm
            .applied_commands()
            .unwrap()
            .into_values()
            .collect()
    }

    async fn initialize(&self, id: u64) {
        let ids: BTreeSet<u64> = self.dirs.keys().copied().collect();
        self.raft(id).initialize(ids).await.unwrap();
    }

    fn handles(&self) -> Vec<(u64, Raft<C>)> {
        self.members
            .iter()
            .map(|(i, m)| (*i, m.raft.clone()))
            .collect()
    }

    /// Harness-health gate: converged when every running member reports the same leader `L`, `L` is a running member
    /// in state `Leader`, and every member has applied `L`'s last log index. The leader is re-read on every poll, so
    /// a leader deposed under load is never waited for; a stall is NoData ([`wait_progress`]).
    async fn healthy_leader(&self) -> u64 {
        wait_progress(&self.handles(), "converged leader", |ms| {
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
        .await
    }

    /// Waits until member `id`'s metrics satisfy `pred` (NoData on stall or cap).
    async fn wait_member(&self, id: u64, what: &str, pred: impl Fn(&Metrics) -> bool) -> Metrics {
        wait_progress(&[(id, self.raft(id).clone())], what, |ms| {
            ms.first().filter(|(_, m)| pred(m)).map(|(_, m)| m.clone())
        })
        .await
    }

    /// Waits until member `id` has applied `cmd` (NoData on stall or cap).
    async fn wait_applied(&self, id: u64, cmd: &[u8]) {
        let what = format!("member {id} applies {:?}", String::from_utf8_lossy(cmd));
        wait_progress(&self.handles(), &what, |_| {
            contains(&self.applied(id), cmd).then_some(())
        })
        .await;
    }

    /// Proposes `cmd` on the converged leader and returns its committed index; on `NotLeader` (leadership moved under
    /// load) re-converges and retries, as a SEAM-15 client does on `KMS_NOT_LEADER`. Not used where a case asserts
    /// on a specific member's acknowledgement.
    async fn propose(&self, cmd: &[u8]) -> u64 {
        for _ in 0..100 {
            let l = self.healthy_leader().await;
            match self.engine(l).propose(cmd.to_vec()).await {
                Ok(i) => return i,
                Err(EngineError::NotLeader(_)) => continue,
                Err(e) => panic!("proposal failed on leader {l}: {e}"),
            }
        }
        panic!("harness unhealthy (NoData): leadership moved on 100 consecutive proposals");
    }
}

fn contains(applied: &[Vec<u8>], cmd: &[u8]) -> bool {
    applied.iter().any(|c| c == cmd)
}

// ---------------------------------------------------------------------------------------------------------------
// CT-KMS-08 (engine-harness part)

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ct_kms_08_uncommitted_proposal_is_never_acknowledged_or_applied() {
    let mut c = Cluster::new(&[1, 2, 3]);
    for id in [1, 2, 3] {
        c.start(id, false).await;
    }
    c.initialize(1).await;
    // Control: with all links up the proposal commits and is acknowledged with its index.
    let idx = c.propose(b"committed-before-kill").await;
    assert!(idx > 0);
    let leader = c.healthy_leader().await;
    let followers: Vec<u64> = [1, 2, 3].into_iter().filter(|&i| i != leader).collect();

    // Case: the leader is cut off after accepting a proposal; it cannot reach a quorum.
    c.router.isolate(leader);
    let raft = c.raft(leader).clone();
    let pending =
        tokio::spawn(async move { raft.client_write(KmsCommand(b"uncommitted".to_vec())).await });
    tokio::time::sleep(Duration::from_millis(10 * ELECTION_TIMEOUT_MAX_MS)).await;
    assert!(
        !pending.is_finished(),
        "no acknowledgement without a quorum"
    );
    for f in &followers {
        assert!(
            !contains(&c.applied(*f), b"uncommitted"),
            "member {f} applied an uncommitted entry"
        );
    }

    // Kill the leader; the survivors elect a new one and keep committing.
    c.stop(leader).await;
    let outcome = pending.await.unwrap();
    assert!(
        outcome.is_err(),
        "the killed leader never acknowledged the uncommitted proposal"
    );
    let new = c.healthy_leader().await;
    assert_ne!(new, leader);
    c.propose(b"after-kill").await;
    for f in &followers {
        c.wait_applied(*f, b"after-kill").await;
        let applied = c.applied(*f);
        // Control survives the leader's death; the uncommitted entry is applied nowhere.
        assert!(
            contains(&applied, b"committed-before-kill"),
            "member {f} lost a committed entry"
        );
        assert!(
            !contains(&applied, b"uncommitted"),
            "member {f} applied the uncommitted entry"
        );
    }
    for id in followers {
        c.stop(id).await;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// C5 campaign control (OD-KMS-16) and seeded initial term (OD-KMS-07)

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c5_sealed_members_never_campaign_until_enabled() {
    let mut c = Cluster::new(&[1, 2, 3]);
    c.start(1, false).await;
    c.start(2, true).await;
    c.start(3, true).await;
    c.initialize(1).await;
    assert_eq!(c.healthy_leader().await, 1);
    c.stop(1).await;
    let terms: Vec<u64> = [2, 3]
        .iter()
        .map(|&i| c.raft(i).metrics().borrow().current_term)
        .collect();

    // Case: over ten maximum election timeouts no sealed member becomes candidate and no term advances.
    tokio::time::sleep(Duration::from_millis(10 * ELECTION_TIMEOUT_MAX_MS + 500)).await;
    for (i, id) in [2u64, 3].iter().enumerate() {
        let m = c.raft(*id).metrics().borrow().clone();
        assert_eq!(
            m.state,
            ServerState::Follower,
            "sealed member {id} campaigned"
        );
        assert_eq!(
            m.current_term, terms[i],
            "sealed member {id} advanced its term"
        );
    }

    // Control: after unseal, campaigning is enabled and the member wins and commits.
    c.engine(2).set_campaign(true);
    c.wait_member(2, "unsealed member leads", |m| {
        m.state == ServerState::Leader
    })
    .await;
    assert!(c.engine(2).current_term() > terms[0]);
    // Member 3 is still sealed, so member 2 stays the only possible leader; its own acknowledgement is asserted.
    c.engine(2).propose(b"after-unseal".to_vec()).await.unwrap();
    for id in [2, 3] {
        c.stop(id).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c5_seeded_vote_lifts_every_later_term_above_the_epoch() {
    seeded_vote_case(0).await;
}

/// The same case with [`PROXY_LATENCY_MS`] injected into every RPC: a load proxy under which the previous
/// fixed-deadline gate failed 9 of 9 runs (WP-M0-16 de-flake evidence).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn c5_seeded_vote_holds_under_injected_latency() {
    seeded_vote_case(PROXY_LATENCY_MS).await;
}

async fn seeded_vote_case(delay_ms: u64) {
    let mut c = Cluster::new(&[1, 2, 3]);
    c.router.set_delay_ms(delay_ms);
    for id in [1, 2, 3] {
        c.start(id, false).await;
    }
    c.initialize(1).await;
    c.propose(b"before-restore").await;
    let leader = c.healthy_leader().await;
    // Control: an unseeded group runs at small terms.
    let unseeded_term = c.engine(leader).current_term();
    assert!(unseeded_term < (1 << 40), "unseeded term {unseeded_term}");
    for id in [1, 2, 3] {
        c.stop(id).await;
    }

    // Case: a restore at epoch 3 seeds every member's vote, then the group restarts.
    let epoch = 3;
    for id in [1, 2, 3] {
        let mut log = RedbLogStore::open(&c.log_path(id)).unwrap();
        seed_initial_vote(&mut log, id, epoch).await.unwrap();
        assert_eq!(
            Some(log.read_vote().await.unwrap().unwrap().leader_id.term),
            epoch_term(epoch)
        );
    }
    // DENY: an epoch that does not fit the 24-bit field is refused, never truncated to a lower term.
    {
        let probe = TempDir::new("epoch");
        let mut log = RedbLogStore::open(&probe.path().join("log.redb")).unwrap();
        assert!(epoch_term(MAX_EPOCH + 1).is_none());
        assert!(seed_initial_vote(&mut log, 1, MAX_EPOCH + 1).await.is_err());
        assert_eq!(
            log.read_vote().await.unwrap(),
            None,
            "a refused seed writes nothing"
        );
        // PRESERVE: the largest epoch seeds the largest epoch term.
        seed_initial_vote(&mut log, 1, MAX_EPOCH).await.unwrap();
        assert_eq!(
            log.read_vote().await.unwrap().unwrap().leader_id.term,
            u64::from(MAX_EPOCH) << 40
        );
    }
    // Restart with members 2 and 3 sealed so member 1 is the only candidate at the seeded term (every member holds
    // `Vote(T0, self)`, so simultaneous candidates would split the vote); campaigning is enabled after the gate.
    c.start(1, false).await;
    c.start(2, true).await;
    c.start(3, true).await;
    let leader = c.healthy_leader().await;
    assert_eq!(leader, 1);
    for id in [2, 3] {
        c.engine(id).set_campaign(true);
    }
    let idx = c.propose(b"after-restore").await;
    let leader = c.healthy_leader().await;
    let t = c.engine(leader).current_term();
    assert!(
        Some(t) > epoch_term(epoch),
        "term {t} not above the epoch term"
    );
    let applied = c.members[&leader].sm.applied_commands().unwrap();
    assert!(
        applied.values().any(|v| v == b"before-restore"),
        "data before the restore survives"
    );
    assert_eq!(
        applied.get(&idx).map(Vec::as_slice),
        Some(&b"after-restore"[..])
    );
    for id in [1, 2, 3] {
        c.stop(id).await;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// C4 crash consistency in a child process (SIGKILL)

fn entry(i: u64) -> Entry<C> {
    Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 1), i),
        payload: EntryPayload::Normal(KmsCommand(format!("e{i}").into_bytes())),
    }
}

fn say(line: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}").unwrap();
    out.flush().unwrap();
}

fn park_forever() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Runs this test in a child process with `marker`, waits for `needle` on its stdout, then SIGKILLs it.
fn run_child_until(test: &str, marker: String, needle: &str) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads", "1"])
        .env(CHILD_ENV, marker)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let mut seen = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(left) {
            Ok(line) if line == needle => break,
            Ok(line) => seen.push(line),
            Err(_) => {
                let _ = child.kill();
                panic!("harness unhealthy (NoData): child never printed {needle:?}; saw {seen:?}");
            }
        }
    }
    child.kill().unwrap(); // SIGKILL on Unix
    child.wait().unwrap();
}

#[test]
fn c4_log_append_survives_kill_after_commit_and_not_before() {
    if let Ok(m) = std::env::var(CHILD_ENV) {
        if let Some(dir) = m.strip_prefix("log:") {
            let store = RedbLogStore::open(&Path::new(dir).join("log.redb")).unwrap();
            for i in 1..=5 {
                store.append_durable([entry(i)]).unwrap();
                say(&format!("committed {i}"));
            }
            store
                .append_with_hook([entry(6)], || {
                    say("before-commit 6");
                    park_forever()
                })
                .unwrap();
            park_forever();
        }
        return;
    }
    let dir = TempDir::new("c4log");
    run_child_until(
        "consensus::harness_tests::c4_log_append_survives_kill_after_commit_and_not_before",
        format!("log:{}", dir.path().display()),
        "before-commit 6",
    );
    let store = RedbLogStore::open(&dir.path().join("log.redb")).unwrap();
    let got: Vec<u64> = store
        .entries()
        .unwrap()
        .iter()
        .map(|e| e.log_id.index)
        .collect();
    // Case: every entry whose commit() returned before the kill is present.
    // Control: the entry staged but not committed when the process died is absent, and the store opens cleanly.
    assert_eq!(got, vec![1, 2, 3, 4, 5]);
}

fn image(id: &str, idx: u64, cmds: &[(u64, &str)]) -> SnapshotImage {
    SnapshotImage {
        snapshot_id: id.to_string(),
        last_applied: Some(LogId::new(CommittedLeaderId::new(1, 1), idx)),
        membership: StoredMembership::new(
            Some(LogId::new(CommittedLeaderId::new(1, 1), 1)),
            Membership::new(vec![BTreeSet::from([1, 2, 3])], None),
        ),
        applied: cmds
            .iter()
            .map(|(i, c)| (*i, c.as_bytes().to_vec()))
            .collect(),
    }
}

#[test]
fn c4_snapshot_install_killed_before_rename_keeps_the_previous_snapshot() {
    if let Ok(m) = std::env::var(CHILD_ENV) {
        if let Some(dir) = m.strip_prefix("snap:") {
            let sm = RedbStateMachine::open(Path::new(dir)).unwrap();
            sm.install_image(&image("A", 3, &[(2, "a2"), (3, "a3")]), || {})
                .unwrap();
            say("installed A");
            sm.install_image(&image("B", 9, &[(9, "b9")]), || {
                say("tmp-written B");
                park_forever()
            })
            .unwrap();
            park_forever();
        }
        return;
    }
    let dir = TempDir::new("c4snap");
    run_child_until(
        "consensus::harness_tests::c4_snapshot_install_killed_before_rename_keeps_the_previous_snapshot",
        format!("snap:{}", dir.path().display()),
        "tmp-written B",
    );
    assert!(
        dir.path().join(SNAPSHOT_TMP).exists(),
        "the kill point is after the temp file was written"
    );
    let sm = RedbStateMachine::open(dir.path()).unwrap();
    // Case: the interrupted install left the previous snapshot intact; the temp file is removed on open.
    // Control: the completed install (A) is what a reopened member serves.
    let snap = sm.read_snapshot_file().unwrap().unwrap();
    assert_eq!(snap.snapshot_id, "A");
    assert!(!dir.path().join(SNAPSHOT_TMP).exists());
    let applied = sm.applied_commands().unwrap();
    assert_eq!(applied.get(&3).map(Vec::as_slice), Some(&b"a3"[..]));
    assert!(!applied.contains_key(&9));
}

// ---------------------------------------------------------------------------------------------------------------
// openraft's own storage conformance suite against the redb adapter

struct Builder;

impl StoreBuilder<C, RedbLogStore, RedbStateMachine, TempDir> for Builder {
    async fn build(&self) -> Result<(TempDir, RedbLogStore, RedbStateMachine), StoreError> {
        let d = TempDir::new("suite");
        let log = RedbLogStore::open(&d.path().join("log.redb"))?;
        let sm = RedbStateMachine::open(&d.path().join("sm"))?;
        Ok((d, log, sm))
    }
}

#[test]
fn openraft_storage_suite_passes_on_the_redb_adapter() {
    Suite::test_all(Builder).unwrap();
}
