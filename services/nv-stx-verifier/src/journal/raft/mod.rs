//! The replicated verifier journal (SEAM-13 §3.2 `src/journal/`, §3.21 "Verifier state and HA", OD-ID-03 (a); S5.4
//! slice 2, WP-D4-04 task 0): verifier members agree on one stream of journal records through openraft over redb, so
//! an entry is acknowledged only once a majority of the members holds it durably, and a member that restarts or lags
//! catches up from the others.
//!
//! **Records.** A record is slice 1's ([`crate::journal`]): the §3.16 feed payload of a snapshot carrying exactly one
//! entry, at that entry's `effective_generation`. The state machine applies a committed record only after slice 1's
//! checks (it decodes, it is this trust domain's and cluster's, it carries exactly one entry); one that fails them is
//! refused on every member alike and never reaches the feed ([`store`]).
//!
//! **Contract** (slice 1's [`crate::journal::Journal`]'s). [`ReplicatedJournal::open`] returns the journal with every
//! committed entry, in commit order. [`ReplicatedJournal::append`] returns `Ok` only after the record is committed by
//! a majority of the members (each synced it, [`store::RedbLogStore`]) and applied; with no quorum within the append
//! timeout, or when this member is not the leader, it returns an error and acknowledges nothing.
//!
//! **Async.** openraft is async, while `FeedLog::append` runs under the feed's `std::sync::Mutex` inside serve's async
//! handlers (the lock makes a decision and its revocation entry one step). The journal therefore runs its members on
//! **its own runtime** (two threads, `nv-stx-verifier-raft`), never on the caller's: [`ReplicatedJournal::append`]
//! hands the write to that runtime and waits on a channel, inside `tokio::task::block_in_place` when called from a
//! multi-thread runtime (serve's), so the caller's other tasks move to other workers meanwhile. Waiting never depends
//! on the caller's runtime making progress (no deadlock), and the wait is bounded by the append timeout. The feed lock
//! is held across the commit, as it is across slice 1's `fdatasync`: a request that needs the feed waits for it.
//!
//! **Files** (`serve --journal-raft DIR`, SEAM-13 INV-ID-58). `DIR` is created 0700 when absent and used only when it is
//! a directory owned by this process and private; it holds `log.redb`, `sm.redb` (created 0600) and `snapshot`, each
//! used only when a regular file owned by this process and private.
//!
//! **Development scope.** `serve` runs a one-member group (OD-ID-03 allows one member in development), initialized on
//! the first start and restored on every later one. Members on other cards need a network transport, a later slice;
//! the tests' three members run in one process over an in-memory network, which is engine evidence only, never quorum
//! or HA evidence.
//!
//! **Residual.** An append that timed out has an unknown outcome: the record stays in the leader's log and can still
//! commit later. It is then served after the next restart, never before; since every journal entry only revokes, that
//! errs towards revoking.
//!
//! Nothing here logs an entry: only counts and log indices.

pub(crate) mod codec;
pub(crate) mod store;
#[cfg(test)]
mod tests;

use core::fmt;
use std::collections::BTreeSet;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_identity::revocation::RevocationEntry;
use openraft::error::{InstallSnapshotError, RPCError, RaftError, Unreachable};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::{Config, EmptyNode, Raft, ServerState};
use tokio::runtime::{Handle, Runtime, RuntimeFlavor};

use self::store::{LOG_FILE, RedbLogStore, RedbStateMachine, SM_FILE, SNAPSHOT_FILE};
use super::{JournalError, decode_record, encode_record};

/// A journal record proposed through consensus (slice 1's single-entry feed payload). `Debug` shows only the length.
#[derive(Clone, PartialEq, Eq, Default)]
pub(crate) struct JournalRecord(pub(crate) Vec<u8>);

impl fmt::Debug for JournalRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JournalRecord({} bytes)", self.0.len())
    }
}

/// What applying an entry returns to its proposer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Applied {
    /// The log index it was applied at.
    pub(crate) index: u64,
    /// Whether the state machine accepted the record (a refused record is not stored and never reaches the feed).
    pub(crate) accepted: bool,
}

openraft::declare_raft_types!(
    /// openraft type configuration of the verifier journal group.
    pub(crate) VerifierRaft:
        D = JournalRecord,
        R = Applied,
        NodeId = u64,
        Node = EmptyNode,
        Entry = openraft::Entry<VerifierRaft>,
        SnapshotData = Cursor<Vec<u8>>,
        AsyncRuntime = openraft::TokioRuntime,
);

/// The one member of a development group.
pub(crate) const SINGLE_MEMBER: u64 = 1;
/// Election timing (milliseconds). openraft 0.9 also uses the heartbeat interval as every append-entries deadline,
/// and a follower's append includes a redb sync, so it is not lower than the KMS harness's measured 150 ms.
const ELECTION_TIMEOUT_MIN_MS: u64 = 500;
const ELECTION_TIMEOUT_MAX_MS: u64 = 1000;
const HEARTBEAT_MS: u64 = 150;
/// How long an append waits for its commit before it is refused.
pub(crate) const APPEND_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a start waits for the one-member group to lead and apply its log.
const OPEN_TIMEOUT: Duration = Duration::from_secs(20);
/// Added to a wait on the journal's runtime beyond its own timeout (the channel's bound, should that runtime stop).
const GRACE: Duration = Duration::from_secs(2);

/// The openraft configuration of a journal member.
pub(crate) fn journal_config() -> Result<Config, JournalError> {
    Config {
        cluster_name: "nv-stx-verifier-journal".to_owned(),
        election_timeout_min: ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max: ELECTION_TIMEOUT_MAX_MS,
        heartbeat_interval: HEARTBEAT_MS,
        ..Config::default()
    }
    .validate()
    .map_err(|e| JournalError::Io(format!("raft config: {e}")))
}

/// A one-member group has no peers: every RPC is unreachable (no network transport in this slice).
pub(crate) struct NoPeers;

impl RaftNetworkFactory<VerifierRaft> for NoPeers {
    type Network = NoPeers;
    async fn new_client(&mut self, _target: u64, _node: &EmptyNode) -> NoPeers {
        NoPeers
    }
}

fn unreachable<E: std::error::Error>() -> RPCError<u64, EmptyNode, E> {
    RPCError::Unreachable(Unreachable::new(&std::io::Error::other(
        "no peer transport in a one-member journal",
    )))
}

impl RaftNetwork<VerifierRaft> for NoPeers {
    async fn append_entries(
        &mut self,
        _rpc: AppendEntriesRequest<VerifierRaft>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, EmptyNode, RaftError<u64>>> {
        Err(unreachable())
    }

    async fn install_snapshot(
        &mut self,
        _rpc: InstallSnapshotRequest<VerifierRaft>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, EmptyNode, RaftError<u64, InstallSnapshotError>>,
    > {
        Err(unreachable())
    }

    async fn vote(
        &mut self,
        _rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, EmptyNode, RaftError<u64>>> {
        Err(unreachable())
    }
}

/// Creates `dir` 0700 when absent and checks it, then creates the two database files 0600 when absent and checks
/// every state file (module docs, "Files").
pub(crate) fn prepare_dir(dir: &Path) -> Result<(), JournalError> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
    let io = |p: &Path, e: std::io::Error| JournalError::Io(format!("{}: {e}", p.display()));
    let not_private =
        |p: &Path, what: &str| JournalError::NotPrivate(format!("{}: {what}", p.display()));
    let check = |p: &Path, want_dir: bool| -> Result<(), JournalError> {
        let m = std::fs::symlink_metadata(p).map_err(|e| io(p, e))?;
        let kind_ok = if want_dir {
            m.file_type().is_dir()
        } else {
            m.file_type().is_file()
        };
        if !kind_ok {
            return Err(not_private(
                p,
                if want_dir {
                    "not a directory"
                } else {
                    "not a regular file"
                },
            ));
        }
        // SEAM-13 INV-ID-58: a verifier state file is used only when this process owns it, through the store's rule
        nv_stx_identity::keystore::check_owned_by_process(&m)
            .map_err(|e| not_private(p, &e.to_string()))?;
        if m.mode() & 0o077 != 0 {
            return Err(not_private(p, "readable or writable by group or others"));
        }
        Ok(())
    };
    match std::fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .map_err(|e| io(dir, e))?;
        }
        Err(e) => return Err(io(dir, e)),
    }
    check(dir, true)?;
    for name in [LOG_FILE, SM_FILE] {
        let p = dir.join(name);
        match std::fs::symlink_metadata(&p) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&p)
                    .map_err(|e| io(&p, e))?;
                f.sync_all().map_err(|e| io(&p, e))?;
            }
            Err(e) => return Err(io(&p, e)),
        }
        check(&p, false)?;
    }
    let snap = dir.join(SNAPSHOT_FILE);
    if std::fs::symlink_metadata(&snap).is_ok() {
        check(&snap, false)?;
    }
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io(dir, e))
}

/// One running journal member: its engine handle, its state machine and weak handles to its two databases (a stop
/// waits until both are gone, so the files can be reopened).
#[derive(Clone)]
pub(crate) struct Member {
    pub(crate) raft: Raft<VerifierRaft>,
    pub(crate) sm: RedbStateMachine,
    pub(crate) dbs: [std::sync::Weak<redb::Database>; 2],
}

/// Starts member `id` over the (already checked) directory `dir` and the network `net`. Must run on the journal's
/// runtime: openraft spawns its tasks on the current one.
pub(crate) async fn start_member<N>(
    id: u64,
    dir: &Path,
    trust_domain: &str,
    cluster_id: [u8; 16],
    config: Arc<Config>,
    net: N,
) -> Result<Member, JournalError>
where
    N: RaftNetworkFactory<VerifierRaft>,
{
    let store = |e: openraft::StorageError<u64>| JournalError::Io(format!("raft store: {e}"));
    let log = RedbLogStore::open(&dir.join(LOG_FILE)).map_err(store)?;
    let sm = RedbStateMachine::open(dir, trust_domain, cluster_id).map_err(store)?;
    let dbs = [log.db_handle(), sm.db_handle()];
    let raft = Raft::new(id, config, net, log, sm.clone())
        .await
        .map_err(|e| JournalError::Unavailable(format!("raft start: {e}")))?;
    Ok(Member { raft, sm, dbs })
}

/// Runs `fut` on `h` and waits for it on this thread, at most `bound` (module docs, "Async"). `None` when it did not
/// finish within `bound` or `h`'s runtime is gone.
fn run_on<T: Send + 'static>(
    h: &Handle,
    bound: Duration,
    fut: impl Future<Output = T> + Send + 'static,
) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    h.spawn(async move {
        let _ = tx.send(fut.await);
    });
    let wait = move || rx.recv_timeout(bound).ok();
    match Handle::try_current() {
        // never blocks a runtime that must make progress for the wait to end: the future runs on `h`'s threads, and
        // block_in_place hands this worker's other tasks to the rest of the caller's runtime meanwhile
        Ok(cur) if cur.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(wait)
        }
        _ => wait(),
    }
}

/// The replicated journal of one trust domain and cluster, as seen by one member (module docs).
pub(crate) struct ReplicatedJournal {
    member: Option<Member>,
    handle: Handle,
    /// The journal's own runtime when [`ReplicatedJournal::open`] made it; `None` when attached to a runtime its
    /// caller owns (the tests' in-process group).
    rt: Option<Runtime>,
    trust_domain: String,
    cluster_id: [u8; 16],
    timeout: Duration,
}

impl fmt::Debug for ReplicatedJournal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplicatedJournal")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl ReplicatedJournal {
    /// Opens (or creates) the one-member journal in `dir` for `trust_domain` and `cluster_id`, on its own runtime:
    /// initialized on the first start, restored on a later one. Returns it with every committed entry, in commit
    /// order, once this member leads and has applied its whole log.
    ///
    /// # Errors
    /// The directory or a file is not private or not this process's ([`JournalError::NotPrivate`]); the stores do not
    /// open ([`JournalError::Io`]); the group does not lead within the start bound ([`JournalError::Unavailable`]); a
    /// stored record does not belong to this trust domain and cluster ([`JournalError::Damaged`]).
    pub(crate) fn open(
        dir: &Path,
        trust_domain: &str,
        cluster_id: [u8; 16],
    ) -> Result<(ReplicatedJournal, Vec<RevocationEntry>), JournalError> {
        prepare_dir(dir)?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("nv-stx-verifier-raft")
            .enable_all()
            .build()
            .map_err(|e| JournalError::Io(format!("raft runtime: {e}")))?;
        let config = Arc::new(journal_config()?);
        let (d, td) = (dir.to_path_buf(), trust_domain.to_owned());
        let started = run_on(rt.handle(), OPEN_TIMEOUT + GRACE, async move {
            let m = start_member(SINGLE_MEMBER, &d, &td, cluster_id, config, NoPeers).await?;
            let unavailable =
                |e: &dyn fmt::Display| JournalError::Unavailable(format!("raft: {e}"));
            if !m.raft.is_initialized().await.map_err(|e| unavailable(&e))? {
                m.raft
                    .initialize(BTreeSet::from([SINGLE_MEMBER]))
                    .await
                    .map_err(|e| unavailable(&e))?;
                tracing::info!("verifier raft journal: a new one-member group initialized");
            }
            m.raft
                .wait(Some(OPEN_TIMEOUT))
                .metrics(
                    |x| {
                        x.state == ServerState::Leader
                            && x.last_applied.map(|l| l.index) >= x.last_log_index
                    },
                    "the one member leads and has applied its log",
                )
                .await
                .map_err(|e| unavailable(&e))?;
            Ok::<Member, JournalError>(m)
        })
        .unwrap_or_else(|| Err(JournalError::Unavailable("raft start: no answer".into())));
        let member = match started {
            Ok(m) => m,
            Err(e) => {
                // never a blocking runtime drop here: `open` may run inside serve's async start
                rt.shutdown_background();
                return Err(e);
            }
        };
        let mut j = ReplicatedJournal {
            member: Some(member),
            handle: rt.handle().clone(),
            rt: Some(rt),
            trust_domain: trust_domain.to_owned(),
            cluster_id,
            timeout: APPEND_TIMEOUT,
        };
        let entries = match j.committed() {
            Ok(entries) => entries,
            Err(e) => {
                // the refused start releases the directory before it returns
                let _ = j.stop();
                return Err(e);
            }
        };
        tracing::info!(
            journal.entries = entries.len(),
            "verifier raft journal opened (one member)"
        );
        Ok((j, entries))
    }

    /// Test only: the journal as seen through `member` of a group whose runtime `handle` the caller owns.
    #[cfg(test)]
    pub(crate) fn attach(
        member: Member,
        handle: Handle,
        trust_domain: &str,
        cluster_id: [u8; 16],
        timeout: Duration,
    ) -> ReplicatedJournal {
        ReplicatedJournal {
            member: Some(member),
            handle,
            rt: None,
            trust_domain: trust_domain.to_owned(),
            cluster_id,
            timeout,
        }
    }

    fn member(&self) -> Result<&Member, JournalError> {
        self.member
            .as_ref()
            .ok_or_else(|| JournalError::Unavailable("closed".into()))
    }

    /// Every entry this member has applied, in commit order.
    ///
    /// # Errors
    /// The state machine does not read ([`JournalError::Io`]), or a stored record does not belong to this trust
    /// domain and cluster ([`JournalError::Damaged`]: a directory of another configuration is never served).
    pub(crate) fn committed(&self) -> Result<Vec<RevocationEntry>, JournalError> {
        let records = self
            .member()?
            .sm
            .records()
            .map_err(|e| JournalError::Io(format!("raft state machine: {e}")))?;
        records
            .iter()
            .map(|(i, rec)| {
                decode_record(rec, &self.trust_domain, self.cluster_id)
                    .map_err(|e| JournalError::Damaged(format!("record at log index {i}: {e}")))
            })
            .collect()
    }

    /// Appends `e`: `Ok` only after it is committed by a majority and applied (module docs, "Contract").
    ///
    /// # Errors
    /// [`JournalError::Unavailable`] when it was not committed within the append timeout (no quorum), this member is
    /// not the leader, or the engine stopped; [`JournalError::Entry`] when the entry does not encode or the state
    /// machine refused the record. Nothing is acknowledged on any error.
    pub(crate) fn append(&self, e: &RevocationEntry) -> Result<(), JournalError> {
        let payload = encode_record(&self.trust_domain, self.cluster_id, e)?;
        let raft = self.member()?.raft.clone();
        let timeout = self.timeout;
        let outcome = run_on(&self.handle, timeout + GRACE, async move {
            tokio::time::timeout(timeout, raft.client_write(JournalRecord(payload))).await
        });
        let refused = |why: String| {
            tracing::warn!(
                reason = %why,
                "verifier raft journal: an append was not committed; nothing is acknowledged"
            );
            Err(JournalError::Unavailable(why))
        };
        match outcome {
            None | Some(Err(_)) => refused(format!("no commit within {} ms", timeout.as_millis())),
            Some(Ok(Err(RaftError::APIError(
                openraft::error::ClientWriteError::ForwardToLeader(f),
            )))) => refused(format!("not the leader (leader {:?})", f.leader_id)),
            Some(Ok(Err(err))) => refused(format!("raft: {err}")),
            // SEAM-13 INV-ID-10: acknowledged only once committed by a majority and applied
            Some(Ok(Ok(resp))) if resp.data.accepted => Ok(()),
            Some(Ok(Ok(resp))) => Err(JournalError::Entry(format!(
                "the state machine refused the record at log index {}",
                resp.data.index
            ))),
        }
    }

    /// Stops the member and waits until its databases are closed, so the directory can be opened again (a restart in
    /// one process; serve never closes its journal).
    ///
    /// # Errors
    /// The engine or its databases did not stop within the bound.
    #[cfg(test)]
    pub(crate) fn close(mut self) -> Result<(), JournalError> {
        self.stop()
    }

    /// [`ReplicatedJournal::close`]'s work, also run by a refused start (so its directory is released on return).
    fn stop(&mut self) -> Result<(), JournalError> {
        let Some(m) = self.member.take() else {
            return Ok(());
        };
        let raft = m.raft.clone();
        let stopped = run_on(&self.handle, OPEN_TIMEOUT, async move {
            raft.shutdown().await.is_ok()
        });
        let dbs = m.dbs.clone();
        drop(m);
        if let Some(rt) = self.rt.take() {
            if Handle::try_current().is_ok() {
                rt.shutdown_background();
            } else {
                rt.shutdown_timeout(OPEN_TIMEOUT);
            }
        }
        let start = std::time::Instant::now();
        while dbs.iter().any(|w| w.strong_count() > 0) {
            if start.elapsed() > OPEN_TIMEOUT {
                return Err(JournalError::Unavailable(
                    "raft databases still open".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if stopped == Some(true) {
            Ok(())
        } else {
            Err(JournalError::Unavailable("raft did not stop".into()))
        }
    }
}

impl Drop for ReplicatedJournal {
    fn drop(&mut self) {
        // never blocks (a drop may run inside an async context)
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}
