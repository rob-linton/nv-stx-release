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
//! **Members** (S5.4 P1, SEAM-13 INV-ID-40; [`members`]). The journal also carries member records: the group's
//! founder, each member admitted by a voter plus a security-administrator approval, and each member removed. The
//! leader admits through [`MemberControl::admit`]: it verifies nothing itself but takes a
//! [`nv_stx_identity::member_approval::VerifiedMemberApproval`], runs the journal-state rules
//! ([`members::check_admission`]), commits `MemberAdmitted` (every member re-checks the rules at apply), adds the
//! candidate as a learner, waits (bounded) for it to catch up and promotes it to a voter; a replacement then commits
//! `MemberRemoved` for the old member and drops it from the membership. A removed member's votes and appends are
//! refused by [`store::RedbStateMachine::peer_allowed`], which every peer transport calls. A one-member development
//! group has no peer transport: the admission record commits and the voter step stays **pending**, logged.
//!
//! **Bootstrap ceremony and v2 admissions** (S5.4 P3, XO ruling on #3143, M1). [`MemberControl::record_ceremony`]
//! commits the ceremony record: the security administrator's root-signed bootstrap artefact
//! ([`nv_stx_identity::verifier_bootstrap`]) naming this member, which founds (or certifies) the registry on it and
//! pins the administrator's member-approval key in the journal. After it every admission is a v2 record carrying the
//! approval's COSE bytes, and every member verifies them under the pinned key when the record applies
//! ([`members`], "Rules at apply"): no member takes an admission on the leader's word, and a member's
//! `--admin-approval-key` is only the leader's pre-check. Before it, an admission is refused whenever the group has a
//! peer transport or the registry another member ([`members::Refusal::NoCeremony`], `ID_POLICY_UNAUTHORIZED`); the
//! pre-ceremony one-member case (development) still writes P1's v1 record, which applies only where it could be
//! written. Several members in one process over the tests' in-memory network are engine evidence only; multi-card
//! admission and the ceremony across cards are release-gate evidence (D24), never this module's.
//!
//! Nothing here logs an entry: only counts and log indices.

pub(crate) mod codec;
#[cfg(test)]
mod member_tests;
pub(crate) mod members;
pub(crate) mod store;
#[cfg(test)]
mod tests;

use core::fmt;
use std::collections::BTreeSet;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_identity::member_approval::{VerifiedMemberApproval, verify_member_approval_record};
use nv_stx_identity::revocation::RevocationEntry;
use nv_stx_identity::verifier_bootstrap::VerifiedVerifierBootstrap;
use openraft::error::{InstallSnapshotError, RPCError, RaftError, Unreachable};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::{ChangeMembers, Config, EmptyNode, Raft, ServerState};
use tokio::runtime::{Handle, Runtime, RuntimeFlavor};

use self::members::{MemberRecord, Refusal, check_admission, is_member_record};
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
    /// (S5.4 P1) Why a member record was refused, when it decoded.
    pub(crate) refusal: Option<members::Refusal>,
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
/// (S5.4 P1) How long an admission waits for its candidate, added as a learner, to catch up with the leader's log.
pub(crate) const CATCH_UP_TIMEOUT: Duration = Duration::from_secs(10);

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
    /// (S5.4 P1) This member's raft node.
    node: u64,
    /// (S5.4 P1) Whether the group has a peer transport (none in a one-member development group: an admission's voter
    /// step stays pending).
    peers: bool,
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
            node: SINGLE_MEMBER,
            peers: false,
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
        let node = member.raft.metrics().borrow().id;
        ReplicatedJournal {
            member: Some(member),
            handle,
            rt: None,
            trust_domain: trust_domain.to_owned(),
            cluster_id,
            timeout,
            node,
            peers: true,
        }
    }

    /// (S5.4 P1) The member-admission handle of this member (module docs, "Members"); valid while the journal is open.
    ///
    /// # Errors
    /// The journal is closed.
    pub(crate) fn members(&self) -> Result<MemberControl, JournalError> {
        let m = self.member()?;
        Ok(MemberControl {
            raft: m.raft.clone(),
            sm: m.sm.clone(),
            handle: self.handle.clone(),
            node: self.node,
            peers: self.peers,
            timeout: self.timeout,
            catch_up: CATCH_UP_TIMEOUT,
        })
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
            // (S5.4 P1) member records are the registry's, never feed entries
            .filter(|(_, rec)| !is_member_record(rec))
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

/// (S5.4 P1) Why a member operation did not complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MemberError {
    /// A rule refused it (nothing was committed by this step).
    Refused(Refusal),
    /// The journal did not commit or the engine did not answer within its bound.
    Journal(JournalError),
}

impl fmt::Display for MemberError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemberError::Refused(r) => write!(f, "refused: {r}"),
            MemberError::Journal(e) => e.fmt(f),
        }
    }
}

impl From<JournalError> for MemberError {
    fn from(e: JournalError) -> Self {
        MemberError::Journal(e)
    }
}

/// (S5.4 P1) Where an admission got to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admitted {
    /// The candidate is a voter (and the member it replaces, if any, is removed).
    Voter,
    /// `MemberAdmitted` is committed; the voter step is pending: this group has no peer transport (development).
    Pending,
    /// The approval was applied before and its candidate is no longer a member: nothing to do.
    AlreadyApplied,
}

/// (S5.4 P3) What [`MemberControl::record_ceremony`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CeremonyRecorded {
    /// The ceremony record committed now.
    New,
    /// The journal already holds this artefact's ceremony record: nothing to do.
    Already,
}

/// (S5.4 P1) The member operations of one journal member (module docs, "Members"). Cloning shares the engine.
#[derive(Clone)]
pub(crate) struct MemberControl {
    raft: Raft<VerifierRaft>,
    sm: RedbStateMachine,
    handle: Handle,
    node: u64,
    peers: bool,
    timeout: Duration,
    catch_up: Duration,
}

impl fmt::Debug for MemberControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemberControl")
            .field("node", &self.node)
            .field("peers", &self.peers)
            .finish_non_exhaustive()
    }
}

fn not_committed(what: &str, e: impl fmt::Display) -> JournalError {
    JournalError::Unavailable(format!("{what}: {e}"))
}

impl MemberControl {
    /// The registry as applied on this member.
    #[cfg(test)]
    pub(crate) fn registry(&self) -> members::Registry {
        self.sm.registry()
    }

    /// (S5.4 P3) The bootstrap ceremony as applied on this member, once recorded.
    pub(crate) fn ceremony(&self) -> Option<members::Ceremony> {
        self.sm.registry().ceremony
    }

    fn voters(&self) -> Result<BTreeSet<u64>, JournalError> {
        self.sm
            .voters()
            .map_err(|e| JournalError::Io(format!("raft state machine: {e}")))
    }

    /// Commits `rec` through consensus: `Ok` once committed and accepted at apply.
    fn propose(&self, rec: MemberRecord) -> Result<(), MemberError> {
        let raft = self.raft.clone();
        let timeout = self.timeout;
        let bytes = rec.encode();
        let out = run_on(&self.handle, timeout + GRACE, async move {
            tokio::time::timeout(timeout, raft.client_write(JournalRecord(bytes))).await
        });
        match out {
            Some(Ok(Ok(resp))) if resp.data.accepted => Ok(()),
            Some(Ok(Ok(resp))) => Err(resp.data.refusal.map_or_else(
                || MemberError::Journal(JournalError::Entry("member record refused".into())),
                MemberError::Refused,
            )),
            Some(Ok(Err(e))) => Err(not_committed("member record", e).into()),
            None | Some(Err(_)) => Err(not_committed(
                "member record",
                format_args!("no commit within {} ms", timeout.as_millis()),
            )
            .into()),
        }
    }

    /// Founds the registry with this member (`member_id`, the SHA-256 of its member key's SPKI `key`) when the group
    /// has no member record yet; when it has, checks that this member is the current member at this node (a journal
    /// directory copied to another member key, or a removed member's, is never served: CT-ID-29's "a copied journal
    /// inherits no trust").
    ///
    /// # Errors
    /// [`MemberError::Refused`] when the journal is another member's or this member was removed;
    /// [`MemberError::Journal`] when the founding record did not commit.
    pub(crate) fn found(&self, member_id: [u8; 16], key: [u8; 32]) -> Result<(), MemberError> {
        let reg = self.sm.registry();
        if !reg.founded() {
            self.propose(MemberRecord::Founded {
                member_id,
                raft_node: self.node,
                key,
            })?;
            tracing::info!(
                raft.node = self.node,
                "verifier raft journal: this member founds the member registry"
            );
            return Ok(());
        }
        // SEAM-13 INV-ID-13: a removed member, or another member key over this journal, inherits no trust
        if reg.removed.contains_key(&member_id) || reg.is_removed_node(self.node) {
            return Err(MemberError::Refused(Refusal::RemovedMember));
        }
        match reg.current.get(&member_id) {
            Some(m) if m.raft_node == self.node && m.key == key => Ok(()),
            _ => Err(MemberError::Refused(Refusal::NotAMember)),
        }
    }

    /// (S5.4 P4) Checks that this member serves on its own card: when the journal's ceremony names `member_id` as the
    /// first member, its card (`founder_node_id`, root-signed) must be `node_id`, the card this serve runs on. The
    /// registry binds a member to its key and raft node, which a copy of the journal directory and the member-key file
    /// both carry; the ceremony binds the first member to its card too, so that copy on another card is refused
    /// (CT-ID-29, "a copied journal inherits no trust"). A member admitted by approval names no card (owed).
    ///
    /// # Errors
    /// [`MemberError::Refused`] with [`Refusal::CeremonyForAnotherMember`] (`ID_DEVICE_ASSOCIATION_MISMATCH`).
    pub(crate) fn check_card(
        &self,
        member_id: [u8; 16],
        node_id: [u8; 16],
    ) -> Result<(), MemberError> {
        match self.sm.registry().ceremony {
            // SEAM-13 INV-ID-13: a member's journal copied to another card inherits no trust
            Some(c) if c.founder == member_id && c.founder_node_id != node_id => {
                tracing::warn!(
                    raft.node = self.node,
                    code = Refusal::CeremonyForAnotherMember.code().as_str(),
                    "verifier raft journal refused: the ceremony binds this member to another card"
                );
                Err(MemberError::Refused(Refusal::CeremonyForAnotherMember))
            }
            _ => Ok(()),
        }
    }

    /// (S5.4 P3) Records the bootstrap ceremony on `artefact` (verified by the caller under its root pin and inside its
    /// window), which must name this member: `member_id`, its member key's SPKI digest `key` and this raft node. Into a
    /// journal with no member record it founds the registry; into one this member founded alone it certifies it. The
    /// same artefact again is [`CeremonyRecorded::Already`].
    ///
    /// # Errors
    /// [`MemberError::Refused`]: the artefact names another member ([`Refusal::CeremonyForAnotherMember`]), or the
    /// journal holds another ceremony or more than this member ([`Refusal::NotFounding`]); [`MemberError::Journal`]
    /// when the record did not commit.
    pub(crate) fn record_ceremony(
        &self,
        member_id: [u8; 16],
        key: [u8; 32],
        artefact: &VerifiedVerifierBootstrap,
    ) -> Result<CeremonyRecorded, MemberError> {
        let b = artefact.bootstrap();
        // SEAM-13 INV-ID-41: the artefact is this member's own root-signed admission, never another member's
        if b.member_id != member_id || b.member_key_spki_sha256 != key || b.raft_node != self.node {
            return Err(MemberError::Refused(Refusal::CeremonyForAnotherMember));
        }
        if let Some(c) = self.sm.registry().ceremony {
            return if c.artefact_digest == artefact.payload_digest()
                && c.root_pin == artefact.root_pin()
            {
                Ok(CeremonyRecorded::Already)
            } else {
                Err(MemberError::Refused(Refusal::NotFounding))
            };
        }
        self.propose(MemberRecord::Ceremony {
            root_pin: artefact.root_pin(),
            artefact: artefact.cose_bytes().to_vec(),
        })?;
        tracing::info!(
            raft.node = self.node,
            not_after_ms = b.not_after_ms,
            "verifier raft journal: the bootstrap ceremony record committed; the member-approval key is pinned"
        );
        Ok(CeremonyRecorded::New)
    }

    /// Admits the candidate of `approval` (module docs, "Members"): the journal-state rules, then the admission record
    /// (v2 after the ceremony; P1's v1 only in the pre-ceremony one-member case), then (with a peer transport) learner,
    /// catch-up within the bound and voter, then the replaced member's removal. An approval already applied resumes the
    /// steps its candidate has not reached.
    ///
    /// # Errors
    /// [`MemberError::Refused`] with the rule; [`MemberError::Journal`] when a step did not commit (the steps before it
    /// stay committed, and applying the approval again resumes).
    pub(crate) fn admit(&self, approval: &VerifiedMemberApproval) -> Result<Admitted, MemberError> {
        let a = approval.approval();
        let digest = approval.payload_digest();
        let reg = self.sm.registry();
        let applied = reg.approvals.contains(&digest);
        // a one-member group's approval applied before: nothing to propose, still pending
        if applied && !self.peers {
            return Ok(if reg.current.contains_key(&a.member_id) {
                Admitted::Pending
            } else {
                Admitted::AlreadyApplied
            });
        }
        let record = match reg.ceremony {
            None => {
                let others = reg.current.values().any(|m| m.raft_node != self.node);
                // SEAM-13 INV-ID-40: before the ceremony no key is pinned, so no member could check an approval: with
                // a peer or another member, nothing rests on this leader's verification alone
                if self.peers || others {
                    tracing::warn!(
                        raft.node = self.node,
                        peers = self.peers,
                        other_members = others,
                        code = Refusal::NoCeremony.code().as_str(),
                        "verifier member admission refused: a group with more than this member admits only after the \
                         bootstrap ceremony record pinned the member-approval key"
                    );
                    return Err(MemberError::Refused(Refusal::NoCeremony));
                }
                MemberRecord::Admitted {
                    member_id: a.member_id,
                    raft_node: a.raft_node,
                    key: a.member_key_spki_sha256,
                    sponsor: a.sponsor_member_id,
                    approval: digest,
                }
            }
            Some(c) => {
                // the leader's pre-check under the journal-pinned key (its --admin-approval-key verified the approval
                // already, but only the pinned key counts at apply): a mismatch is refused before anything is proposed
                let scope = self.sm.scope();
                let pinned = verify_member_approval_record(
                    approval.cose_bytes(),
                    &c.admin_key,
                    scope.trust_domain,
                    scope.cluster_id,
                );
                if !pinned.is_ok_and(|v| v.payload_digest() == digest) {
                    tracing::warn!(
                        raft.node = a.raft_node,
                        code = Refusal::ApprovalUnverified.code().as_str(),
                        "verifier member admission refused: the approval does not verify under the member-approval \
                         key the bootstrap ceremony pinned"
                    );
                    return Err(MemberError::Refused(Refusal::ApprovalUnverified));
                }
                MemberRecord::AdmittedV2 {
                    approval: digest,
                    cose: approval.cose_bytes().to_vec(),
                }
            }
        };
        if applied {
            if !reg
                .current
                .get(&a.member_id)
                .is_some_and(|m| m.raft_node == a.raft_node)
            {
                return Ok(Admitted::AlreadyApplied);
            }
        } else {
            let voters = self.voters()?;
            // SEAM-13 INV-ID-40: the sponsor is a voter before this admission, plus the verified administrator approval
            check_admission(a, &digest, &reg, &voters).map_err(MemberError::Refused)?;
            self.propose(record)?;
        }
        if !self.peers {
            tracing::warn!(
                raft.node = a.raft_node,
                "verifier raft journal: member admitted; its voter step is pending (no peer transport in a one-member \
                 development group)"
            );
            return Ok(Admitted::Pending);
        }
        if !self.voters()?.contains(&a.raft_node) {
            let (raft, node, bound) = (self.raft.clone(), a.raft_node, self.catch_up);
            // blocking: returns once the learner has caught up with the leader's log
            match run_on(&self.handle, bound + GRACE, async move {
                tokio::time::timeout(bound, raft.add_learner(node, EmptyNode {}, true)).await
            }) {
                Some(Ok(Ok(_))) => {}
                Some(Ok(Err(e))) => return Err(not_committed("add learner", e).into()),
                None | Some(Err(_)) => {
                    return Err(not_committed(
                        "add learner",
                        format_args!("no catch-up within {} ms", bound.as_millis()),
                    )
                    .into());
                }
            }
            self.change(ChangeMembers::AddVoterIds(BTreeSet::from([node])))?;
        }
        if let Some(old) = a.replaces {
            self.remove(old, members::REASON_REPLACED)?;
        }
        Ok(Admitted::Voter)
    }

    /// Removes member `member_id` (`reason`): `MemberRemoved`, then the membership without its node. A member already
    /// removed is a no-op (a resumed replacement).
    ///
    /// # Errors
    /// As [`MemberControl::admit`].
    pub(crate) fn remove(&self, member_id: [u8; 16], reason: u8) -> Result<(), MemberError> {
        let reg = self.sm.registry();
        let node = match (reg.current.get(&member_id), reg.removed.get(&member_id)) {
            (Some(m), _) => {
                self.propose(MemberRecord::Removed { member_id, reason })?;
                m.raft_node
            }
            (None, Some(m)) => m.raft_node,
            (None, None) => return Err(MemberError::Refused(Refusal::NotAMember)),
        };
        if self.voters()?.contains(&node) {
            self.change(ChangeMembers::RemoveVoters(BTreeSet::from([node])))?;
        } else if self
            .sm
            .nodes()
            .map_err(|e| JournalError::Io(format!("raft state machine: {e}")))?
            .contains(&node)
        {
            self.change(ChangeMembers::RemoveNodes(BTreeSet::from([node])))?;
        }
        Ok(())
    }

    fn change(&self, c: ChangeMembers<u64, EmptyNode>) -> Result<(), MemberError> {
        let (raft, timeout) = (self.raft.clone(), self.timeout);
        match run_on(&self.handle, timeout + GRACE, async move {
            tokio::time::timeout(timeout, raft.change_membership(c, false)).await
        }) {
            Some(Ok(Ok(_))) => Ok(()),
            Some(Ok(Err(e))) => Err(not_committed("membership change", e).into()),
            None | Some(Err(_)) => Err(not_committed(
                "membership change",
                format_args!("no commit within {} ms", timeout.as_millis()),
            )
            .into()),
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
