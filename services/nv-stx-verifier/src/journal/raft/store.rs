//! The replicated journal's storage: an openraft log store and state machine over redb (S5.4 slice 2).
//!
//! A trimmed copy of the KMS consensus harness's adapter (pattern only, never an edge to nv-stx-kms-core):
//!
//! * [`RedbLogStore`] (`RaftLogStorage`): log entries, vote, committed and purge points in one redb file. Every write
//!   transaction uses `Durability::Immediate`, so a returned `commit()` was synced; openraft is told an append is
//!   flushed only after that.
//! * [`RedbStateMachine`] (`RaftStateMachine`): applies each committed record after the slice 1 checks (it decodes as
//!   one §3.16 feed payload of this trust domain and cluster carrying exactly one entry), keeps the accepted records
//!   in redb with the applied index in the same durable transaction, and builds and installs snapshots (`snap.tmp`,
//!   sync, rename to `snapshot`, directory sync). A record that fails the checks is refused at apply on every member
//!   alike (it is never stored and never reaches the feed); a snapshot carrying one is damage and is not installed.
//!   (S5.4 P1) A member record ([`super::members`]) is applied only when it decodes and passes the registry's rules
//!   against the membership applied before it; the state machine keeps the registry (the fold of the stored member
//!   records) in memory beside the tables, rebuilt at open and on a snapshot install. (S5.4 P3) The rules read only
//!   the record, the registry, the membership and this journal's trust domain and cluster, never configuration or a
//!   clock: the ceremony's and every v2 admission's signature are re-verified here, on every member.

// openraft's storage traits fix the error type to `openraft::StorageError`, which is large; boxing it in the helpers
// would only be unboxed again at every trait boundary.
#![allow(clippy::result_large_err)]

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Write as _};
use std::ops::RangeBounds;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use openraft::storage::{LogFlushed, RaftLogStorage, RaftStateMachine};
use openraft::{
    EmptyNode, Entry, EntryPayload, LogId, LogState, RaftLogReader, RaftSnapshotBuilder, Snapshot,
    SnapshotMeta, StorageError, StorageIOError, StoredMembership, Vote,
};
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};

use super::codec::{self, SnapshotImage};
use super::members::{MemberRecord, Membership, Registry, Scope, is_member_record};
use super::{Applied, VerifierRaft};
use crate::journal::decode_record;

/// openraft's storage error of this configuration.
pub(crate) type StoreError = StorageError<u64>;

const LOG: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("log");
const META: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("meta");
const SM_META: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("sm_meta");
const APPLIED: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("applied");

const KEY_VOTE: &str = "vote";
const KEY_COMMITTED: &str = "committed";
const KEY_PURGED: &str = "purged";
const KEY_LAST_APPLIED: &str = "last_applied";
const KEY_MEMBERSHIP: &str = "membership";

/// The log store's file in a member directory.
pub(crate) const LOG_FILE: &str = "log.redb";
/// The state machine's file in a member directory.
pub(crate) const SM_FILE: &str = "sm.redb";
/// The current snapshot's file.
pub(crate) const SNAPSHOT_FILE: &str = "snapshot";
/// A snapshot being written; never read, removed on open.
pub(crate) const SNAPSHOT_TMP: &str = "snap.tmp";

fn w<E: std::error::Error + 'static>(e: E) -> StoreError {
    StorageIOError::write(&e).into()
}

fn r<E: std::error::Error + 'static>(e: E) -> StoreError {
    StorageIOError::read(&e).into()
}

/// One durable write transaction: `Durability::Immediate`, committed before it returns.
fn write_txn<T>(
    db: &Database,
    f: impl FnOnce(&redb::WriteTransaction) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    let mut txn = db.begin_write().map_err(w)?;
    txn.set_durability(Durability::Immediate).map_err(w)?;
    let out = f(&txn)?;
    txn.commit().map_err(w)?;
    Ok(out)
}

fn read_meta(
    db: &Database,
    table: TableDefinition<'_, &str, &[u8]>,
    key: &str,
) -> Result<Option<Vec<u8>>, StoreError> {
    let txn = db.begin_read().map_err(r)?;
    let t = match txn.open_table(table) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(r(e)),
    };
    Ok(t.get(key).map_err(r)?.map(|v| v.value().to_vec()))
}

/// One member's log store (one redb file). Cloning shares the database handle.
#[derive(Clone)]
pub(crate) struct RedbLogStore {
    db: Arc<Database>,
}

impl RedbLogStore {
    /// Opens the log store in the (already checked) file `path`.
    pub(crate) fn open(path: &Path) -> Result<Self, StoreError> {
        let db = Database::create(path).map_err(w)?;
        write_txn(&db, |t| {
            t.open_table(LOG).map_err(w)?;
            t.open_table(META).map_err(w)?;
            Ok(())
        })?;
        Ok(RedbLogStore { db: Arc::new(db) })
    }

    /// A weak handle to the database: a member is stopped only once it is gone (openraft's tasks may still hold
    /// reader clones after `shutdown()` returns), so the file can be reopened.
    pub(crate) fn db_handle(&self) -> std::sync::Weak<Database> {
        Arc::downgrade(&self.db)
    }

    fn append_durable(
        &self,
        entries: impl IntoIterator<Item = Entry<VerifierRaft>>,
    ) -> Result<(), StoreError> {
        write_txn(&self.db, |t| {
            let mut log = t.open_table(LOG).map_err(w)?;
            for e in entries {
                let bytes = codec::encode_entry(&e).map_err(w)?;
                log.insert(e.log_id.index, bytes.as_slice()).map_err(w)?;
            }
            Ok(())
        })
    }

    fn get_meta_log_id(&self, key: &str) -> Result<Option<LogId<u64>>, StoreError> {
        match read_meta(&self.db, META, key)? {
            None => Ok(None),
            Some(b) => codec::decode_opt_log_id(&b).map_err(r),
        }
    }

    fn put_meta(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        write_txn(&self.db, |t| {
            t.open_table(META)
                .map_err(w)?
                .insert(key, value)
                .map_err(w)?;
            Ok(())
        })
    }

    fn read_range<RB: RangeBounds<u64>>(
        &self,
        range: RB,
    ) -> Result<Vec<Entry<VerifierRaft>>, StoreError> {
        let txn = self.db.begin_read().map_err(r)?;
        let t = txn.open_table(LOG).map_err(r)?;
        let mut out = Vec::new();
        for item in t.range(range).map_err(r)? {
            let (_, v) = item.map_err(r)?;
            out.push(codec::decode_entry(v.value()).map_err(r)?);
        }
        Ok(out)
    }

    fn last_entry_id(&self) -> Result<Option<LogId<u64>>, StoreError> {
        let txn = self.db.begin_read().map_err(r)?;
        let t = txn.open_table(LOG).map_err(r)?;
        match t.iter().map_err(r)?.next_back() {
            None => Ok(None),
            Some(item) => {
                let (_, v) = item.map_err(r)?;
                Ok(Some(codec::decode_entry(v.value()).map_err(r)?.log_id))
            }
        }
    }
}

impl RaftLogReader<VerifierRaft> for RedbLogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + fmt::Debug + Send>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<VerifierRaft>>, StoreError> {
        self.read_range(range)
    }
}

impl RaftLogStorage<VerifierRaft> for RedbLogStore {
    type LogReader = RedbLogStore;

    async fn get_log_state(&mut self) -> Result<LogState<VerifierRaft>, StoreError> {
        let last_purged_log_id = self.get_meta_log_id(KEY_PURGED)?;
        let last_log_id = self.last_entry_id()?.or(last_purged_log_id);
        Ok(LogState {
            last_purged_log_id,
            last_log_id,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<u64>) -> Result<(), StoreError> {
        self.put_meta(KEY_VOTE, &codec::encode_vote(vote))
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<u64>>, StoreError> {
        match read_meta(&self.db, META, KEY_VOTE)? {
            None => Ok(None),
            Some(b) => codec::decode_vote(&b).map(Some).map_err(r),
        }
    }

    async fn save_committed(&mut self, committed: Option<LogId<u64>>) -> Result<(), StoreError> {
        self.put_meta(KEY_COMMITTED, &codec::encode_opt_log_id(&committed))
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<u64>>, StoreError> {
        self.get_meta_log_id(KEY_COMMITTED)
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<VerifierRaft>,
    ) -> Result<(), StoreError>
    where
        I: IntoIterator<Item = Entry<VerifierRaft>> + Send,
        I::IntoIter: Send,
    {
        // SEAM-13 INV-ID-10: an entry counts towards a commit only once it is synced here, so an acknowledged
        // revocation is on disk at a majority of members
        match self.append_durable(entries) {
            Ok(()) => {
                callback.log_io_completed(Ok(()));
                Ok(())
            }
            Err(e) => {
                callback.log_io_completed(Err(std::io::Error::other(e.to_string())));
                Err(e)
            }
        }
    }

    async fn truncate(&mut self, log_id: LogId<u64>) -> Result<(), StoreError> {
        write_txn(&self.db, |t| {
            let mut log = t.open_table(LOG).map_err(w)?;
            log.retain_in(log_id.index.., |_, _| false).map_err(w)?;
            Ok(())
        })
    }

    async fn purge(&mut self, log_id: LogId<u64>) -> Result<(), StoreError> {
        write_txn(&self.db, |t| {
            t.open_table(META)
                .map_err(w)?
                .insert(
                    KEY_PURGED,
                    codec::encode_opt_log_id(&Some(log_id)).as_slice(),
                )
                .map_err(w)?;
            let mut log = t.open_table(LOG).map_err(w)?;
            log.retain_in(..=log_id.index, |_, _| false).map_err(w)?;
            Ok(())
        })
    }
}

/// Writes `bytes` as the directory's snapshot: `snap.tmp` (0600), sync, rename to `snapshot`, directory sync. A crash
/// before the rename leaves the previous snapshot in place.
fn write_snapshot_file(dir: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = dir.join(SNAPSHOT_TMP);
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, dir.join(SNAPSHOT_FILE))?;
    File::open(dir)?.sync_all()
}

/// One member's state machine: the accepted journal records, the applied index and the membership in redb, plus the
/// snapshot file. Cloning shares the database handle.
#[derive(Clone)]
pub(crate) struct RedbStateMachine {
    db: Arc<Database>,
    dir: PathBuf,
    trust_domain: Arc<str>,
    cluster_id: [u8; 16],
    snapshot_seq: Arc<AtomicU64>,
    /// (S5.4 P1) The fold of the stored member records; replaced only after the write that changed them committed.
    registry: Arc<RwLock<Registry>>,
}

/// (S5.4 P1) The registry of `records` (the stored records, or a snapshot's) in the journal `scope`: every rule but the
/// membership ones is re-checked, (P3) the ceremony's and v2 admissions' signatures included, so a snapshot carrying a
/// forged member record is damage; a member record that does not decode or fold is damage.
fn rebuild_registry<'a>(
    records: impl IntoIterator<Item = (&'a u64, &'a Vec<u8>)>,
    scope: &Scope<'_>,
) -> Result<Registry, StoreError> {
    let mut reg = Registry::default();
    for (i, rec) in records {
        if !is_member_record(rec) {
            continue;
        }
        let folded = MemberRecord::decode(rec)
            .map_err(|e| e.to_string())
            .and_then(|m| reg.apply(&m, scope, None).map_err(|e| e.to_string()));
        if let Err(e) = folded {
            tracing::error!(
                journal.index = i,
                reason = %e,
                "verifier raft journal: a stored member record does not decode or fold; refused"
            );
            return Err(r(std::io::Error::other(format!(
                "member record at index {i} is damaged"
            ))));
        }
    }
    Ok(reg)
}

impl RedbStateMachine {
    /// Opens the state machine in the (already checked) member directory `dir`, for `trust_domain` and `cluster_id`.
    /// Removes a leftover `snap.tmp`; if the snapshot file is ahead of the tables (a crash after its rename), loads it.
    pub(crate) fn open(
        dir: &Path,
        trust_domain: &str,
        cluster_id: [u8; 16],
    ) -> Result<Self, StoreError> {
        let tmp = dir.join(SNAPSHOT_TMP);
        if tmp.exists() {
            fs::remove_file(&tmp).map_err(w)?;
        }
        let db = Database::create(dir.join(SM_FILE)).map_err(w)?;
        write_txn(&db, |t| {
            t.open_table(SM_META).map_err(w)?;
            t.open_table(APPLIED).map_err(w)?;
            Ok(())
        })?;
        let sm = RedbStateMachine {
            db: Arc::new(db),
            dir: dir.to_path_buf(),
            trust_domain: Arc::from(trust_domain),
            cluster_id,
            snapshot_seq: Arc::new(AtomicU64::new(0)),
            registry: Arc::new(RwLock::new(Registry::default())),
        };
        // (S5.4 P3) the tables' registry first, so a snapshot file ahead of them is held to the ceremony they hold
        sm.set_registry(rebuild_registry(&sm.records()?, &sm.scope())?);
        if let Some(img) = sm.read_snapshot_file()?
            && img.last_applied > sm.last_applied()?
        {
            let reg = sm.check_image(&img)?;
            sm.load_image(&img)?;
            sm.set_registry(reg);
        }
        Ok(sm)
    }

    /// (S5.4 P3) The journal's trust domain and cluster, every member record's scope.
    pub(crate) fn scope(&self) -> Scope<'_> {
        Scope {
            trust_domain: &self.trust_domain,
            cluster_id: self.cluster_id,
        }
    }

    fn set_registry(&self, reg: Registry) {
        *self
            .registry
            .write()
            .unwrap_or_else(PoisonError::into_inner) = reg;
    }

    /// (S5.4 P1) The member registry as applied here.
    pub(crate) fn registry(&self) -> Registry {
        self.registry
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// (S5.4 P1) The voters of the membership applied here.
    pub(crate) fn voters(&self) -> Result<BTreeSet<u64>, StoreError> {
        Ok(self.membership()?.voter_ids().collect())
    }

    /// (S5.4 P1) Every node (voters and learners) of the membership applied here.
    pub(crate) fn nodes(&self) -> Result<BTreeSet<u64>, StoreError> {
        Ok(self.membership()?.nodes().map(|(id, _)| *id).collect())
    }

    /// (S5.4 P1) Whether this member answers a vote or append from raft node `from`: never from a removed member's
    /// node (SEAM-13 INV-ID-13, CT-ID-29: a returning node is not trusted again). Every peer transport calls it before
    /// it hands an RPC to the engine (the tests' in-memory network does; a multi-card transport is a later slice).
    // the one-member production group has no peer transport yet (NoPeers): its only caller is the tests' network
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn peer_allowed(&self, from: u64) -> bool {
        !self
            .registry
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_removed_node(from)
    }

    /// A weak handle to the database (see [`RedbLogStore::db_handle`]).
    pub(crate) fn db_handle(&self) -> std::sync::Weak<Database> {
        Arc::downgrade(&self.db)
    }

    fn last_applied(&self) -> Result<Option<LogId<u64>>, StoreError> {
        match read_meta(&self.db, SM_META, KEY_LAST_APPLIED)? {
            None => Ok(None),
            Some(b) => codec::decode_opt_log_id(&b).map_err(r),
        }
    }

    fn membership(&self) -> Result<StoredMembership<u64, EmptyNode>, StoreError> {
        match read_meta(&self.db, SM_META, KEY_MEMBERSHIP)? {
            None => Ok(StoredMembership::default()),
            Some(b) => codec::decode_stored_membership(&b).map_err(r),
        }
    }

    /// The accepted journal records by log index, in commit order.
    pub(crate) fn records(&self) -> Result<BTreeMap<u64, Vec<u8>>, StoreError> {
        let txn = self.db.begin_read().map_err(r)?;
        let t = txn.open_table(APPLIED).map_err(r)?;
        let mut out = BTreeMap::new();
        for item in t.iter().map_err(r)? {
            let (k, v) = item.map_err(r)?;
            out.insert(k.value(), v.value().to_vec());
        }
        Ok(out)
    }

    fn image(&self, snapshot_id: String) -> Result<SnapshotImage, StoreError> {
        Ok(SnapshotImage {
            snapshot_id,
            last_applied: self.last_applied()?,
            membership: self.membership()?,
            applied: self.records()?,
        })
    }

    /// Every record of `img` passes the apply checks; otherwise the image is damage and is not loaded.
    /// Returns the image's registry. (S5.4 P3) When this member holds a ceremony, the image must carry the same one
    /// (root pin, artefact digest, pinned approval key): a leader's snapshot never replaces the ceremony a member
    /// pinned, as a second ceremony record is refused at apply.
    fn check_image(&self, img: &SnapshotImage) -> Result<Registry, StoreError> {
        // (S5.4 P1) the member records fold into a registry, or the image is damage
        let reg = rebuild_registry(&img.applied, &self.scope())?;
        if let Some(held) = self.registry().ceremony {
            let same = reg.ceremony.is_some_and(|c| {
                c.root_pin == held.root_pin
                    && c.artefact_digest == held.artefact_digest
                    && c.admin_key == held.admin_key
            });
            // SEAM-13 INV-ID-40: the approval key a member pinned at the ceremony is never swapped by a snapshot
            if !same {
                tracing::error!(
                    "verifier raft journal: a snapshot carries no bootstrap ceremony or another one than this member \
                     holds; refused"
                );
                return Err(r(std::io::Error::other(
                    "snapshot carries another bootstrap ceremony than this member holds",
                )));
            }
        }
        for (i, rec) in &img.applied {
            if !is_member_record(rec)
                && decode_record(rec, &self.trust_domain, self.cluster_id).is_err()
            {
                tracing::error!(
                    journal.index = i,
                    "verifier raft journal: a snapshot carries a record of another trust domain or cluster, or not one entry; refused"
                );
                return Err(r(std::io::Error::other(format!(
                    "snapshot record at index {i} does not belong to this journal"
                ))));
            }
        }
        Ok(reg)
    }

    /// Replaces the tables with `img` in one durable transaction.
    fn load_image(&self, img: &SnapshotImage) -> Result<(), StoreError> {
        write_txn(&self.db, |t| {
            let mut meta = t.open_table(SM_META).map_err(w)?;
            meta.insert(
                KEY_LAST_APPLIED,
                codec::encode_opt_log_id(&img.last_applied).as_slice(),
            )
            .map_err(w)?;
            meta.insert(
                KEY_MEMBERSHIP,
                codec::encode_stored_membership(&img.membership).as_slice(),
            )
            .map_err(w)?;
            let mut applied = t.open_table(APPLIED).map_err(w)?;
            applied.retain(|_, _| false).map_err(w)?;
            for (i, c) in &img.applied {
                applied.insert(*i, c.as_slice()).map_err(w)?;
            }
            Ok(())
        })
    }

    /// The current snapshot file, if any.
    pub(crate) fn read_snapshot_file(&self) -> Result<Option<SnapshotImage>, StoreError> {
        match fs::read(self.dir.join(SNAPSHOT_FILE)) {
            Ok(b) => codec::decode_snapshot(&b).map(Some).map_err(r),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(r(e)),
        }
    }

    fn meta_of(img: &SnapshotImage) -> SnapshotMeta<u64, EmptyNode> {
        SnapshotMeta {
            last_log_id: img.last_applied,
            last_membership: img.membership.clone(),
            snapshot_id: img.snapshot_id.clone(),
        }
    }
}

impl RaftSnapshotBuilder<VerifierRaft> for RedbStateMachine {
    async fn build_snapshot(&mut self) -> Result<Snapshot<VerifierRaft>, StoreError> {
        let seq = self.snapshot_seq.fetch_add(1, Ordering::Relaxed);
        let id = match self.last_applied()? {
            Some(l) => format!(
                "{}-{}-{}-{seq}",
                l.leader_id.term, l.leader_id.node_id, l.index
            ),
            None => format!("--{seq}"),
        };
        let img = self.image(id)?;
        let bytes = codec::encode_snapshot(&img);
        write_snapshot_file(&self.dir, &bytes).map_err(w)?;
        Ok(Snapshot {
            meta: Self::meta_of(&img),
            snapshot: Box::new(Cursor::new(bytes)),
        })
    }
}

impl RaftStateMachine<VerifierRaft> for RedbStateMachine {
    type SnapshotBuilder = RedbStateMachine;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId<u64>>, StoredMembership<u64, EmptyNode>), StoreError> {
        Ok((self.last_applied()?, self.membership()?))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<Applied>, StoreError>
    where
        I: IntoIterator<Item = Entry<VerifierRaft>> + Send,
        I::IntoIter: Send,
    {
        // only committed entries reach apply(); each is applied in one durable transaction with the new applied
        // index, so a crash never leaves an applied record without its index
        let (td, cluster) = (Arc::clone(&self.trust_domain), self.cluster_id);
        let mut reg = self.registry();
        let out = write_txn(&self.db, |t| {
            let mut meta = t.open_table(SM_META).map_err(w)?;
            let mut applied = t.open_table(APPLIED).map_err(w)?;
            // (S5.4 P1) the voters before each entry: the applied membership, advanced by every membership entry of
            // this batch in log order
            // (S5.4 P3) and every node (voters and learners), for the v1 admission rule
            let (mut voters, mut nodes): (BTreeSet<u64>, BTreeSet<u64>) =
                match meta.get(KEY_MEMBERSHIP).map_err(r)? {
                    Some(v) => {
                        let m = codec::decode_stored_membership(v.value()).map_err(r)?;
                        (
                            m.voter_ids().collect(),
                            m.nodes().map(|(id, _)| *id).collect(),
                        )
                    }
                    None => (BTreeSet::new(), BTreeSet::new()),
                };
            let scope = Scope {
                trust_domain: &td,
                cluster_id: cluster,
            };
            let mut out = Vec::new();
            for e in entries {
                let index = e.log_id.index;
                let mut accepted = true;
                let mut refusal = None;
                match &e.payload {
                    EntryPayload::Blank => {}
                    // (S5.4 P1) a member record: applied only when it decodes and the registry's rules hold against the
                    // voters before it, on every member alike (members.rs, "Rules at apply")
                    EntryPayload::Normal(rec) if is_member_record(&rec.0) => {
                        let folded = MemberRecord::decode(&rec.0)
                            .map_err(|_| None)
                            .and_then(|m| {
                                let members = Membership {
                                    voters: &voters,
                                    nodes: &nodes,
                                };
                                reg.apply(&m, &scope, Some(&members)).map_err(Some)
                            });
                        match folded {
                            Ok(()) => {
                                applied.insert(index, rec.0.as_slice()).map_err(w)?;
                            }
                            Err(why) => {
                                accepted = false;
                                refusal = why;
                                tracing::warn!(
                                    journal.index = index,
                                    code = why.map_or("malformed", |x| x.code().as_str()),
                                    "verifier raft journal: a member record is refused"
                                );
                            }
                        }
                    }
                    EntryPayload::Normal(rec) => {
                        // the slice 1 record checks, on every member alike: a record of another trust domain or
                        // cluster, or one that is not exactly one entry, is refused and never reaches the feed
                        if decode_record(&rec.0, &td, cluster).is_ok() {
                            applied.insert(index, rec.0.as_slice()).map_err(w)?;
                        } else {
                            accepted = false;
                            tracing::warn!(
                                journal.index = index,
                                "verifier raft journal: a record of another trust domain or cluster, or not one entry, is refused"
                            );
                        }
                    }
                    EntryPayload::Membership(m) => {
                        voters = m.voter_ids().collect();
                        nodes = m.nodes().map(|(id, _)| *id).collect();
                        let sm = StoredMembership::new(Some(e.log_id), m.clone());
                        meta.insert(
                            KEY_MEMBERSHIP,
                            codec::encode_stored_membership(&sm).as_slice(),
                        )
                        .map_err(w)?;
                    }
                }
                meta.insert(
                    KEY_LAST_APPLIED,
                    codec::encode_opt_log_id(&Some(e.log_id)).as_slice(),
                )
                .map_err(w)?;
                out.push(Applied {
                    index,
                    accepted,
                    refusal,
                });
            }
            Ok(out)
        })?;
        // the registry moves only once the batch that changed it is durable
        self.set_registry(reg);
        Ok(out)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(&mut self) -> Result<Box<Cursor<Vec<u8>>>, StoreError> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, EmptyNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StoreError> {
        let mut img = codec::decode_snapshot(snapshot.get_ref()).map_err(r)?;
        // the leader's meta is authoritative for identity and position
        img.snapshot_id.clone_from(&meta.snapshot_id);
        img.last_applied = meta.last_log_id;
        img.membership = meta.last_membership.clone();
        let reg = self.check_image(&img)?;
        write_snapshot_file(&self.dir, &codec::encode_snapshot(&img)).map_err(w)?;
        self.load_image(&img)?;
        self.set_registry(reg);
        Ok(())
    }

    async fn get_current_snapshot(&mut self) -> Result<Option<Snapshot<VerifierRaft>>, StoreError> {
        Ok(self.read_snapshot_file()?.map(|img| {
            let bytes = codec::encode_snapshot(&img);
            Snapshot {
                meta: Self::meta_of(&img),
                snapshot: Box::new(Cursor::new(bytes)),
            }
        }))
    }
}
