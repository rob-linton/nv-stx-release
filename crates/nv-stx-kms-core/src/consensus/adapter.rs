//! openraft + redb adapter: the SEAM-22 OD-KMS-02 candidate (b) under test (WP-M0-16 task 1).
//!
//! * [`RedbLogStore`] implements openraft's `RaftLogStorage`: log entries, vote, committed and purge points in one
//!   redb file. Every write transaction uses `Durability::Immediate`, so `commit()` returning means the data was
//!   `fsync`ed; openraft is told an append is flushed only after that.
//! * [`RedbStateMachine`] implements `RaftStateMachine` over opaque command bytes (the SEAM-22 §3.12 record families
//!   are not modelled here). Snapshots are written to `snap.tmp`, `fsync`ed, renamed to `snapshot` and the directory
//!   is `fsync`ed; a leftover `snap.tmp` is ignored and removed on open.
//! * [`kms_config`] maps the seal state to campaign control (OD-KMS-16 (a)); [`seed_initial_vote`] raises the stored
//!   term to `epoch << 40` (OD-KMS-07 (a)).
//!
//! This is engine-harness code: results from several members in one process are never quorum or HA evidence, and
//! the kill tests prove crash consistency through the page cache and `fsync` ordering, not power-loss durability.

// openraft's `RaftLogStorage`/`RaftStateMachine` signatures fix the error type to `openraft::StorageError`, which is
// large; boxing it in the helpers would only be unboxed again at every trait boundary.
#![allow(clippy::result_large_err)]

use core::fmt;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Write};
use std::ops::RangeBounds;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use openraft::storage::{LogFlushed, RaftLogStorage, RaftStateMachine};
use openraft::{
    Config, EmptyNode, Entry, EntryPayload, LogId, LogState, RaftLogReader, RaftSnapshotBuilder,
    Snapshot, SnapshotMeta, StorageError, StorageIOError, StoredMembership, Vote,
};
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};

use super::codec::{self, SnapshotImage};

/// Opaque command bytes proposed through consensus. `Debug` shows only the length: commands will carry wrapped key
/// material once the state machine holds SEAM-22 records.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct KmsCommand(pub Vec<u8>);

impl fmt::Debug for KmsCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KmsCommand({} bytes)", self.0.len())
    }
}

/// What applying an entry returns to the proposer: the log index it was applied at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KmsApplied {
    /// Log index of the applied entry.
    pub index: u64,
}

openraft::declare_raft_types!(
    /// openraft type configuration of the KMS consensus group.
    pub KmsRaftConfig:
        D = KmsCommand,
        R = KmsApplied,
        NodeId = u64,
        Node = EmptyNode,
        Entry = openraft::Entry<KmsRaftConfig>,
        SnapshotData = Cursor<Vec<u8>>,
        AsyncRuntime = openraft::TokioRuntime,
);

/// openraft storage error of this configuration.
pub type StoreError = StorageError<u64>;

const LOG: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("log");
const META: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("meta");
const SM_META: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("sm_meta");
const APPLIED: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("applied");

const KEY_VOTE: &str = "vote";
const KEY_COMMITTED: &str = "committed";
const KEY_PURGED: &str = "purged";
const KEY_LAST_APPLIED: &str = "last_applied";
const KEY_MEMBERSHIP: &str = "membership";

/// File names inside a state-machine directory.
pub const SNAPSHOT_FILE: &str = "snapshot";
/// Temporary snapshot name; never read, removed on open.
pub const SNAPSHOT_TMP: &str = "snap.tmp";

fn w<E: std::error::Error + 'static>(e: E) -> StoreError {
    StorageIOError::write(&e).into()
}

fn r<E: std::error::Error + 'static>(e: E) -> StoreError {
    StorageIOError::read(&e).into()
}

fn open_db(path: &Path) -> Result<Database, StoreError> {
    Database::create(path).map_err(w)
}

/// One durable write transaction: `Durability::Immediate`, committed before returning.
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

/// Log store of one member (one redb file). Cloning shares the database handle.
#[derive(Clone)]
pub struct RedbLogStore {
    db: Arc<Database>,
}

impl RedbLogStore {
    /// Opens or creates the log store at `path` (a file).
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let db = open_db(path)?;
        write_txn(&db, |t| {
            t.open_table(LOG).map_err(w)?;
            t.open_table(META).map_err(w)?;
            Ok(())
        })?;
        Ok(RedbLogStore { db: Arc::new(db) })
    }

    /// A weak handle to the database: the harness waits for it to die before reopening the file (openraft's
    /// background tasks may still hold reader clones after `shutdown()` returns).
    #[cfg(test)]
    pub(crate) fn db_handle(&self) -> std::sync::Weak<Database> {
        Arc::downgrade(&self.db)
    }

    /// Appends entries in one durable transaction. Returns only after `commit()` (fsync) succeeded.
    pub(crate) fn append_durable(
        &self,
        entries: impl IntoIterator<Item = Entry<KmsRaftConfig>>,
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

    /// Test hook for the kill-before-commit control: stages `entries` in a durable transaction, calls `before_commit`
    /// (which never returns in the child process), then commits.
    #[cfg(test)]
    pub(crate) fn append_with_hook(
        &self,
        entries: impl IntoIterator<Item = Entry<KmsRaftConfig>>,
        before_commit: impl FnOnce(),
    ) -> Result<(), StoreError> {
        let mut txn = self.db.begin_write().map_err(w)?;
        txn.set_durability(Durability::Immediate).map_err(w)?;
        {
            let mut log = txn.open_table(LOG).map_err(w)?;
            for e in entries {
                let bytes = codec::encode_entry(&e).map_err(w)?;
                log.insert(e.log_id.index, bytes.as_slice()).map_err(w)?;
            }
        }
        before_commit();
        txn.commit().map_err(w)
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

    /// Every entry currently stored, in index order (for tests and inspection).
    pub fn entries(&self) -> Result<Vec<Entry<KmsRaftConfig>>, StoreError> {
        self.read_range(..)
    }

    fn read_range<RB: RangeBounds<u64>>(
        &self,
        range: RB,
    ) -> Result<Vec<Entry<KmsRaftConfig>>, StoreError> {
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

impl RaftLogReader<KmsRaftConfig> for RedbLogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + fmt::Debug + Send>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<KmsRaftConfig>>, StoreError> {
        self.read_range(range)
    }
}

impl RaftLogStorage<KmsRaftConfig> for RedbLogStore {
    type LogReader = RedbLogStore;

    async fn get_log_state(&mut self) -> Result<LogState<KmsRaftConfig>, StoreError> {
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
        callback: LogFlushed<KmsRaftConfig>,
    ) -> Result<(), StoreError>
    where
        I: IntoIterator<Item = Entry<KmsRaftConfig>> + Send,
        I::IntoIter: Send,
    {
        // SEAM-22 INV-KMS-07: an entry is reported flushed only after the durable commit returned.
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

/// Writes `bytes` as the directory's snapshot: `snap.tmp`, `fsync`, `before_rename()`, rename to `snapshot`,
/// directory `fsync` (F35). A crash before the rename leaves the previous snapshot intact.
pub(crate) fn write_snapshot_file(
    dir: &Path,
    bytes: &[u8],
    before_rename: impl FnOnce(),
) -> std::io::Result<()> {
    let tmp = dir.join(SNAPSHOT_TMP);
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    before_rename();
    fs::rename(&tmp, dir.join(SNAPSHOT_FILE))?;
    File::open(dir)?.sync_all()
}

/// State machine of one member: opaque applied commands, applied index and membership in redb, plus the snapshot
/// file. Cloning shares the database handle (inspection in tests).
#[derive(Clone)]
pub struct RedbStateMachine {
    db: Arc<Database>,
    dir: PathBuf,
    snapshot_seq: Arc<AtomicU64>,
}

impl RedbStateMachine {
    /// Opens or creates the state machine in `dir` (`sm.redb` and the snapshot file). Removes a leftover
    /// `snap.tmp`; if the snapshot file is ahead of the tables (a crash after the rename), reloads it.
    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        fs::create_dir_all(dir).map_err(w)?;
        let tmp = dir.join(SNAPSHOT_TMP);
        if tmp.exists() {
            fs::remove_file(&tmp).map_err(w)?;
        }
        let db = open_db(&dir.join("sm.redb"))?;
        write_txn(&db, |t| {
            t.open_table(SM_META).map_err(w)?;
            t.open_table(APPLIED).map_err(w)?;
            Ok(())
        })?;
        let sm = RedbStateMachine {
            db: Arc::new(db),
            dir: dir.to_path_buf(),
            snapshot_seq: Arc::new(AtomicU64::new(0)),
        };
        if let Some(img) = sm.read_snapshot_file()?
            && img.last_applied > sm.last_applied()?
        {
            sm.load_image(&img)?;
        }
        Ok(sm)
    }

    /// A weak handle to the database (see [`RedbLogStore::db_handle`]).
    #[cfg(test)]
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

    /// Applied commands by log index (for tests and inspection).
    pub fn applied_commands(&self) -> Result<BTreeMap<u64, Vec<u8>>, StoreError> {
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
            applied: self.applied_commands()?,
        })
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
    pub fn read_snapshot_file(&self) -> Result<Option<SnapshotImage>, StoreError> {
        match fs::read(self.dir.join(SNAPSHOT_FILE)) {
            Ok(b) => codec::decode_snapshot(&b).map(Some).map_err(r),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(r(e)),
        }
    }

    /// Persists `img` as the snapshot file, then loads it into the tables. `before_rename` is a test hook.
    pub(crate) fn install_image(
        &self,
        img: &SnapshotImage,
        before_rename: impl FnOnce(),
    ) -> Result<(), StoreError> {
        write_snapshot_file(&self.dir, &codec::encode_snapshot(img), before_rename).map_err(w)?;
        self.load_image(img)
    }

    fn meta_of(img: &SnapshotImage) -> SnapshotMeta<u64, EmptyNode> {
        SnapshotMeta {
            last_log_id: img.last_applied,
            last_membership: img.membership.clone(),
            snapshot_id: img.snapshot_id.clone(),
        }
    }
}

impl RaftSnapshotBuilder<KmsRaftConfig> for RedbStateMachine {
    async fn build_snapshot(&mut self) -> Result<Snapshot<KmsRaftConfig>, StoreError> {
        let seq = self.snapshot_seq.fetch_add(1, Ordering::Relaxed);
        let last = self.last_applied()?;
        let id = match last {
            Some(l) => format!(
                "{}-{}-{}-{seq}",
                l.leader_id.term, l.leader_id.node_id, l.index
            ),
            None => format!("--{seq}"),
        };
        let img = self.image(id)?;
        let bytes = codec::encode_snapshot(&img);
        write_snapshot_file(&self.dir, &bytes, || {}).map_err(w)?;
        Ok(Snapshot {
            meta: Self::meta_of(&img),
            snapshot: Box::new(Cursor::new(bytes)),
        })
    }
}

impl RaftStateMachine<KmsRaftConfig> for RedbStateMachine {
    type SnapshotBuilder = RedbStateMachine;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId<u64>>, StoredMembership<u64, EmptyNode>), StoreError> {
        Ok((self.last_applied()?, self.membership()?))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<KmsApplied>, StoreError>
    where
        I: IntoIterator<Item = Entry<KmsRaftConfig>> + Send,
        I::IntoIter: Send,
    {
        // SEAM-22 INV-KMS-05: only committed entries reach apply(); each is applied in one durable transaction with
        // the new applied index, so a crash never leaves an applied command without its index.
        write_txn(&self.db, |t| {
            let mut meta = t.open_table(SM_META).map_err(w)?;
            let mut applied = t.open_table(APPLIED).map_err(w)?;
            let mut out = Vec::new();
            for e in entries {
                match &e.payload {
                    EntryPayload::Blank => {}
                    EntryPayload::Normal(c) => {
                        applied.insert(e.log_id.index, c.0.as_slice()).map_err(w)?;
                    }
                    EntryPayload::Membership(m) => {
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
                out.push(KmsApplied {
                    index: e.log_id.index,
                });
            }
            Ok(out)
        })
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
        // The meta from the leader is authoritative for identity and position.
        img.snapshot_id.clone_from(&meta.snapshot_id);
        img.last_applied = meta.last_log_id;
        img.membership = meta.last_membership.clone();
        self.install_image(&img, || {})
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<KmsRaftConfig>>, StoreError> {
        Ok(self.read_snapshot_file()?.map(|img| {
            let bytes = codec::encode_snapshot(&img);
            Snapshot {
                meta: Self::meta_of(&img),
                snapshot: Box::new(Cursor::new(bytes)),
            }
        }))
    }
}

/// Election timing of the harness (milliseconds). Production values are measured in WP-M0-16 task 3 (OD-KMS-22).
pub const ELECTION_TIMEOUT_MIN_MS: u64 = 500;
/// Election timing of the harness (milliseconds).
pub const ELECTION_TIMEOUT_MAX_MS: u64 = 1000;
/// Heartbeat interval of the harness (milliseconds). openraft 0.9 also uses it as the deadline of every
/// append-entries RPC (`replication/mod.rs`: `timeout(heartbeat_interval, append_entries)`), and a follower's append
/// includes a redb `fsync`; 50 ms let fsync latency under build load time out replication (the WP-M0-16 flake), so the
/// harness uses 150 ms.
pub const HEARTBEAT_MS: u64 = 150;

/// openraft configuration for a member. A sealed member does not campaign (`enable_elect = false`) until it is
/// unsealed and `runtime_config().elect(true)` is called (SEAM-22 OD-KMS-16 (a)).
pub fn kms_config(sealed: bool) -> Result<Config, openraft::ConfigError> {
    // SEAM-22 OD-KMS-16: campaign control follows the seal state.
    Config {
        cluster_name: "nv-stx-kms".to_string(),
        election_timeout_min: ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max: ELECTION_TIMEOUT_MAX_MS,
        heartbeat_interval: HEARTBEAT_MS,
        enable_elect: !sealed,
        ..Config::default()
    }
    .validate()
}

/// Largest epoch that fits the high 24 bits of the term.
pub const MAX_EPOCH: u32 = 0x00FF_FFFF;

/// The first term after a restore at `epoch`: the epoch in the high 24 bits of the 64-bit term. `None` for an epoch
/// above [`MAX_EPOCH`]: truncating it would seed a lower term and let pre-restore stamps dominate (INV-KMS-32).
pub const fn epoch_term(epoch: u32) -> Option<u64> {
    if epoch > MAX_EPOCH {
        None
    } else {
        Some((epoch as u64) << 40)
    }
}

/// Raises the stored vote to `epoch_term(epoch)` before the member starts, so every term after a restore is above
/// every term before it (SEAM-22 OD-KMS-07 (a)). A stored vote already at or above that term is left unchanged. An
/// epoch above [`MAX_EPOCH`] is refused, never truncated.
pub async fn seed_initial_vote(
    store: &mut RedbLogStore,
    node: u64,
    epoch: u32,
) -> Result<(), StoreError> {
    // SEAM-22 INV-KMS-32 OD-KMS-07: a restore's seeded term dominates every earlier term, or the seed is refused.
    let t0 = epoch_term(epoch).ok_or_else(|| {
        StoreError::from(StorageIOError::write_vote(&std::io::Error::other(format!(
            "epoch {epoch} exceeds the 24-bit term field"
        ))))
    })?;
    let current = store.read_vote().await?;
    if current.is_none_or(|v| v.leader_id.term < t0) {
        store.save_vote(&Vote::new(t0, node)).await?;
    }
    Ok(())
}
