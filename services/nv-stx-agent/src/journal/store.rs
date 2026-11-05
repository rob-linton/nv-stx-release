//! The durable NVJ1 journal store (SEAM-19 §3.20 "Append" and "Recovery"; INV-DEP-09; WP-D0-04 task 3 slices 2, t3a).
//!
//! Layout: `log-<seq:016x>.nvj` segments in one directory, each starting with a `JournalHeader`, rolled at 1 MiB and
//! only between batches. A batch is written with one `write_all` and acknowledged only after one `sync_data`
//! (`fdatasync`). A new segment is created as a temp file, `sync_all`ed, renamed, and the directory is then
//! `sync_all`ed. Opening runs the recovery scan: a torn tail is truncated (then `sync_all`, then the directory); a
//! damaged journal is `ReadOnly`, keeps its frames for diagnosis, and is never truncated, deleted or rewritten.
//! One writer only: `open` holds an exclusive lock on `journal.lock`.
//!
//! Budgets (SEAM-19 §3.20 budgets row, t3a): the store's part of the 16 MiB state budget is three shares, [`BUDGETS`]:
//! the journal share (4 MiB), the audit share (6 MiB) and the reserve (1 MiB). Bytes are charged by record type: a
//! `0x0100` `AuditRecord` frame (32-byte header plus payload) counts to the audit share wherever it sits, every other
//! frame (`JournalHeader`s included) to the journal share; what a share cannot hold spills into the reserve, and the
//! file sum never exceeds the three shares together. Until compaction moves audit into `audit-` segments (t3c), the
//! `log-` segments may therefore hold up to 11 MiB. At open the audit share is recounted from the recovered frames and
//! the journal share is the rest of the file bytes.
//!
//! Batch classes ([`BatchClass`]) follow from the operation's type ([`Operation`], sealed here), never from a caller
//! flag: an ordinary mutation ([`Mutation`], what [`Store::append_batch`] writes) uses the shares only; a `LocalOnly`
//! route's mutation ([`LocalOnlyMutation`]) may also use the reserve; teardown ([`Teardown`]: disable, revoke, remove)
//! and recovery-identity or break-glass actions ([`RecoveryAction`]) may use the reserve and pass both floors (SEAM-17
//! §3.13.1 budget row). The audit share's SEAM-18 §3.9 tier is checked first, before any side effect (the roll
//! included): at `mutation-floor` and `recovery-floor` every ordinary and `LocalOnly` batch is refused with
//! [`PersistError::AuditReserveFull`], with or without an audit record of its own (every node mutation is audited).
//! Every `0x0100` frame, and no other, carries the `FLAG_AUDIT` bit.
//!
//! SEAM-20 INV-ERR-13: the management host renders a refusal before the batch's first write (`ReadOnly`, `Budget`,
//! `Locked`, `Invalid`) as `MGT_LOCAL_PERSIST_FAILED` (SEAM-17 §3.8, effect none), a full audit share
//! (`AuditReserveFull`, also before any write) as `TEL_AUDIT_RESERVE_FULL`, and a [`PersistError::Io`] from
//! [`Store::append_batch`] (a failed write or sync; the batch may be durable) as `ERR_OUTCOME_UNKNOWN` with a
//! `ReconcileRef::Operation` (SEAM-17 0.15 §3.6, SEAM-19 0.28 §3.20; nv-stx ruling, 4 November 2026). A failed segment
//! roll inside `append_batch` is also `Io`: it happens before the batch's write, so it is conservatively unknown, never
//! a false "not applied". An `Io` from [`Store::open`] is a failed open, before any batch exists: that is
//! `MGT_LOCAL_PERSIST_FAILED`, never unknown. [`PersistError::code`] is that mapping, by [`PersistPhase`].
//!
//! Not yet in scope: snapshots and compaction, `audit-` segments, audit events outside a mutation, the
//! `tel.audit.reserve_tier_changed` event, group commit.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use nv_stx_errors::{ErrorCode, err, mgt, tel};
// The one NVJ1 codec (SEAM-01 0.48, INV-WS-61): frames, the recovery scan and the `JournalHeader` payload
use nv_stx_journal::frame::{
    FLAG_AUDIT, FLAG_BATCH_END, FLAG_BATCH_START, Frame, HEADER_LEN, Invalid, JOURNAL_HEADER,
    MAX_PAYLOAD,
};
use nv_stx_journal::header::header_payload;
use nv_stx_journal::recover::{self, State};
use nv_stx_telemetry::audit::proto::ReserveTier;
use nv_stx_telemetry::audit::reserve::tier_of;

/// Segments roll at 1 MiB, between batches (SEAM-19 §3.20).
pub(crate) const SEGMENT_MAX: u64 = 1 << 20;
/// The journal share of the 16 MiB state budget (SEAM-19 §3.20 budgets).
pub(crate) const JOURNAL_BUDGET: u64 = 4 << 20;
/// The audit share of the 16 MiB state budget (SEAM-19 §3.20 budgets; SEAM-18 §3.9 "host journal audit share").
pub(crate) const AUDIT_BUDGET: u64 = 6 << 20;
/// The reserve of the 16 MiB state budget (SEAM-19 §3.20 budgets; SEAM-17 §3.13.1 budget row).
pub(crate) const RESERVE_BUDGET: u64 = 1 << 20;
/// `AuditRecord`, the one record type charged to the audit share (SEAM-19 §3.20 registry; payload SEAM-18 §3.5).
pub(crate) const AUDIT_RECORD: u16 = 0x0100;

/// The store's three shares of the state budget, in bytes. The identity/config (1 MiB) and logs (4 MiB) shares are
/// not this store's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Budgets {
    /// Every frame but `0x0100` (`JournalHeader`s and segment rolls included).
    pub(crate) journal: u64,
    /// `0x0100` frames.
    pub(crate) audit: u64,
    /// What reserve-class batches may spill into once a share is full.
    pub(crate) reserve: u64,
}

impl Budgets {
    /// The three shares together: the file sum never exceeds this.
    pub(crate) fn total(&self) -> u64 {
        self.journal
            .saturating_add(self.audit)
            .saturating_add(self.reserve)
    }
}

// SEAM-19 INV-DEP-09: the journal, audit and reserve shares of the 16 MiB state budget (§3.20 budgets row)
pub(crate) const BUDGETS: Budgets = Budgets {
    journal: JOURNAL_BUDGET,
    audit: AUDIT_BUDGET,
    reserve: RESERVE_BUDGET,
};

/// What the store holds against its [`Budgets`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Usage {
    /// Bytes of every frame but `0x0100` (conservatively, at open: the file bytes less the audit frames).
    pub(crate) journal_used: u64,
    /// Bytes of `0x0100` frames.
    pub(crate) audit_used: u64,
    /// Bytes beyond the journal and audit shares, held in the reserve.
    pub(crate) reserve_used: u64,
    /// The shares these are measured against.
    pub(crate) budgets: Budgets,
}

/// Which shares and floors a batch may use (SEAM-17 §3.13.1 budget row; SEAM-18 §3.9). It follows from the batch's
/// operation type ([`Operation::CLASS`]) and is never a caller flag (nv-stx ruling Q3, 5 November 2026).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BatchClass {
    /// The shares only; refused at `mutation-floor` and `recovery-floor`.
    Ordinary,
    /// The shares and the reserve; refused at `mutation-floor` and `recovery-floor`.
    LocalOnly,
    /// The shares and the reserve; admitted at both floors (recovery identity, break-glass, teardown).
    Recovery,
}

mod sealed {
    /// Only the store module implements [`super::Operation`].
    pub(crate) trait Sealed {}
}

/// A kind of journalled operation. Sealed: only this module names operation kinds and their classes, so a caller picks
/// its operation's type, never a class.
pub(crate) trait Operation: sealed::Sealed {
    /// The class every batch of this operation kind has.
    const CLASS: BatchClass;
}

/// An ordinary audited node mutation (the bootstrap store, the identity floors): [`BatchClass::Ordinary`].
pub(crate) enum Mutation {}
/// A `LocalOnly` route's mutation (SEAM-17 §3.13.1): [`BatchClass::LocalOnly`].
pub(crate) enum LocalOnlyMutation {}
/// Teardown, a disable, revoke or remove, "so an operator can always remove a broken provider" (SEAM-17 §3.13.1
/// budget row): [`BatchClass::Recovery`].
pub(crate) enum Teardown {}
/// An action of the recovery identity, or a break-glass action (SEAM-18 §3.9 `recovery-floor` row):
/// [`BatchClass::Recovery`].
pub(crate) enum RecoveryAction {}

impl sealed::Sealed for Mutation {}
impl Operation for Mutation {
    const CLASS: BatchClass = BatchClass::Ordinary;
}
impl sealed::Sealed for LocalOnlyMutation {}
impl Operation for LocalOnlyMutation {
    const CLASS: BatchClass = BatchClass::LocalOnly;
}
impl sealed::Sealed for Teardown {}
impl Operation for Teardown {
    const CLASS: BatchClass = BatchClass::Recovery;
}
impl sealed::Sealed for RecoveryAction {}
impl Operation for RecoveryAction {
    const CLASS: BatchClass = BatchClass::Recovery;
}

/// Why an append was refused. Every variant but [`PersistError::Io`] is a refusal before any write; see
/// [`PersistError::code`] for how each is rendered (SEAM-20 INV-ERR-13).
#[derive(Debug)]
pub(crate) enum PersistError {
    /// The journal is read-only (damaged at open, or after an earlier I/O failure).
    ReadOnly,
    /// The batch's state part would exceed the journal share (or, for a reserve class, the reserve); nothing was
    /// written.
    Budget,
    /// The audit share is at `mutation-floor` or `recovery-floor` and the batch's class may not pass it, or the batch's
    /// audit part does not fit; nothing was written and the store stays writable.
    AuditReserveFull,
    /// Another store holds the journal directory.
    Locked,
    /// The batch is empty or a record is not encodable; nothing was written.
    Invalid,
    /// A write or sync failed. The outcome is **unknown** (SEAM-20 `Effect::Unknown`): the bytes may survive a crash
    /// and be found complete at the next open, so the caller must never report "not applied" and must reconcile by
    /// identity after a restart. The store is read-only from here on.
    Io(io::Error),
}

/// Where a [`PersistError`] came from: the same `Io` means a failed open before any batch, or an unknown append.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PersistPhase {
    /// [`Store::open`].
    Open,
    /// An append.
    Append,
}

impl PersistError {
    /// The registered code a management caller renders this refusal with (generated constants only).
    pub(crate) fn code(&self, at: PersistPhase) -> ErrorCode {
        match at {
            // a failed open is before any batch exists: nothing can be durable, so it is never unknown
            PersistPhase::Open => mgt::MGT_LOCAL_PERSIST_FAILED,
            PersistPhase::Append => match self {
                PersistError::ReadOnly
                | PersistError::Budget
                | PersistError::Locked
                | PersistError::Invalid => mgt::MGT_LOCAL_PERSIST_FAILED,
                // SEAM-18 INV-TEL-02: one code for a full audit reserve (OD-TEL-17), refused before any side effect
                PersistError::AuditReserveFull => tel::TEL_AUDIT_RESERVE_FULL,
                // SEAM-20 INV-ERR-13: a failed write or sync may have left the batch durable
                PersistError::Io(_) => err::ERR_OUTCOME_UNKNOWN,
            },
        }
    }
}

impl std::fmt::Display for PersistError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PersistError::ReadOnly => f.write_str("the host journal is read-only"),
            PersistError::Budget => f.write_str("the host journal budget is full"),
            PersistError::AuditReserveFull => f.write_str("the host journal audit reserve is full"),
            PersistError::Locked => f.write_str("the host journal is held by another writer"),
            PersistError::Invalid => f.write_str("the journal batch is invalid"),
            PersistError::Io(e) => write!(f, "host journal I/O failed, outcome unknown: {e}"),
        }
    }
}

/// Why the store refuses appends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReadOnlyReason {
    Scan(recover::ReadOnly),
    /// A `log-` file whose name is not `log-<16 lowercase hex>.nvj`.
    BadSegmentName(String),
    /// A write or sync failed after open.
    AfterIoError,
}

struct Segment {
    file: File,
    len: u64,
    /// Whether the segment holds anything after its `JournalHeader`.
    has_batches: bool,
}

/// An open journal.
pub(crate) struct Store {
    dir: PathBuf,
    _lock: File,
    node_id: [u8; 16],
    read_only: Option<ReadOnlyReason>,
    frames: Vec<Frame>,
    next_seq: u64,
    segment: Option<Segment>,
    journal_used: u64,
    audit_used: u64,
    budgets: Budgets,
    syncs: u64,
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn segment_seq(name: &str) -> Option<u64> {
    let hex = name.strip_prefix("log-")?.strip_suffix(".nvj")?;
    if hex.len() != 16
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// A frame's bytes on disk: its 32-byte header and its payload.
fn frame_cost(payload: &[u8]) -> u64 {
    len_u64(HEADER_LEN).saturating_add(len_u64(payload.len()))
}

/// The bytes of the `0x0100` frames among `frames`.
fn audit_bytes(frames: &[Frame]) -> u64 {
    frames
        .iter()
        .filter(|f| f.record_type == AUDIT_RECORD)
        .fold(0u64, |a, f| a.saturating_add(frame_cost(&f.payload)))
}

#[cfg(test)]
thread_local! {
    /// Test harness only: how many times [`Store::open_settled`] retried a `Locked` open on this thread. libtest runs
    /// each test on its own thread, so another test's retries never count here. The regression test reads it to show
    /// the race it guards against really happened in its own run.
    pub(crate) static SETTLE_RETRIES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

impl Store {
    /// Opens (or creates) the journal in `dir`, holding it exclusively, and runs recovery.
    pub(crate) fn open(dir: &Path, node_id: [u8; 16]) -> Result<Store, PersistError> {
        Self::open_with_budgets(dir, node_id, BUDGETS)
    }

    /// Test harness only: [`Store::open`] for a test that reopens a journal its own earlier `Store` held, retrying
    /// `Locked` for a bounded time. `journal.lock`'s `flock` belongs to the open file description, and a child process
    /// another test spawns in the same binary (`std::process::Command`) holds a copy of every descriptor from fork to
    /// exec, `CLOEXEC` or not; for that window the dropped lock still reads as held (measured: 0 of 8000 reopens
    /// `Locked` alone, about 5000 of 8000 beside a thread spawning `/usr/bin/true`). After the window the copy is gone,
    /// so a retry settles. A second live writer stays `Locked` past the deadline: the one-writer rule is unchanged, and
    /// a test of it uses `open` itself. The product is designed to open the journal once per process (no product caller
    /// opens it yet) and never needs this. Each retry is counted in [`SETTLE_RETRIES`], on the calling thread.
    #[cfg(test)]
    pub(crate) fn open_settled(dir: &Path, node_id: [u8; 16]) -> Result<Store, PersistError> {
        Self::open_settled_with(dir, node_id, BUDGETS)
    }

    /// Test harness only: [`Store::open_settled`] with the given shares.
    #[cfg(test)]
    pub(crate) fn open_settled_with(
        dir: &Path,
        node_id: [u8; 16],
        budgets: Budgets,
    ) -> Result<Store, PersistError> {
        let start = std::time::Instant::now();
        loop {
            match Self::open_with_budgets(dir, node_id, budgets) {
                Err(PersistError::Locked)
                    if start.elapsed() < std::time::Duration::from_secs(5) =>
                {
                    SETTLE_RETRIES.with(|n| n.set(n.get().saturating_add(1)));
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                r => return r,
            }
        }
    }

    /// [`Store::open`] with a journal share of `journal` bytes and the default audit share and reserve.
    pub(crate) fn open_with_budget(
        dir: &Path,
        node_id: [u8; 16],
        journal: u64,
    ) -> Result<Store, PersistError> {
        Self::open_with_budgets(
            dir,
            node_id,
            Budgets {
                journal,
                audit: AUDIT_BUDGET,
                reserve: RESERVE_BUDGET,
            },
        )
    }

    /// [`Store::open`] with the given shares.
    pub(crate) fn open_with_budgets(
        dir: &Path,
        node_id: [u8; 16],
        budgets: Budgets,
    ) -> Result<Store, PersistError> {
        fs::create_dir_all(dir).map_err(PersistError::Io)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("journal.lock"))
            .map_err(PersistError::Io)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(PersistError::Locked),
            Err(TryLockError::Error(e)) => return Err(PersistError::Io(e)),
        }
        let mut store = Store {
            dir: dir.to_path_buf(),
            _lock: lock,
            node_id,
            read_only: None,
            frames: Vec::new(),
            next_seq: 1,
            segment: None,
            journal_used: 0,
            audit_used: 0,
            budgets,
            syncs: 0,
        };
        let mut names: Vec<(u64, String)> = Vec::new();
        for e in fs::read_dir(dir).map_err(PersistError::Io)? {
            let name = e
                .map_err(PersistError::Io)?
                .file_name()
                .to_string_lossy()
                .into_owned();
            if !name.starts_with("log-") {
                continue;
            }
            if name.ends_with(".nvj.tmp") {
                // a segment that was never renamed into place is not part of the journal
                fs::remove_file(dir.join(&name)).map_err(PersistError::Io)?;
                sync_dir(dir).map_err(PersistError::Io)?;
                continue;
            }
            match segment_seq(&name) {
                Some(s) => names.push((s, name)),
                None => {
                    store.read_only = Some(ReadOnlyReason::BadSegmentName(name));
                    return Ok(store);
                }
            }
        }
        names.sort_unstable();
        let mut bytes: Vec<Vec<u8>> = Vec::with_capacity(names.len());
        for (_, n) in &names {
            bytes.push(fs::read(dir.join(n)).map_err(PersistError::Io)?);
        }
        let refs: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
        let r = recover::scan(&refs);
        store.frames = r.frames;
        let mut lens: Vec<u64> = bytes.iter().map(|b| len_u64(b.len())).collect();
        // SEAM-19 INV-DEP-09: the shares are recounted from the disk, so a reopen never forgets a full audit share
        store.audit_used = audit_bytes(&store.frames);
        store.journal_used = lens
            .iter()
            .fold(0u64, |a, b| a.saturating_add(*b))
            .saturating_sub(store.audit_used);
        if let State::ReadOnly(why) = r.state {
            // SEAM-19 INV-DEP-09: a damaged journal keeps its frames for diagnosis and is never truncated or reset
            store.read_only = Some(ReadOnlyReason::Scan(why));
            return Ok(store);
        }
        store.next_seq = store.frames.last().map_or(1, |f| f.seq.saturating_add(1));
        if let Some((i, at)) = r.truncate {
            // SEAM-19 INV-DEP-09: the torn tail and its unfinished batch are cut, durably, before any append
            let (_, name) = names.get(i).ok_or(PersistError::Invalid)?;
            let path = dir.join(name);
            let f = OpenOptions::new()
                .write(true)
                .open(&path)
                .map_err(PersistError::Io)?;
            f.set_len(len_u64(at)).map_err(PersistError::Io)?;
            f.sync_all().map_err(PersistError::Io)?;
            if at == 0 {
                // its own JournalHeader was torn: the segment holds nothing, so it goes
                drop(f);
                fs::remove_file(&path).map_err(PersistError::Io)?;
                names.truncate(i);
                lens.truncate(i);
            } else if let Some(l) = lens.get_mut(i) {
                *l = len_u64(at);
            }
            sync_dir(dir).map_err(PersistError::Io)?;
            // the scan's frames already end before the cut; the journal share is the file bytes left, less the audit
            store.journal_used = lens
                .iter()
                .fold(0u64, |a, b| a.saturating_add(*b))
                .saturating_sub(store.audit_used);
        }
        if let (Some((_, name)), Some(len)) = (names.last(), lens.last()) {
            let file = OpenOptions::new()
                .append(true)
                .open(dir.join(name))
                .map_err(PersistError::Io)?;
            let header_only = store
                .frames
                .last()
                .is_some_and(|f| f.record_type == JOURNAL_HEADER);
            store.segment = Some(Segment {
                file,
                len: *len,
                has_batches: !header_only,
            });
        } else {
            store.new_segment()?;
        }
        Ok(store)
    }

    /// Writes a new segment holding only a `JournalHeader`: temp file, `sync_all`, rename, directory `sync_all`.
    fn new_segment(&mut self) -> Result<(), PersistError> {
        let seq = self.next_seq;
        let header = Frame {
            flags: 0,
            seq,
            record_type: JOURNAL_HEADER,
            payload_version: 1,
            payload: header_payload(&self.node_id, seq),
        };
        let bytes = header.encode().map_err(|_| PersistError::Invalid)?;
        let name = format!("log-{seq:016x}.nvj");
        let tmp = self.dir.join(format!("{name}.tmp"));
        let path = self.dir.join(&name);
        let made = (|| -> io::Result<File> {
            let mut t = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
            t.write_all(&bytes)?;
            t.sync_all()?;
            drop(t);
            fs::rename(&tmp, &path)?;
            sync_dir(&self.dir)?;
            OpenOptions::new().append(true).open(&path)
        })();
        let file = match made {
            Ok(f) => f,
            Err(e) => {
                self.read_only = Some(ReadOnlyReason::AfterIoError);
                return Err(PersistError::Io(e));
            }
        };
        let len = len_u64(bytes.len());
        self.segment = Some(Segment {
            file,
            len,
            has_batches: false,
        });
        self.journal_used = self.journal_used.saturating_add(len);
        self.next_seq = seq.saturating_add(1);
        self.frames.push(header);
        Ok(())
    }

    /// Appends one ordinary mutation ([`Mutation`]) as one batch and returns its last `seq`, only after `fdatasync`
    /// succeeded.
    pub(crate) fn append_batch(
        &mut self,
        records: &[(u16, u16, Vec<u8>)],
    ) -> Result<u64, PersistError> {
        self.append::<Mutation>(records)
    }

    /// Appends one operation of kind `O` as one batch, with `O`'s [`BatchClass`], and returns its last `seq`, only
    /// after `fdatasync` succeeded. Refusals come before any byte is written, in this order: read-only, invalid, the
    /// audit share's tier, then the bytes.
    pub(crate) fn append<O: Operation>(
        &mut self,
        records: &[(u16, u16, Vec<u8>)],
    ) -> Result<u64, PersistError> {
        let class = O::CLASS;
        if self.read_only.is_some() {
            return Err(PersistError::ReadOnly);
        }
        // an oversized payload is refused here, before the tier gate and the roll, so `Invalid` writes nothing (the
        // frame codec would refuse it only after a roll had already created a segment)
        if records.is_empty()
            || records
                .iter()
                .any(|(t, _, p)| *t == JOURNAL_HEADER || p.len() > MAX_PAYLOAD)
        {
            return Err(PersistError::Invalid);
        }
        // SEAM-18 INV-TEL-02: "Tier first" (§3.7 J1): the audit share's tier before any side effect, the roll included
        // SEAM-19 INV-DEP-09: at the floors only recovery batches are admitted; every other mutation is audited, so a
        // batch cannot pass by carrying no audit record
        if class != BatchClass::Recovery
            && matches!(
                self.audit_tier(),
                ReserveTier::MutationFloor | ReserveTier::RecoveryFloor
            )
        {
            return Err(PersistError::AuditReserveFull);
        }
        let (state, audit) = records.iter().fold((0u64, 0u64), |(s, a), (t, _, p)| {
            if *t == AUDIT_RECORD {
                (s, a.saturating_add(frame_cost(p)))
            } else {
                (s.saturating_add(frame_cost(p)), a)
            }
        });
        let size = state.saturating_add(audit);
        let roll = self
            .segment
            .as_ref()
            .is_none_or(|s| s.has_batches && s.len.saturating_add(size) > SEGMENT_MAX);
        let header_cost = if roll {
            len_u64(HEADER_LEN).saturating_add(32)
        } else {
            0
        };
        self.admit_bytes(
            class,
            self.journal_used
                .saturating_add(state)
                .saturating_add(header_cost),
            self.audit_used.saturating_add(audit),
            audit > 0,
        )?;
        if roll {
            self.new_segment()?;
        }
        let first = self.next_seq;
        let last_index = records.len().saturating_sub(1);
        let mut frames = Vec::with_capacity(records.len());
        let mut bytes = Vec::new();
        for (k, (record_type, payload_version, payload)) in records.iter().enumerate() {
            let mut flags = 0u16;
            if k == 0 {
                flags |= FLAG_BATCH_START;
            }
            if k == last_index {
                flags |= FLAG_BATCH_END;
            }
            if *record_type == AUDIT_RECORD {
                // bit1 marks exactly the audit frames (SEAM-19 §3.20 flags row; nv-stx ruling Q4)
                flags |= FLAG_AUDIT;
            }
            let f = Frame {
                flags,
                seq: first.saturating_add(len_u64(k)),
                record_type: *record_type,
                payload_version: *payload_version,
                payload: payload.clone(),
            };
            bytes.extend(f.encode().map_err(|_: Invalid| PersistError::Invalid)?);
            frames.push(f);
        }
        let Some(seg) = self.segment.as_mut() else {
            return Err(PersistError::Invalid);
        };
        // SEAM-19 INV-DEP-09: one write and one fdatasync; acknowledged only after the sync succeeded
        let written = seg
            .file
            .write_all(&bytes)
            .and_then(|()| seg.file.sync_data());
        if let Err(e) = written {
            self.read_only = Some(ReadOnlyReason::AfterIoError);
            return Err(PersistError::Io(e));
        }
        self.syncs = self.syncs.saturating_add(1);
        seg.len = seg.len.saturating_add(len_u64(bytes.len()));
        seg.has_batches = true;
        self.journal_used = self.journal_used.saturating_add(state);
        self.audit_used = self.audit_used.saturating_add(audit);
        let last = frames.last().map_or(first, |f| f.seq);
        self.next_seq = last.saturating_add(1);
        self.frames.extend(frames);
        Ok(last)
    }

    /// Whether a batch leaving the shares at `journal` and `audit` bytes fits its class. An audit part that does not
    /// fit is `AuditReserveFull` (also when both parts miss: "Tier first", SEAM-18 §3.7), a state part `Budget`.
    fn admit_bytes(
        &self,
        class: BatchClass,
        journal: u64,
        audit: u64,
        has_audit: bool,
    ) -> Result<(), PersistError> {
        let b = self.budgets;
        let refuse = |audit_over: bool| {
            if audit_over {
                PersistError::AuditReserveFull
            } else {
                PersistError::Budget
            }
        };
        let audit_over = has_audit && audit > b.audit;
        match class {
            BatchClass::Ordinary => {
                if audit_over || journal > b.journal {
                    return Err(refuse(audit_over));
                }
            }
            BatchClass::LocalOnly | BatchClass::Recovery => {
                let spill = journal
                    .saturating_sub(b.journal)
                    .saturating_add(audit.saturating_sub(b.audit));
                if spill > b.reserve {
                    return Err(refuse(audit_over));
                }
            }
        }
        // SEAM-19 INV-DEP-09: the file sum never exceeds the three shares (the 16 MiB total, nv-stx ruling Q2)
        if journal.saturating_add(audit) > b.total() {
            return Err(refuse(audit_over));
        }
        Ok(())
    }

    /// The SEAM-18 §3.9 tier of the audit share.
    pub(crate) fn audit_tier(&self) -> ReserveTier {
        tier_of(self.audit_used, self.budgets.audit)
    }

    /// What the store holds against its shares.
    pub(crate) fn usage(&self) -> Usage {
        let b = self.budgets;
        Usage {
            journal_used: self.journal_used,
            audit_used: self.audit_used,
            reserve_used: self
                .journal_used
                .saturating_sub(b.journal)
                .saturating_add(self.audit_used.saturating_sub(b.audit)),
            budgets: b,
        }
    }

    /// Committed frames, in order (for diagnosis and for the state layer).
    pub(crate) fn frames(&self) -> &[Frame] {
        &self.frames
    }

    pub(crate) fn read_only(&self) -> Option<&ReadOnlyReason> {
        self.read_only.as_ref()
    }

    /// Batches acknowledged after their `fdatasync` (one sync per batch).
    pub(crate) fn syncs(&self) -> u64 {
        self.syncs
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct TmpDir(PathBuf);
    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
            let _ = fs::remove_file(&self.0);
        }
    }
    fn tmp(tag: &str) -> TmpDir {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "nvstx-journal-{}-{}-{tag}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        TmpDir(p)
    }
    const NODE: [u8; 16] = [7; 16];

    fn batch(n: u8, len: usize) -> Vec<(u16, u16, Vec<u8>)> {
        vec![
            (0x8013, 1, vec![n; len]),
            (0x0040, 1, vec![n; 3]),
            (0x0100, 1, vec![n; 5]),
        ]
    }

    fn logs(d: &Path) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("log-"))
            .collect();
        v.sort();
        v
    }

    /// LOW-1: the header payload against a hand-written RFC 8949 encoding.
    #[test]
    fn journal_header_payload_is_deterministic_cbor() {
        let mut want = vec![0xA3, 0x01, 0x01, 0x02, 0x50];
        want.extend_from_slice(&NODE);
        want.extend_from_slice(&[0x03, 0x19, 0x01, 0x00]); // 3: 256
        assert_eq!(header_payload(&NODE, 256), want);
        assert_eq!(header_payload(&NODE, 1)[21..], [0x03, 0x01]);
    }

    #[test]
    fn appended_batches_survive_reopen_and_each_sync_precedes_the_ack() {
        let d = tmp("roundtrip");
        let mut s = Store::open_settled(&d.0, NODE).unwrap();
        for n in 0..3 {
            s.append_batch(&batch(n, 10)).unwrap();
        }
        assert_eq!(s.syncs(), 3, "one fdatasync per acknowledged batch");
        let want = s.frames().to_vec();
        drop(s);
        let s = Store::open_settled(&d.0, NODE).unwrap();
        assert_eq!(s.read_only(), None);
        assert_eq!(s.frames(), want.as_slice());
        assert_eq!(s.frames()[0].record_type, JOURNAL_HEADER);
        let seqs: Vec<u64> = s.frames().iter().map(|f| f.seq).collect();
        assert_eq!(seqs, (1..=10).collect::<Vec<_>>());
    }

    #[test]
    fn segments_roll_between_batches_and_each_starts_with_a_header() {
        let d = tmp("roll");
        let mut s = Store::open_settled(&d.0, NODE).unwrap();
        for n in 0..40 {
            s.append_batch(&batch(n, 60_000)).unwrap(); // ~60 KiB per batch: rolls past 1 MiB
        }
        let all = s.frames().to_vec();
        drop(s);
        let files = logs(&d.0);
        assert!(files.len() >= 2, "{files:?}");
        for f in &files {
            let b = fs::read(f).unwrap();
            assert!(b.len() as u64 <= SEGMENT_MAX, "{f:?}");
            let r = recover::scan(&[&b]);
            assert_eq!(r.state, State::Writable, "{f:?}: no batch spans segments");
            assert_eq!(r.frames[0].record_type, JOURNAL_HEADER);
        }
        assert_eq!(
            Store::open_settled(&d.0, NODE).unwrap().frames(),
            all.as_slice()
        );
    }

    /// PRESERVE: a torn final batch is cut durably at open; the store stays writable and seq continues.
    #[test]
    fn a_torn_tail_is_truncated_at_open_and_appends_continue() {
        let d = tmp("torn");
        let mut s = Store::open_settled(&d.0, NODE).unwrap();
        s.append_batch(&batch(1, 10)).unwrap();
        let kept = s.frames().to_vec();
        s.append_batch(&batch(2, 10)).unwrap();
        drop(s);
        let last = logs(&d.0).pop().unwrap();
        let len = fs::metadata(&last).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(&last)
            .unwrap()
            .set_len(len - 4)
            .unwrap();
        let mut s = Store::open_settled(&d.0, NODE).unwrap();
        assert_eq!(s.read_only(), None);
        assert_eq!(s.frames(), kept.as_slice(), "the torn batch is gone whole");
        let cut = fs::metadata(&last).unwrap().len();
        assert_eq!(
            cut,
            kept.iter()
                .map(|f| 32 + f.payload.len() as u64)
                .sum::<u64>()
        );
        assert_eq!(s.append_batch(&batch(3, 10)).unwrap(), 7);
        drop(s);
        assert_eq!(Store::open_settled(&d.0, NODE).unwrap().frames().len(), 7);
    }

    /// DENY: mid-file damage makes the store read-only, refuses appends and leaves the file byte-identical.
    #[test]
    fn a_damaged_journal_is_read_only_and_never_rewritten() {
        let d = tmp("damaged");
        let mut s = Store::open_settled(&d.0, NODE).unwrap();
        s.append_batch(&batch(1, 10)).unwrap();
        s.append_batch(&batch(2, 10)).unwrap();
        drop(s);
        let last = logs(&d.0).pop().unwrap();
        let mut b = fs::read(&last).unwrap();
        let at = b.len() / 2; // inside a complete frame with data after it
        b[at] ^= 0x40;
        fs::write(&last, &b).unwrap();
        let mut s = Store::open_settled(&d.0, NODE).unwrap();
        assert!(
            matches!(s.read_only(), Some(ReadOnlyReason::Scan(_))),
            "{:?}",
            s.read_only()
        );
        assert!(matches!(
            s.append_batch(&batch(3, 10)),
            Err(PersistError::ReadOnly)
        ));
        drop(s);
        assert_eq!(
            fs::read(&last).unwrap(),
            b,
            "a read-only journal is never touched"
        );
    }

    #[test]
    fn the_budget_refuses_a_batch_that_does_not_fit_and_writes_nothing() {
        let d = tmp("budget");
        let mut s = Store::open_with_budget(&d.0, NODE, 400).unwrap(); // a fresh directory: never contended
        s.append_batch(&batch(1, 10)).unwrap(); // PRESERVE: fits
        let before = s.frames().len();
        let bytes = fs::read(logs(&d.0).pop().unwrap()).unwrap();
        assert!(matches!(
            s.append_batch(&batch(2, 300)),
            Err(PersistError::Budget)
        ));
        assert_eq!(s.frames().len(), before);
        assert_eq!(fs::read(logs(&d.0).pop().unwrap()).unwrap(), bytes);
        assert_eq!(
            s.read_only(),
            None,
            "a budget refusal is not an I/O failure"
        );
    }

    #[test]
    fn empty_batches_header_records_and_bad_segment_names_are_refused() {
        let d = tmp("refusals");
        let mut s = Store::open_settled(&d.0, NODE).unwrap();
        assert!(matches!(s.append_batch(&[]), Err(PersistError::Invalid)));
        assert!(matches!(
            s.append_batch(&[(JOURNAL_HEADER, 1, vec![])]),
            Err(PersistError::Invalid)
        ));
        drop(s);
        fs::write(d.0.join("log-zz.nvj"), b"x").unwrap();
        let s = Store::open_settled(&d.0, NODE).unwrap();
        assert_eq!(
            s.read_only(),
            Some(&ReadOnlyReason::BadSegmentName("log-zz.nvj".into()))
        );
    }

    /// MED-2: one writer. DENY: a second open while the first is alive; PRESERVE: it opens after the first is gone.
    #[test]
    fn only_one_store_holds_the_journal() {
        let d = tmp("lock");
        let s = Store::open_settled(&d.0, NODE).unwrap();
        // the plain open: a live second writer is Locked at once (open_settled would wait out its deadline)
        assert!(matches!(Store::open(&d.0, NODE), Err(PersistError::Locked)));
        drop(s);
        assert!(Store::open_settled(&d.0, NODE).is_ok());
    }

    /// The harness reopen under a concurrent child-process spawner (the flake nv-stx4 saw in builder slice
    /// 1105-075501-89e11b: `Err(Locked)` on a reopen in bootstrap_store's tests beside #666's `systemctl show` test).
    /// Every reopen through `open_settled` succeeds while another thread forks and execs. Two harness checks show the
    /// race was really present in the run: the spawner completed children, and `open_settled` retried at least once
    /// on this test's own thread (the rate measured beside one spawner is about 60 %). The loop runs 2000 reopens, and
    /// past them goes on (up to 20000) only until the first retry, so a slow host that rarely collides still meets
    /// the race. The first refusal ends the loop, so a lock held for good fails in one deadline. Falsified by an
    /// `open_settled` without the retry. This test is itself a spawner in the agent test binary: any test here that
    /// reopens the journal after a drop must use `open_settled`.
    #[test]
    fn a_reopen_settles_beside_a_concurrent_spawner() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        let stop = Arc::new(AtomicBool::new(false));
        let spawned = Arc::new(AtomicU32::new(0));
        let spawner = {
            let (stop, spawned) = (stop.clone(), spawned.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    if std::process::Command::new("/bin/true").status().is_ok() {
                        spawned.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
        };
        let d = tmp("settle");
        let retries_before = SETTLE_RETRIES.with(std::cell::Cell::get);
        let mut refused = None;
        for i in 0..20_000 {
            if i >= 2000 && SETTLE_RETRIES.with(std::cell::Cell::get) > retries_before {
                break;
            }
            match Store::open_settled(&d.0, NODE) {
                Ok(s) => drop(s),
                Err(e) => {
                    refused = Some((i, e.to_string()));
                    break;
                }
            }
        }
        stop.store(true, Ordering::Relaxed);
        spawner.join().unwrap();
        assert_eq!(refused, None, "a reopen was refused");
        assert!(
            spawned.load(Ordering::Relaxed) > 0,
            "harness: no child completed"
        );
        assert!(
            SETTLE_RETRIES.with(std::cell::Cell::get) > retries_before,
            "harness: no reopen met the race, so the run proves nothing"
        );
    }

    /// MED-1: an I/O failure is reported as an unknown outcome, never as "not applied".
    #[test]
    fn an_io_failure_reads_as_outcome_unknown() {
        let e = PersistError::Io(io::Error::other("disk"));
        assert_eq!(
            e.to_string(),
            "host journal I/O failed, outcome unknown: disk"
        );
        assert!(!PersistError::Budget.to_string().contains("unknown"));
    }

    // ---- t3a: the audit share, the SEAM-18 §3.9 tiers and the batch classes. These are the unit half of CT-DEP-10,
    // audit-reserve part only (its ENOSPC/EIO part and the `audit-` half are NOT RUN until t3b and the WP-D0-07
    // failpoint build), and unit precursors of the real-card CT-TEL-09, CT-MGT-32 and CT-ERR-43 (NOT RUN here).

    type Rec = (u16, u16, Vec<u8>);

    /// A state record whose frame costs `32 + len` bytes of the journal share.
    fn state(len: usize) -> Rec {
        (0x8013, 1, vec![0x5A; len])
    }

    /// An audit record whose frame costs `32 + len` bytes of the audit share.
    fn aud(len: usize) -> Rec {
        (AUDIT_RECORD, 1, vec![0xA5; len])
    }

    /// Small shares, so the tiers are reached in a few batches: the audit tiers fall at 750 / 900 / 980 bytes used.
    const SMALL: Budgets = Budgets {
        journal: 64 << 10,
        audit: 1000,
        reserve: 500,
    };

    /// MED-2: every file in the journal directory, by name, with its bytes.
    fn snapshot(d: &Path) -> Vec<(String, Vec<u8>)> {
        let mut v: Vec<(String, Vec<u8>)> = fs::read_dir(d)
            .unwrap()
            .map(|e| {
                let p = e.unwrap().path();
                (
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    fs::read(&p).unwrap(),
                )
            })
            .collect();
        v.sort();
        v
    }

    /// Fills the journal share exactly with one ordinary state batch.
    fn fill_journal(s: &mut Store) {
        let u = s.usage();
        let left = (u.budgets.journal - u.journal_used) as usize;
        s.append_batch(&[state(left - HEADER_LEN)]).unwrap();
        assert_eq!(
            s.usage().journal_used,
            u.budgets.journal,
            "harness: the journal share is full"
        );
    }

    /// The sum of every file's size in the journal directory.
    fn file_sum(d: &Path) -> u64 {
        snapshot(d).iter().map(|(_, b)| b.len() as u64).sum()
    }

    /// A fresh store with `budgets` whose audit share holds exactly `used` bytes (one ordinary `0x0100` batch).
    fn at_audit(d: &Path, budgets: Budgets, used: usize) -> Store {
        let mut s = Store::open_with_budgets(d, NODE, budgets).unwrap(); // a fresh directory: never contended
        s.append_batch(&[aud(used - HEADER_LEN)]).unwrap();
        assert_eq!(s.usage().audit_used, used as u64, "harness: fixture");
        s
    }

    /// One refusal: `f` must fail with `want` and leave every file, frame, sync count and share as it was.
    fn assert_refused(
        s: &mut Store,
        d: &Path,
        want: fn(&PersistError) -> bool,
        f: impl FnOnce(&mut Store) -> Result<u64, PersistError>,
    ) {
        let (files, frames, syncs, usage) =
            (snapshot(d), s.frames().to_vec(), s.syncs(), s.usage());
        let r = f(s);
        assert!(
            matches!(&r, Err(e) if want(e)),
            "{:?}",
            r.map_err(|e| e.to_string())
        );
        assert_eq!(
            snapshot(d),
            files,
            "a refused batch writes nothing, not even a segment"
        );
        assert_eq!(s.frames(), frames.as_slice());
        assert_eq!(s.syncs(), syncs);
        assert_eq!(s.usage(), usage);
        assert_eq!(s.read_only(), None, "a refusal is not an I/O failure");
    }

    fn reserve_full(e: &PersistError) -> bool {
        matches!(e, PersistError::AuditReserveFull)
    }

    fn budget(e: &PersistError) -> bool {
        matches!(e, PersistError::Budget)
    }

    /// DENY: at `mutation-floor` (10 % free) ordinary and `LocalOnly` batches are refused before any write, a batch
    /// without an audit record included (nv-stx ruling Q1). PRESERVE: a teardown at the same floor commits and the
    /// ordinary batch is still refused (Q3); one byte earlier (`warn`) the same ordinary batches commit.
    #[test]
    fn ct_dep_10_mutation_floor_refuses_ordinary_before_any_write() {
        let d = tmp("mutation-floor");
        let mut s = at_audit(&d.0, SMALL, 900);
        assert_eq!(
            s.audit_tier(),
            ReserveTier::MutationFloor,
            "harness: fixture tier"
        );
        assert_refused(&mut s, &d.0, reserve_full, |s| {
            s.append_batch(&batch(1, 10))
        });
        assert_refused(&mut s, &d.0, reserve_full, |s| s.append_batch(&[state(10)]));
        assert_refused(&mut s, &d.0, reserve_full, |s| {
            s.append::<LocalOnlyMutation>(&[state(10)])
        });
        // PRESERVE: a teardown at the floor commits, writing its own audit frame
        let n = s.frames().len();
        s.append::<Teardown>(&[state(10), aud(10)]).unwrap();
        assert_eq!(s.frames().len(), n + 2);
        assert_eq!(s.usage().audit_used, 942);
        // DENY again, after the teardown, at the same floor
        assert_refused(&mut s, &d.0, reserve_full, |s| s.append_batch(&[state(10)]));
        drop(s);
        // PRESERVE: one byte earlier the tier is `warn` and ordinary batches commit, without and with an audit record
        let d = tmp("mutation-floor-preserve");
        let mut s = at_audit(&d.0, SMALL, 899);
        assert_eq!(s.audit_tier(), ReserveTier::Warn, "harness: fixture tier");
        s.append_batch(&[state(10)]).unwrap();
        s.append_batch(&batch(1, 10)).unwrap();
        assert_eq!(s.usage().audit_used, 899 + 37);
        let reopened = s.frames().to_vec();
        drop(s);
        assert_eq!(
            Store::open_settled_with(&d.0, NODE, SMALL)
                .unwrap()
                .frames(),
            reopened.as_slice()
        );
    }

    /// MED-2: the refused batch would have rolled a segment. DENY: no new segment appears. PRESERVE: the same batch as
    /// a teardown commits and does roll, so the fixture really is at the boundary.
    #[test]
    fn ct_dep_10_a_refused_batch_at_a_roll_boundary_rolls_nothing() {
        let d = tmp("floor-roll");
        let budgets = Budgets {
            journal: JOURNAL_BUDGET,
            ..SMALL
        };
        let mut s = Store::open_with_budgets(&d.0, NODE, budgets).unwrap(); // a fresh directory: never contended
        for _ in 0..17 {
            s.append_batch(&[state(60_000)]).unwrap();
        }
        s.append_batch(&[aud(868)]).unwrap();
        assert_eq!(
            s.audit_tier(),
            ReserveTier::MutationFloor,
            "harness: fixture tier"
        );
        let segs = logs(&d.0);
        assert_eq!(segs.len(), 1, "harness: one segment");
        let len = fs::metadata(&segs[0]).unwrap().len();
        assert!(
            len + 60_032 > SEGMENT_MAX,
            "harness: the next state batch would roll ({len})"
        );
        assert_refused(&mut s, &d.0, reserve_full, |s| {
            s.append_batch(&[state(60_000)])
        });
        assert_eq!(logs(&d.0).len(), 1);
        s.append::<Teardown>(&[state(60_000)]).unwrap();
        assert_eq!(
            logs(&d.0).len(),
            2,
            "PRESERVE: the same batch rolls when admitted"
        );
    }

    /// `Invalid` writes nothing either (check-your-work A5). DENY: at a roll boundary a payload one byte over
    /// `MAX_PAYLOAD` is refused before the roll, so no header-only segment appears. PRESERVE: a payload of exactly
    /// `MAX_PAYLOAD` at the same boundary commits and rolls.
    #[test]
    fn an_oversized_payload_at_a_roll_boundary_rolls_nothing() {
        let d = tmp("oversized-roll");
        let mut s = Store::open_with_budgets(&d.0, NODE, BUDGETS).unwrap(); // a fresh directory: never contended
        for _ in 0..17 {
            s.append_batch(&[state(60_000)]).unwrap();
        }
        assert_eq!(s.audit_tier(), ReserveTier::Normal, "harness: fixture tier");
        let segs = logs(&d.0);
        assert_eq!(segs.len(), 1, "harness: one segment");
        let len = fs::metadata(&segs[0]).unwrap().len();
        assert!(
            len + (MAX_PAYLOAD as u64) > SEGMENT_MAX,
            "harness: the next large batch would roll ({len})"
        );
        let invalid: fn(&PersistError) -> bool = |e| matches!(e, PersistError::Invalid);
        assert_refused(&mut s, &d.0, invalid, |s| {
            s.append_batch(&[state(MAX_PAYLOAD + 1)])
        });
        assert_refused(&mut s, &d.0, invalid, |s| {
            s.append::<Teardown>(&[state(10), aud(MAX_PAYLOAD + 1)])
        });
        s.append_batch(&[state(MAX_PAYLOAD)]).unwrap();
        assert_eq!(
            logs(&d.0).len(),
            2,
            "PRESERVE: a payload of exactly MAX_PAYLOAD rolls and commits"
        );
    }

    /// DENY: at `recovery-floor` (the audit share full) ordinary and `LocalOnly` batches are refused and nothing is
    /// written. PRESERVE: teardown and recovery actions commit, their audit frames charged to the reserve; DENY: a
    /// recovery batch larger than what the reserve has left is refused too, and the file sum never exceeds the shares.
    #[test]
    fn ct_dep_10_recovery_floor_admits_only_recovery() {
        let d = tmp("recovery-floor");
        let mut s = at_audit(&d.0, SMALL, 1000);
        assert_eq!(
            s.audit_tier(),
            ReserveTier::RecoveryFloor,
            "harness: fixture tier"
        );
        assert_eq!(
            s.usage().reserve_used,
            0,
            "harness: the reserve is untouched"
        );
        assert_refused(&mut s, &d.0, reserve_full, |s| {
            s.append_batch(&batch(1, 10))
        });
        assert_refused(&mut s, &d.0, reserve_full, |s| s.append_batch(&[state(10)]));
        assert_refused(&mut s, &d.0, reserve_full, |s| {
            s.append::<LocalOnlyMutation>(&batch(1, 10))
        });
        // PRESERVE: a teardown commits; its audit frame is written and spills into the reserve
        s.append::<Teardown>(&[state(10), aud(68)]).unwrap();
        assert_eq!(s.usage().reserve_used, 100);
        s.append::<RecoveryAction>(&[aud(100)]).unwrap();
        assert_eq!(s.usage().reserve_used, 232);
        // DENY: 268 bytes of reserve are left; a 300-byte audit frame does not fit
        assert_refused(&mut s, &d.0, reserve_full, |s| {
            s.append::<RecoveryAction>(&[aud(268)])
        });
        // PRESERVE: exactly what is left fits
        s.append::<RecoveryAction>(&[aud(236)]).unwrap();
        let u = s.usage();
        assert_eq!(u.budgets, SMALL);
        assert_eq!(u.reserve_used, SMALL.reserve);
        assert_refused(&mut s, &d.0, reserve_full, |s| {
            s.append::<Teardown>(&[aud(0)])
        });
        // PRESERVE: a teardown state record still fits the journal share; only the audit side is exhausted
        s.append::<Teardown>(&[state(0)]).unwrap();
        let u = s.usage();
        // the 16 MiB rule (Q2): the file sum is exactly the shares' usage and never above the three shares
        assert_eq!(file_sum(&d.0), u.journal_used + u.audit_used);
        assert!(file_sum(&d.0) <= SMALL.total());
    }

    /// DENY: with the journal share full an ordinary state batch is `Budget`, rendered `MGT_LOCAL_PERSIST_FAILED`.
    /// PRESERVE: an ordinary batch of one `0x0100` record still commits into the audit share, which a single budget
    /// counting both would refuse.
    #[test]
    fn ct_dep_10_shares_are_split() {
        let d = tmp("split");
        let budgets = Budgets {
            journal: 400,
            audit: 10_000,
            reserve: 1000,
        };
        let mut s = Store::open_with_budgets(&d.0, NODE, budgets).unwrap(); // a fresh directory: never contended
        fill_journal(&mut s);
        assert_refused(&mut s, &d.0, budget, |s| s.append_batch(&[state(10)]));
        assert_eq!(
            PersistError::Budget.code(PersistPhase::Append),
            mgt::MGT_LOCAL_PERSIST_FAILED
        );
        s.append_batch(&[aud(500)]).unwrap();
        let u = s.usage();
        assert_eq!(
            (u.journal_used, u.audit_used, u.reserve_used),
            (400, 532, 0)
        );
        assert_eq!(s.audit_tier(), ReserveTier::Normal);
    }

    /// DENY: with the journal share full an ordinary batch is `Budget`. PRESERVE: the same records as a `LocalOnly`
    /// mutation commit into the reserve. DENY: the reserve itself is bounded.
    #[test]
    fn ct_dep_10_local_only_may_use_the_reserve() {
        let d = tmp("local-only");
        let budgets = Budgets {
            journal: 400,
            audit: 10_000,
            reserve: 1000,
        };
        let mut s = Store::open_with_budgets(&d.0, NODE, budgets).unwrap(); // a fresh directory: never contended
        fill_journal(&mut s);
        assert_refused(&mut s, &d.0, budget, |s| s.append_batch(&[state(10)]));
        s.append::<LocalOnlyMutation>(&[state(10)]).unwrap();
        assert_eq!(s.usage().reserve_used, 42);
        assert!(s.usage().reserve_used > 0);
        assert_refused(&mut s, &d.0, budget, |s| {
            s.append::<LocalOnlyMutation>(&[state(1000)])
        });
    }

    /// DENY: a store reopened at `mutation-floor` still refuses an ordinary batch (the audit share is recounted from
    /// the recovered frames). PRESERVE: after the reopen a teardown commits, and the tier and usage are as before.
    #[test]
    fn ct_dep_10_tier_survives_reopen() {
        let d = tmp("reopen-tier");
        let mut s = Store::open_settled_with(&d.0, NODE, SMALL).unwrap();
        s.append_batch(&[state(10)]).unwrap();
        s.append_batch(&[aud(868)]).unwrap();
        let (tier, usage) = (s.audit_tier(), s.usage());
        assert_eq!(tier, ReserveTier::MutationFloor, "harness: fixture tier");
        drop(s);
        let mut s = Store::open_settled_with(&d.0, NODE, SMALL).unwrap();
        assert_eq!(s.audit_tier(), tier);
        assert_eq!(s.usage(), usage);
        assert_refused(&mut s, &d.0, reserve_full, |s| s.append_batch(&[state(10)]));
        s.append::<Teardown>(&[state(10), aud(10)]).unwrap();
    }

    /// Q4, both directions: every `0x0100` frame carries bit1, and no other frame does, as written and as recovered.
    #[test]
    fn audit_flag_marks_exactly_the_audit_frames() {
        let d = tmp("audit-flag");
        let mut s = Store::open_settled(&d.0, NODE).unwrap();
        for n in 0..3 {
            s.append_batch(&batch(n, 10)).unwrap();
        }
        s.append_batch(&[state(10)]).unwrap();
        s.append_batch(&[aud(10)]).unwrap();
        let check = |frames: &[Frame]| {
            let audit = frames
                .iter()
                .filter(|f| f.record_type == AUDIT_RECORD)
                .count();
            assert_eq!(audit, 4, "harness: four audit frames");
            assert!(frames.len() > audit, "harness: frames without audit too");
            for f in frames {
                assert_eq!(
                    f.flags & FLAG_AUDIT != 0,
                    f.record_type == AUDIT_RECORD,
                    "seq {} type {:#06x} flags {:#06x}",
                    f.seq,
                    f.record_type,
                    f.flags
                );
            }
        };
        check(s.frames());
        drop(s);
        check(Store::open_settled(&d.0, NODE).unwrap().frames());
    }

    /// Each refusal's code is the registry's entry for the name SEAM-19 §3.20 (mutation-batch and budgets rows) gives
    /// it; the `Io` of a failed open is never unknown and the `Io` of an append always is.
    #[test]
    fn persist_codes_come_from_the_registry() {
        use nv_stx_errors::ErrorKind;
        use nv_stx_errors::registry::lookup_name;
        let reg = |name: &str| {
            lookup_name(name)
                .unwrap_or_else(|| panic!("{name} is not registered"))
                .code()
        };
        let (persist, full, unknown) = (
            reg("MGT_LOCAL_PERSIST_FAILED"),
            reg("TEL_AUDIT_RESERVE_FULL"),
            reg("ERR_OUTCOME_UNKNOWN"),
        );
        assert_eq!(
            lookup_name("TEL_AUDIT_RESERVE_FULL").unwrap().kind(),
            ErrorKind::ResourceExhausted
        );
        for e in [
            PersistError::ReadOnly,
            PersistError::Budget,
            PersistError::Locked,
            PersistError::Invalid,
        ] {
            assert_eq!(e.code(PersistPhase::Append), persist, "{e}");
            assert_eq!(e.code(PersistPhase::Open), persist, "{e}");
        }
        // DENY: a full audit reserve is not the generic persistence code
        assert_ne!(
            PersistError::AuditReserveFull.code(PersistPhase::Append),
            persist
        );
        assert_eq!(
            PersistError::AuditReserveFull.code(PersistPhase::Append),
            full
        );
        assert_eq!(
            PersistError::Io(io::Error::other("sync")).code(PersistPhase::Append),
            unknown
        );
        // a real failed open: the journal directory is a regular file, so create_dir_all fails
        let d = tmp("open-io");
        fs::write(&d.0, b"not a directory").unwrap();
        let e = match Store::open(&d.0, NODE) {
            Err(e) => e,
            Ok(_) => panic!("harness: a regular file opened as a journal"),
        };
        assert!(matches!(e, PersistError::Io(_)), "{e}");
        assert_ne!(
            e.code(PersistPhase::Open),
            unknown,
            "a failed open is never unknown"
        );
        assert_eq!(e.code(PersistPhase::Open), persist);
        assert!(
            !PersistError::AuditReserveFull
                .to_string()
                .contains("unknown")
        );
    }

    /// The `Free` percentage of a tier row of SEAM-18 §3.9's table, read from the document.
    fn doc_free_percent(tier: &str) -> u64 {
        let path = format!(
            "{}/../../PLANS/architecture/seams/SEAM-18-telemetry-audit.md",
            env!("CARGO_MANIFEST_DIR")
        );
        let doc = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let (_, rest) = doc.split_once("### 3.9 ").expect("harness: §3.9");
        let row = rest
            .lines()
            .find(|l| l.starts_with(&format!("| `{tier}` |")))
            .unwrap_or_else(|| panic!("harness: no §3.9 row for {tier}"));
        let cell = row.split('|').nth(2).unwrap();
        let digits: String = cell.chars().filter(char::is_ascii_digit).collect();
        digits
            .parse()
            .unwrap_or_else(|_| panic!("harness: {cell:?}"))
    }

    /// With the real shares and 64 KiB audit frames (65,568 bytes each), the tiers turn in order and the first
    /// refusal is the first batch after the audit share reaches 10 % free; the numbers are computed from the
    /// document's percentages (LOW-1: `warn` after the 72nd commit, `mutation-floor` after the 87th, the 88th refused).
    #[test]
    fn default_budgets_reach_the_floor_at_the_physical_size() {
        let frame = (HEADER_LEN + 65_536) as u64;
        // the number of commits after which free * 100 <= pct * share first holds
        let commits_to = |pct: u64| {
            (0..)
                .find(|n: &u64| (AUDIT_BUDGET - n * frame) * 100 <= pct * AUDIT_BUDGET)
                .unwrap()
        };
        let (warn_after, floor_after) = (
            commits_to(doc_free_percent("warn")),
            commits_to(doc_free_percent("mutation-floor")),
        );
        assert_eq!((warn_after, floor_after), (72, 87), "LOW-1's hand numbers");
        let d = tmp("physical");
        let mut s = Store::open_settled(&d.0, NODE).unwrap();
        let mut seen = vec![(0u64, s.audit_tier())];
        let mut committed = 0u64;
        loop {
            assert!(committed <= 200, "harness: the floor was never reached");
            match s.append_batch(&[(AUDIT_RECORD, 1, vec![0x33; 65_536])]) {
                Ok(_) => committed += 1,
                Err(PersistError::AuditReserveFull) => break,
                Err(e) => panic!("batch {}: {e}", committed + 1),
            }
            let t = s.audit_tier();
            if seen.last().map(|(_, l)| *l) != Some(t) {
                seen.push((committed, t));
            }
        }
        assert_eq!(
            seen,
            vec![
                (0, ReserveTier::Normal),
                (warn_after, ReserveTier::Warn),
                (floor_after, ReserveTier::MutationFloor),
            ],
            "harness: every tier is seen, in order (a skipped tier proves nothing)"
        );
        assert_eq!(
            committed,
            floor_after,
            "batch {} is the first refused",
            floor_after + 1
        );
        assert_eq!(s.read_only(), None);
        for f in logs(&d.0) {
            assert!(fs::metadata(&f).unwrap().len() <= SEGMENT_MAX, "{f:?}");
        }
    }
}
