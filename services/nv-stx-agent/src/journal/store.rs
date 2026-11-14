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
//! file sum never exceeds the three shares together. Between compactions the `log-` segments may therefore hold up to
//! 11 MiB; compaction (SEAM-19 0.44, [`Store::compact`]) moves the covered audit frames to `audit-` files at the same
//! charge. At open the audit share is recounted from the recovered frames and the journal share is the rest of the
//! file bytes.
//!
//! Batch classes ([`BatchClass`]) follow from the operation's type ([`Operation`], sealed here), never from a caller
//! flag: an ordinary mutation ([`Mutation`], what [`Store::append_batch`] writes) uses the shares only; a `LocalOnly`
//! route's mutation ([`LocalOnlyMutation`]) may also use the reserve, capped (MED-4, SEAM-19 0.42; #691 MED-1, SEAM-19
//! 0.43): a `LocalOnly` batch that takes reserve bytes is refused if the reserve's own SEAM-18 §3.9 tier after it would
//! be `mutation-floor` or worse, and one that takes none passes the cap, so at least 10 % of the reserve is always left
//! for recovery; teardown ([`Teardown`]: disable, revoke, remove) and recovery-identity or break-glass actions
//! ([`RecoveryAction`]) may use the whole reserve and pass both floors (SEAM-17 §3.13.1 budget row). The audit share's
//! SEAM-18 §3.9 tier is checked first, before any side effect (the roll included): at `mutation-floor` and
//! `recovery-floor` every ordinary and `LocalOnly` batch is refused with [`PersistError::AuditReserveFull`], with or
//! without an audit record of its own (every node mutation is audited).
//! Every `0x0100` frame, and no other, carries the `FLAG_AUDIT` bit; since t3b (SEAM-19 0.41) the recovery scan makes a
//! frame that disagrees `ReadOnly` (`AuditFlagMismatch`). A recovery-class batch must carry at least one `0x0100`
//! record and at least one state record, or it is [`PersistError::Invalid`] before the tier gate and the roll (nv-stx's
//! A4 (b) ruling as widened for t3b): a recovery batch passes the floors only with its own audit record and state. A
//! `LocalOnly` batch must carry at least one state record, or it is `Invalid` at the same place (nv-stx's t3c-1 ruling,
//! SEAM-19 0.43): audit-only bytes follow the audit class's own tier rules.
//!
//! Audit events not tied to a state mutation (t3b; SEAM-19 0.41, interim until t3c's compaction moves them to `audit-`
//! keeping their seq): [`Store::append_audit_event`] is the only path for an audit event not tied to a mutation. It
//! takes a codec-checked SEAM-18 event of the J1 stream scoped to this store's node and writes its exact bytes as a
//! one-frame batch (`batch_start | batch_end | FLAG_AUDIT`) in the current `log-` segment with the next seq, after
//! `fdatasync`; the caller builds `AuditRef { stream, event_id, Journal { node, seq } }` from that seq (the store
//! mints nothing).
//! Its class, [`BatchClass::AuditOnly`], uses the shares only (never the reserve) and is admitted at `normal`, `warn`
//! and `mutation-floor`, refused at `recovery-floor` with `AuditReserveFull` (nv-stx ruling Q10 (a)). An ordinary
//! batch of `0x0100` records alone ([`Store::append_batch`]) is still an audit-only write, but it is refused at both
//! floors like every ordinary batch; so the only audit-only writes admitted at a floor are this one-frame event (at
//! `mutation-floor`) plus the tier-change door below (at every tier).
//!
//! The tier-change door (t3c-0; SEAM-19 0.42; nv-stx ruling (b), T1, T2 and Q-C1..Q-C4, 5 November 2026). The store
//! decides from its own [`tier_of`] on the audit share whether a crossing is pending ([`Store::pending_crossing`]):
//! the tier it last announced differs from the current one. "Announced" is derived by one function over the
//! committed frames (the `to_tier` of the last `tel.audit.reserve_tier_changed` frame of this node's J1 stream for the
//! host-journal share that is alone in its batch, as the door writes it; SEAM-19 0.43), at open and after every
//! commit, and is never persisted; several crossings collapse into one pending pair. The event itself is built by the
//! agent's D4 audit writer and enters through [`Store::append_audit_event`], which admits it under
//! [`BatchClass::TierChange`] (chosen by the store from the decoded event, never an [`Operation`]) only while a
//! crossing is pending, its details' `from_tier`/`to_tier` equal the pending pair and its `reserve` is
//! `HostJournalShare`; anything else is `Invalid`, nothing pending included. A tier-changed event enters the journal
//! only through the door: a decodable `0x0100` of that kind in any other batch is `Invalid` before any write.
//! `TierChange` is admitted at every tier and may use the reserve after the shares, capped like a `LocalOnly` batch
//! (MED-4, Q-C1; #691 MED-1): if it takes reserve bytes (a roll's `JournalHeader` into a full journal share counts) and
//! the reserve's own tier after it would be `mutation-floor` or worse, it is `AuditReserveFull` with nothing written,
//! and the crossing stays pending; if it takes none it passes the cap. [`Store::audit_status`] reports the Q9 "audit
//! share full, no exporter" condition.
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
//! Compaction (SEAM-19 0.44 §3.20 Compaction): [`Store::compaction_due`] and [`Store::compact`], snapshots, `audit-`
//! files and the marker segment; the open classifies a directory under the open rules (`layout`) before it acts.
//! A compaction refused with `Budget` (its transient does not fit the total) writes nothing and leaves the store
//! writable; later batches are admitted or refused by the budgets alone.
//!
//! Not yet in scope: group commit; the product caller of [`Store::compact`] (WP-D0-05 S4c-2d); a bounded way out of a
//! refused compaction (SEAM-19 0.44 open decision); the journal-share status and the readiness surface for the Q9
//! status (owed to SEAM-19 with SEAM-11, OD-TOP-25); the R0/R1 trim of `audit-` files; streaming `audit-` reads at
//! open.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use nv_stx_errors::{ErrorCode, err, mgt, tel};
// The one NVJ1 codec (SEAM-01 0.48, INV-WS-61): frames, the recovery scan and the `JournalHeader` payload
// `AuditRecord` (0x0100) has one definition, the codec's: the one record type charged to the audit share (SEAM-19
// §3.20 registry; payload SEAM-18 §3.5)
pub(crate) use nv_stx_journal::frame::AUDIT_RECORD;
use nv_stx_journal::frame::{
    FLAG_AUDIT, FLAG_BATCH_END, FLAG_BATCH_START, Frame, HEADER_LEN, Invalid, JOURNAL_HEADER,
    MAX_PAYLOAD,
};
use nv_stx_journal::header::header_payload;
use nv_stx_journal::recover::{self, State};
use nv_stx_journal::tombstone::Tombstone;
use nv_stx_telemetry::audit::kinds::TEL_AUDIT_RESERVE_TIER_CHANGED;
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_telemetry::audit::proto::{
    AuditReserve, ReserveTier, ScopeKind, StreamKind, TelAuditReserveTierChanged,
};
use nv_stx_telemetry::audit::reserve::tier_of;
use nv_stx_telemetry::audit::{DecodedAuditEvent, SCHEMA_VERSION, decode};
use nv_stx_types::id::NodeId;

use nv_stx_journal::frame::{FLAG_SNAPSHOT, FLAG_TOMBSTONE, ReadFrame, read_frame};
use nv_stx_journal::tombstone::{self, RECORD_TYPE as TOMBSTONE};

use super::fold::{self, FoldOwner};
use super::layout::{self, Rule, audit_name, log_name, marker_tmp_name, snapshot_name};

/// Segments roll at 1 MiB, between batches (SEAM-19 §3.20).
pub(crate) const SEGMENT_MAX: u64 = 1 << 20;
/// The journal share of the 16 MiB state budget (SEAM-19 §3.20 budgets).
pub(crate) const JOURNAL_BUDGET: u64 = 4 << 20;
/// The audit share of the 16 MiB state budget (SEAM-19 §3.20 budgets; SEAM-18 §3.9 "host journal audit share").
pub(crate) const AUDIT_BUDGET: u64 = 6 << 20;
/// The reserve of the 16 MiB state budget (SEAM-19 §3.20 budgets; SEAM-17 §3.13.1 budget row).
pub(crate) const RESERVE_BUDGET: u64 = 1 << 20;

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
    /// The shares and the reserve, capped (MED-4; #691 MED-1, SEAM-19 0.43): a batch that takes reserve bytes is
    /// refused if the reserve's own tier after it would be `mutation-floor` or worse, one that takes none passes the
    /// cap; refused at `mutation-floor` and `recovery-floor` of the audit share. Every batch carries at least one state
    /// record (nv-stx's t3c-1 ruling): a batch of `0x0100` records alone is `Invalid`.
    LocalOnly,
    /// The shares and the reserve; admitted at both floors (recovery identity, break-glass, teardown). Every batch
    /// carries at least one `0x0100` record and at least one state record (t3b).
    Recovery,
    /// One SEAM-18 event not tied to a mutation (t3b; SEAM-19 0.41 interim): the shares only, never the reserve;
    /// admitted at `normal`, `warn` and `mutation-floor`, refused at `recovery-floor` (nv-stx ruling Q10 (a)).
    /// Reachable only through [`Store::append_audit_event`]: no [`Operation`] has it, so it can carry no state record.
    /// Never a `tel.audit.reserve_tier_changed` event (that kind is [`BatchClass::TierChange`]'s alone, Q-C4 (a)).
    AuditOnly,
    /// The tier-change door (t3c-0; SEAM-19 0.42; nv-stx ruling (b), Q-C1, Q-C4 (a)): exactly one `0x0100` record, the
    /// `tel.audit.reserve_tier_changed` event of this node's J1 stream announcing the pending crossing of the audit
    /// share. Admitted at every tier; the shares first, then the reserve, capped like [`BatchClass::LocalOnly`] (a
    /// roll's `JournalHeader` into a full journal share counts as reserve bytes taken).
    /// Chosen by the store from the decoded event in [`Store::append_audit_event`], never by a caller: no
    /// [`Operation`] has it.
    TierChange,
}

/// The Q9 status of the audit share (XO ruling Q9 (a); nv-stx Q-C3: text only, no readiness reason code).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuditShareStatus {
    /// Audited mutations are admitted, or an exporter could relieve the share.
    Ok,
    /// The audit share is at `mutation-floor` or worse (audited mutations are refused) and no exporter exists.
    FullNoExporter,
    /// The audit share is at `mutation-floor` or worse and an exporter exists that has not relieved it yet (Q-E4: never
    /// `Ok` at a floor). Unreachable while [`EXPORTER`] is `false`.
    FullExportPending,
}

// SEAM-18 INV-TEL-02: owed to the readiness surface (SEAM-19 with SEAM-11, OD-TOP-25), which does not exist yet; the
// one definition of the Q9 reason text (nv-stx Q-C3: no readiness reason code is registered)
pub(crate) const AUDIT_FULL_NO_EXPORTER_REASON: &str = "audit share full, no exporter";

/// Whether an exporter can drain the host journal's audit share. None exists until CP-006 (SEAM-18 §3.8 R2 export,
/// DEV-3); while it is `false` a full audit share can only be relieved by an operator (XO ruling Q9 (a)).
const EXPORTER: bool = false;

/// The Q-E4 reason text of [`AuditShareStatus::FullExportPending`].
pub(crate) const AUDIT_FULL_EXPORT_PENDING_REASON: &str = "audit share full, export pending";

#[cfg(test)]
thread_local! {
    /// Test harness only: [`exporter`] answers this instead of [`EXPORTER`] when set (Q-E4's exporter-on rows).
    pub(crate) static EXPORTER_OVERRIDE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Whether an exporter exists ([`EXPORTER`]; a test may override it on its own thread).
fn exporter() -> bool {
    #[cfg(test)]
    if let Some(on) = EXPORTER_OVERRIDE.with(std::cell::Cell::get) {
        return on;
    }
    EXPORTER
}

impl AuditShareStatus {
    /// The reason text, when the status is not `Ok`.
    pub(crate) fn reason(self) -> Option<&'static str> {
        match self {
            AuditShareStatus::Ok => None,
            AuditShareStatus::FullNoExporter => Some(AUDIT_FULL_NO_EXPORTER_REASON),
            AuditShareStatus::FullExportPending => Some(AUDIT_FULL_EXPORT_PENDING_REASON),
        }
    }
}

/// What a completed compaction did (SEAM-19 0.44 §3.20 Compaction).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompactReport {
    /// The snapshot's seq S: the last committed seq it covers.
    pub(crate) snapshot_seq: u64,
    /// State frames the snapshot keeps.
    pub(crate) kept: u64,
    /// Frames the snapshot's tombstones stand for, this compaction's and earlier ones' (covered headers and markers
    /// included): the marker's key 4.
    pub(crate) dropped: u64,
    /// `0x0100` frames moved to `audit-<S>`.
    pub(crate) moved: u64,
}

/// Test-only failpoints of the compaction and open steps (SEAM-19 0.44; plan §8.11 M6, §8.16 L2): every syscall step
/// calls [`failpoint::tick`] first, so a test can stop a run before any step `k` (a crash) and enumerate every crash
/// state, or inject one named fault.
pub(crate) mod failpoint {
    use std::io;

    /// A named fault.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Fault {
        /// `ENOSPC` writing the `audit-` temp file.
        AuditWrite,
        /// `EIO` on the `audit/` directory fsync after the rename.
        AuditDirSync,
        /// The `audit-` read-back returns one frame fewer.
        AuditReadBack,
        /// `ENOSPC` writing the snapshot temp file.
        SnapshotWrite,
        /// `EIO` on the journal directory fsync after the snapshot rename.
        SnapshotDirSync,
        /// The snapshot read-back sees one flipped payload byte.
        SnapshotReadBack,
        /// `EIO` reading an `audit-` file at open.
        OpenAuditRead,
        /// An append's write reaches the segment only half way, then fails with `EIO` (a torn tail, outcome unknown).
        AppendTorn,
        /// An append's write lands whole and its `fdatasync` fails with `EIO` (a complete unacknowledged batch).
        AppendSyncFails,
        /// `EIO` on the `fdatasync` of a rebuild's cut ([`super::Store::rebuild`]).
        RebuildDataSync,
    }

    #[cfg(test)]
    thread_local! {
        static CRASH_AT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        static TICKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        static LABELS: std::cell::RefCell<Vec<&'static str>> = const { std::cell::RefCell::new(Vec::new()) };
        static FAULT: std::cell::Cell<Option<Fault>> = const { std::cell::Cell::new(None) };
    }

    /// Test harness: crash before the `k`-th step from now (1-based; 0 never), clearing the step count and labels.
    #[cfg(test)]
    pub(crate) fn arm(k: u64) {
        CRASH_AT.with(|c| c.set(k));
        TICKS.with(|t| t.set(0));
        LABELS.with(|l| l.borrow_mut().clear());
    }

    /// Test harness: inject `f` (or nothing) from now on.
    #[cfg(test)]
    pub(crate) fn inject(f: Option<Fault>) {
        FAULT.with(|x| x.set(f));
    }

    /// Test harness: the steps ticked since [`arm`], by label.
    #[cfg(test)]
    pub(crate) fn labels() -> Vec<&'static str> {
        LABELS.with(|l| l.borrow().clone())
    }

    /// Before each syscall step: a crash armed at this step stops the run here.
    #[cfg(test)]
    pub(crate) fn tick(label: &'static str) -> io::Result<()> {
        let n = TICKS.with(|t| {
            let n = t.get().saturating_add(1);
            t.set(n);
            n
        });
        LABELS.with(|l| l.borrow_mut().push(label));
        if CRASH_AT.with(std::cell::Cell::get) == n {
            return Err(io::Error::other(format!("failpoint: crash before {label}")));
        }
        Ok(())
    }

    /// Outside tests every step runs.
    #[cfg(not(test))]
    #[allow(clippy::unnecessary_wraps)]
    pub(crate) fn tick(_label: &'static str) -> io::Result<()> {
        Ok(())
    }

    /// Whether `f` is injected.
    #[cfg(test)]
    pub(crate) fn fault(f: Fault) -> bool {
        FAULT.with(std::cell::Cell::get) == Some(f)
    }

    /// Outside tests nothing is injected.
    #[cfg(not(test))]
    pub(crate) fn fault(_f: Fault) -> bool {
        false
    }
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
    /// The audit share is at a floor the batch's class may not pass (`mutation-floor` or `recovery-floor` for ordinary
    /// and `LocalOnly` batches, `recovery-floor` for an audit-only event), or the batch's audit part does not fit, or
    /// the tier-change event does not fit under the reserve's cap (the crossing stays pending); nothing was written and
    /// the store stays writable.
    AuditReserveFull,
    /// Another store holds the journal directory.
    Locked,
    /// The batch is empty or a record is not encodable, a recovery-class batch lacks its own audit record or any state
    /// record, a `LocalOnly` batch lacks any state record (SEAM-19 0.43), an audit-only event is not a J1 event scoped
    /// to this store's node, or a `tel.audit.reserve_tier_changed` event comes outside the door or does not match the
    /// pending crossing (SEAM-19 0.42); nothing was written.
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
    /// A write or sync failed after open, or a compaction step failed after its snapshot rename (until reopen).
    AfterIoError,
    /// The 0.44 open's rule 5: the directories match no open rule (SEAM-19 0.44; the reason names the first check
    /// that failed). Nothing was written.
    Layout(&'static str),
    /// `snapshot-<seq>` does not scan at `offset` (`recover::scan_snapshot`).
    Snapshot {
        /// The snapshot's seq.
        seq: u64,
        /// Byte offset of the refused frame.
        offset: usize,
    },
    /// The newest snapshot's kept frames, tombstone runs and `audit-` records do not cover 1..=S exactly.
    SnapshotCoverage,
    /// `audit-<seq>` does not scan at `offset`.
    Audit {
        /// The file's seq.
        seq: u64,
        /// Byte offset of the refused frame.
        offset: usize,
    },
    /// An orphan `audit-<seq>` above the newest snapshot holds a record that is not in the live `log-` chain: it is
    /// kept, never unlinked.
    OrphanUnproven(u64),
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
    /// The `audit/` directory of `audit-<S>` files (SEAM-19 §3.20 layout; created by the first compaction).
    audit_dir: PathBuf,
    /// The segment size at which a new batch rolls ([`SEGMENT_MAX`]; a test may lower it).
    segment_max: u64,
    /// The newest snapshot's seq S, or 0 when none exists.
    snapshot_seq: u64,
    /// The newest snapshot's tombstone runs (diagnostic; never in [`Store::frames`]).
    tombstones: Vec<Tombstone>,
    /// The open rule this store was opened under (§8.19.3): the first one classified.
    open_rule: Rule,
    /// The `audit-` files holding moved records, by seq (each at or below the newest snapshot).
    audit_files: Vec<u64>,
    /// Bumped at every change of `audit_files` ([`Store::audit_generation`]); never persisted.
    audit_generation: u64,
    /// The live `log-` segments.
    live_segments: usize,
    /// The seq of the live run's marker frame (hidden from [`Store::frames`]), if any.
    marker_seq: Option<u64>,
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
    /// The audit share's tier the journal last announced ([`announced_after`] over the committed frames); never
    /// persisted (nv-stx T2).
    announced: ReserveTier,
    /// The pending crossing last warned about, so a crossing is logged once, never per batch.
    warned_pending: Option<(ReserveTier, ReserveTier)>,
    /// Whether [`Store::audit_status`] was `FullNoExporter` when last observed (one warn on entry, one on exit).
    full_no_exporter: bool,
    /// The node's armed failpoints (S2.13; SEAM-17 §3.18.6), which the two `mgt.journal.*` points of
    /// [`Store::append_class`] consult. Compiled only with `dev-failpoints`; `None` until the agent hands the
    /// development-mode state's registry over ([`Store::set_failpoints`]).
    #[cfg(feature = "dev-failpoints")]
    failpoints: Option<std::sync::Arc<crate::mgmt::console::faults::FaultRegistry>>,
}

/// The `tel.audit.reserve_tier_changed` details of a decoded event of that kind, else `None`.
fn tier_change(ev: &DecodedAuditEvent) -> Option<&TelAuditReserveTierChanged> {
    if ev.event().kind_code != TEL_AUDIT_RESERVE_TIER_CHANGED {
        return None;
    }
    match ev.event().details.as_ref()?.details.as_ref()? {
        Details::TelAuditReserveTierChanged(t) => Some(t),
        _ => None,
    }
}

/// The one derivation of the announced tier (nv-stx T2, check-your-plan H1, Q-C4 (a)): the `to_tier` of the last frame
/// among `frames` that announces a crossing of this store's audit share, else `start`. A frame counts only if it is
/// alone in its batch (both batch flags, as the door writes it; #691 LOW-2, SEAM-19 0.43) and is a `0x0100` whose bytes
/// decode, whose stream is J1 scoped `Node(node)`, whose kind is `tel.audit.reserve_tier_changed` and whose details
/// name `reserve = HostJournalShare`; every other frame (an opaque or undecodable `0x0100` included) is ignored, which
/// errs towards "pending again" (one extra event), never a lost one. Through the store's API only the door writes that
/// kind, so the checks after the flags are unreachable from it; they are kept for bytes found on disk. It is a fold,
/// so running it over a commit's frames from the previous value gives what running it over every committed frame
/// gives: the live value equals the value after a restart. Called at open (from `Normal`) and after every commit.
fn announced_after(frames: &[Frame], node: &[u8; 16], start: ReserveTier) -> ReserveTier {
    let alone = FLAG_BATCH_START | FLAG_BATCH_END;
    frames
        .iter()
        // SEAM-18 INV-TEL-02: only an event alone in its batch counts (#691 LOW-2)
        .filter(|f| f.record_type == AUDIT_RECORD && f.flags & alone == alone)
        .fold(start, |at, f| {
            let Ok(ev) = decode(&f.payload) else {
                return at;
            };
            let Some(stream) = ev.event().stream.as_ref() else {
                return at;
            };
            let this_node = stream
                .scope
                .as_ref()
                .is_some_and(|s| s.kind == ScopeKind::Node as i32 && s.node_id == node);
            match tier_change(&ev) {
                Some(t)
                    if stream.stream_kind == StreamKind::J1 as i32
                        && this_node
                        && t.reserve == AuditReserve::HostJournalShare as i32 =>
                {
                    match ReserveTier::try_from(t.to_tier) {
                        Ok(ReserveTier::Unspecified) | Err(_) => at,
                        Ok(to) => to,
                    }
                }
                _ => at,
            }
        })
}

/// The SEAM-18 §3.9 tier name, for log context.
fn tier_name(t: ReserveTier) -> &'static str {
    match t {
        ReserveTier::Unspecified => "unspecified",
        ReserveTier::Normal => "normal",
        ReserveTier::Warn => "warn",
        ReserveTier::MutationFloor => "mutation-floor",
        ReserveTier::RecoveryFloor => "recovery-floor",
    }
}

/// Whether a reserve tier leaves the reserve above its own `mutation-floor` (MED-4, Q-C1).
fn above_mutation_floor(t: ReserveTier) -> bool {
    matches!(t, ReserveTier::Normal | ReserveTier::Warn)
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// The `audit/` directory of a journal opened by [`Store::open`]: `<dir>.audit` beside it (a harness convention, D10;
/// the agent's layout is [`Store::open_agent`]'s).
pub(crate) fn audit_dir_of(dir: &Path) -> PathBuf {
    let mut name = dir
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(".audit");
    dir.with_file_name(name)
}

fn tick(label: &'static str) -> io::Result<()> {
    failpoint::tick(label)
}

/// Phase B steps 1 and 2 (H-C order): Phase A's torn-tail truncation of the live run's last segment, then the temp
/// files of both directories, each followed by its directory fsync.
fn phase_b_prepare(dir: &Path, audit: &Path, a: &layout::Analysis) -> io::Result<()> {
    if let Some((i, at)) = a.live.truncate
        && let Some(l) = a.logs.get(a.live_from.saturating_add(i))
    {
        // SEAM-19 INV-DEP-09: the torn tail and its unfinished batch are cut, durably, before any append or action
        tick("open.truncate")?;
        let path = dir.join(log_name(l.seq));
        let f = OpenOptions::new().write(true).open(&path)?;
        f.set_len(len_u64(at))?;
        f.sync_all()?;
        if at == 0 {
            // its own JournalHeader was torn: the segment holds nothing, so it goes
            drop(f);
            fs::remove_file(&path)?;
        }
        sync_dir(dir)?;
    }
    for (d, tmps) in [(dir, &a.journal_tmps), (audit, &a.audit_tmps)] {
        if tmps.is_empty() {
            continue;
        }
        for n in tmps {
            // a temp file that was never renamed or linked into place is not part of the journal
            tick("open.tmp.unlink")?;
            fs::remove_file(d.join(n))?;
        }
        sync_dir(d)?;
    }
    Ok(())
}

/// Unlinks every snapshot older than `s`, then fsyncs the directory (never an `audit-`: C1).
fn unlink_older_snapshots(dir: &Path, s: u64) -> io::Result<()> {
    let mut any = false;
    for n in fs::read_dir(dir)? {
        let n = n?.file_name().to_string_lossy().into_owned();
        if layout::seq_of(&n, "snapshot-").is_some_and(|x| x < s) {
            tick("snapshot.unlink")?;
            fs::remove_file(dir.join(&n))?;
            any = true;
        }
    }
    if any {
        tick("snapshot.unlink.dirsync")?;
        sync_dir(dir)?;
    }
    Ok(())
}

/// Step 7: unlinks every `log-` at or below `s` (the covered segments, an older marker segment included), newest
/// first, then fsyncs the directory.
fn unlink_covered(dir: &Path, s: u64) -> io::Result<()> {
    let mut covered: Vec<u64> = Vec::new();
    for n in fs::read_dir(dir)? {
        let n = n?.file_name().to_string_lossy().into_owned();
        if let Some(x) = layout::seq_of(&n, "log-")
            && x <= s
        {
            covered.push(x);
        }
    }
    covered.sort_unstable();
    for x in covered.iter().rev() {
        // SEAM-19 INV-DEP-09: newest first, so every crash leaves a prefix-free set the marker stands above
        tick("unlink.log")?;
        fs::remove_file(dir.join(log_name(*x)))?;
    }
    tick("unlink.dirsync")?;
    sync_dir(dir)
}

/// The marker segment `log-<S+1>`: its header at S+1 and the marker at S+2, `{0x8002, 1, S, sigma}`, flags 0.
fn marker_bytes(node: &[u8; 16], s: u64, sigma: u64) -> io::Result<Vec<u8>> {
    let x = s.saturating_add(1);
    let header = Frame {
        flags: 0,
        seq: x,
        record_type: JOURNAL_HEADER,
        payload_version: 1,
        payload: header_payload(node, x),
    };
    let marker = Frame {
        flags: 0,
        seq: x.saturating_add(1),
        record_type: TOMBSTONE,
        payload_version: tombstone::PAYLOAD_VERSION,
        payload: tombstone::encode(&Tombstone {
            family: TOMBSTONE,
            first_seq: 1,
            last_seq: s,
            dropped: sigma,
        }),
    };
    let bad = |_| io::Error::other("marker frame encode");
    let mut b = header.encode().map_err(bad)?;
    b.extend(marker.encode().map_err(bad)?);
    Ok(b)
}

/// Step 6 (LOW-2): the marker segment written as one temp file, `fdatasync`ed, hard-linked to `log-<S+1>` (EEXIST is
/// the no-replace refusal), the temp unlinked and the directory fsynced. Frames 0 and 1 are never torn.
fn write_marker(dir: &Path, node: &[u8; 16], s: u64, sigma: u64) -> io::Result<u64> {
    let b = marker_bytes(node, s, sigma)?;
    let x = s.saturating_add(1);
    let tmp = dir.join(marker_tmp_name(x));
    tick("marker.tmp.write")?;
    let mut t = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
    t.write_all(&b)?;
    tick("marker.tmp.sync")?;
    t.sync_data()?;
    drop(t);
    tick("marker.link")?;
    // SEAM-19 INV-DEP-09: a link never replaces an existing log-<S+1>
    fs::hard_link(&tmp, dir.join(log_name(x)))?;
    tick("marker.tmp.unlink")?;
    fs::remove_file(&tmp)?;
    tick("marker.dirsync")?;
    sync_dir(dir)?;
    Ok(len_u64(b.len()))
}

/// The open's action for rules 1b, 2, 3 and 4 (§8.19.3), after [`phase_b_prepare`].
fn act(
    dir: &Path,
    audit: &Path,
    a: &layout::Analysis,
    rule: Rule,
    node: [u8; 16],
) -> io::Result<()> {
    let s = a.s_new.ok_or_else(|| io::Error::other("no snapshot"))?;
    let sigma_of = |x: u64| {
        a.snapshots
            .get(&x)
            .and_then(|(_, r)| r.as_ref().ok())
            .map_or(0, |sc| {
                sc.tombstones
                    .iter()
                    .fold(0u64, |t, r| t.saturating_add(r.dropped))
            })
    };
    let roll_back = |s: u64| -> io::Result<()> {
        // SEAM-18 INV-TEL-05: the two-way check proved audit-S redundant; the snapshot goes first, then audit-S
        tick("open.rollback.snapshot")?;
        fs::remove_file(dir.join(snapshot_name(s)))?;
        sync_dir(dir)?;
        tick("open.rollback.audit")?;
        fs::remove_file(audit.join(audit_name(s)))?;
        sync_dir(audit)
    };
    let last = a.last_seq().unwrap_or(0);
    match rule {
        Rule::OneB => {
            unlink_covered(dir, s)?;
            unlink_older_snapshots(dir, s)
        }
        Rule::Two => {
            write_marker(dir, &node, s, sigma_of(s))?;
            unlink_covered(dir, s)?;
            unlink_older_snapshots(dir, s)
        }
        Rule::Three => roll_back(s),
        Rule::Four => {
            let s_m = a.markers.last().map_or(0, |m| m.names);
            unlink_older_snapshots(dir, s_m)?;
            if last == s {
                write_marker(dir, &node, s, sigma_of(s))?;
                unlink_covered(dir, s)?;
                unlink_older_snapshots(dir, s)
            } else {
                roll_back(s)
            }
        }
        Rule::Zero | Rule::One | Rule::Five => Ok(()),
    }
}

/// The open's orphan pass (§8.19.3 Phase B step 4): each `audit-X` with X > T is unlinked only after every record in
/// it is proven byte-equal to a frame of the live run. Returns the first unproven file's seq (kept; nothing else is
/// unlinked after it).
fn orphan_pass(audit: &Path, a: &layout::Analysis) -> io::Result<Option<u64>> {
    let live: std::collections::BTreeMap<u64, &Frame> =
        a.live.frames.iter().map(|f| (f.seq, f)).collect();
    let mut any = false;
    for (x, f) in a.audits.range(a.t.saturating_add(1)..) {
        let proven = f
            .frames
            .as_ref()
            .is_ok_and(|v| v.iter().all(|r| live.get(&r.seq).is_some_and(|l| *l == r)));
        if !proven {
            return Ok(Some(*x));
        }
        // SEAM-18 INV-TEL-05: every record of the orphan is still in log-
        tick("open.orphan.unlink")?;
        fs::remove_file(audit.join(audit_name(*x)))?;
        any = true;
    }
    if any {
        sync_dir(audit)?;
    }
    Ok(None)
}

/// Reads one file's frames through [`read_frame`] (one reused buffer); `None` when a frame is short or invalid.
fn read_frames_streamed(path: &Path) -> io::Result<Option<Vec<Frame>>> {
    let mut r = io::BufReader::new(File::open(path)?);
    let mut buf = Vec::new();
    let mut v = Vec::new();
    loop {
        match read_frame(&mut r, &mut buf)? {
            ReadFrame::Frame(f, _) => v.push(f),
            ReadFrame::End => return Ok(Some(v)),
            ReadFrame::Short | ReadFrame::Invalid(_) => return Ok(None),
        }
    }
}

/// How compaction steps 2 and 3 failed: an I/O error (writable, L6) or an unproven orphan (read-only, H-B).
enum AuditStep {
    Io(io::Error),
    Unproven(u64),
}

impl From<io::Error> for AuditStep {
    fn from(e: io::Error) -> Self {
        AuditStep::Io(e)
    }
}

/// [`Store::audit_frames`]: the `audit-` files in seq order, read one frame at a time through [`read_frame`] (one
/// reused buffer; a file is never read whole, and a file is opened only when the iteration reaches it). A short or
/// invalid frame, or a listed file that is gone, ends the iteration with an error.
pub(crate) struct AuditFrames {
    dir: PathBuf,
    files: std::collections::VecDeque<u64>,
    cur: Option<io::BufReader<File>>,
    buf: Vec<u8>,
    done: bool,
    opened: usize,
}

impl AuditFrames {
    /// How many `audit-` files the iteration has opened so far.
    pub(crate) fn opened(&self) -> usize {
        self.opened
    }
}

/// The `audit-` files a read above a position needs, listed under the journal's lock by [`Store::audit_window`] and
/// read outside it through [`AuditWindow::frames`], with the [`Store::audit_generation`] they were listed at.
///
/// `audit-<S>` holds only records at or below S (compaction at snapshot S moves the covered `0x0100` frames), so a
/// file named at or below the position holds nothing above it and is left out. The default is the empty window of a
/// journal without `audit-` files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AuditWindow {
    dir: PathBuf,
    files: Vec<u64>,
    generation: u64,
}

impl AuditWindow {
    /// The listed files' seqs, ascending.
    pub(crate) fn files(&self) -> &[u64] {
        &self.files
    }

    /// The generation of the journal's `audit-` list this window was taken at.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// The listed files' frames in seq order, read lazily from disk.
    pub(crate) fn frames(&self) -> AuditFrames {
        AuditFrames {
            dir: self.dir.clone(),
            files: self.files.clone().into(),
            cur: None,
            buf: Vec::new(),
            done: false,
            opened: 0,
        }
    }
}

impl Iterator for AuditFrames {
    type Item = Result<Frame, PersistError>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.done {
            let Some(r) = self.cur.as_mut() else {
                let x = self.files.pop_front()?;
                self.opened = self.opened.saturating_add(1);
                match File::open(self.dir.join(audit_name(x))) {
                    Ok(f) => self.cur = Some(io::BufReader::new(f)),
                    Err(e) => {
                        self.done = true;
                        return Some(Err(PersistError::Io(e)));
                    }
                }
                continue;
            };
            match read_frame(r, &mut self.buf) {
                Ok(ReadFrame::Frame(f, _)) => return Some(Ok(f)),
                Ok(ReadFrame::End) => self.cur = None,
                Ok(ReadFrame::Short | ReadFrame::Invalid(_)) => {
                    self.done = true;
                    return Some(Err(PersistError::Io(io::Error::other(
                        "an audit- file does not scan",
                    ))));
                }
                Err(e) => {
                    self.done = true;
                    return Some(Err(PersistError::Io(e)));
                }
            }
        }
        None
    }
}

fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// A frame's bytes on disk: its 32-byte header and its payload.
fn frame_cost(payload: &[u8]) -> u64 {
    len_u64(HEADER_LEN).saturating_add(len_u64(payload.len()))
}

/// What the reserve holds when the journal and audit shares are charged `journal` and `audit` bytes: what each share
/// cannot hold. The one formula behind the reserve held before a batch, after it, and [`Store::usage`] (t3c-1).
fn spill_of(journal: u64, audit: u64, b: Budgets) -> u64 {
    journal
        .saturating_sub(b.journal)
        .saturating_add(audit.saturating_sub(b.audit))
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
    /// Test harness only: the pending-crossing warns a store emitted on this thread (one per new pending pair).
    pub(crate) static PENDING_WARNS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Test harness only: the Q9 status warns a store emitted on this thread, (entries, exits).
    pub(crate) static STATUS_WARNS: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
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
        Self::open_dirs(dir, &audit_dir_of(dir), node_id, budgets)
    }

    /// [`Store::open`] of the journal directory `dir` and the `audit/` directory `audit`, with the given shares.
    pub(crate) fn open_dirs(
        dir: &Path,
        audit: &Path,
        node_id: [u8; 16],
        budgets: Budgets,
    ) -> Result<Store, PersistError> {
        let mut store = Self::open_scan(dir, audit, node_id, budgets)?;
        store.observe();
        Ok(store)
    }

    /// The lock, the recovery scan and the recounts of [`Store::open_with_budgets`].
    fn open_scan(
        dir: &Path,
        audit: &Path,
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
        Self::open_locked(dir, audit, node_id, budgets, lock)
    }

    /// [`Self::open_scan`] once `lock` holds `journal.lock` (a fresh open, or [`Self::rebuild`]'s reopen under the lock it
    /// already holds): the recovery scan and the recounts.
    fn open_locked(
        dir: &Path,
        audit: &Path,
        node_id: [u8; 16],
        budgets: Budgets,
        lock: File,
    ) -> Result<Store, PersistError> {
        let mut store = Store {
            dir: dir.to_path_buf(),
            audit_dir: audit.to_path_buf(),
            segment_max: SEGMENT_MAX,
            snapshot_seq: 0,
            tombstones: Vec::new(),
            open_rule: Rule::Zero,
            audit_files: Vec::new(),
            audit_generation: 0,
            live_segments: 0,
            marker_seq: None,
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
            announced: ReserveTier::Normal,
            warned_pending: None,
            full_no_exporter: false,
            #[cfg(feature = "dev-failpoints")]
            failpoints: None,
        };
        // SEAM-19 INV-DEP-09: Phase A classifies read-only; Phase B acts only for rules 0-4, each step crash-safe, and
        // re-classifies after an action until the directories are in rule 0 or 1 (plan §8.19.3)
        let mut first = true;
        for _ in 0..4 {
            let a = layout::analyse(dir, audit).map_err(PersistError::Io)?;
            let rule = a.rule();
            if first {
                store.open_rule = rule;
                first = false;
            }
            match rule {
                Rule::Five => {
                    store.refuse_open(&a, a.damage());
                    return Ok(store);
                }
                Rule::Zero if a.live.state != State::Writable => {
                    // the 0.43 open of a damaged chain: read-only, nothing written
                    store.refuse_open(&a, a.damage());
                    return Ok(store);
                }
                Rule::Zero | Rule::One => {
                    phase_b_prepare(dir, audit, &a).map_err(PersistError::Io)?;
                    if let Some(s) = a.s_new {
                        unlink_older_snapshots(dir, s).map_err(PersistError::Io)?;
                    }
                    if let Some(x) = orphan_pass(audit, &a).map_err(PersistError::Io)? {
                        tracing::warn!(
                            f.audit_seq = x,
                            "host journal: an orphan audit- file is unproven; read-only"
                        );
                        store.refuse_open(&a, layout::Damage::Layout("orphan"));
                        store.read_only = Some(ReadOnlyReason::OrphanUnproven(x));
                        return Ok(store);
                    }
                    store.load(dir, audit, &a)?;
                    return Ok(store);
                }
                Rule::OneB | Rule::Two | Rule::Three | Rule::Four => {
                    tracing::warn!(f.rule = ?rule, "host journal: finishing an interrupted compaction at open");
                    phase_b_prepare(dir, audit, &a).map_err(PersistError::Io)?;
                    act(dir, audit, &a, rule, node_id).map_err(PersistError::Io)?;
                }
            }
        }
        store.read_only = Some(ReadOnlyReason::Layout("open recovery did not converge"));
        Ok(store)
    }

    /// Rule 5 (or a damaged 0.43 chain): read-only, the live run's frames kept for diagnosis, nothing written.
    fn refuse_open(&mut self, a: &layout::Analysis, why: layout::Damage) {
        tracing::warn!(f.reason = ?why, "host journal opens read-only");
        self.read_only = Some(match why {
            layout::Damage::BadName(n) => ReadOnlyReason::BadSegmentName(n),
            layout::Damage::Scan(r) => ReadOnlyReason::Scan(r),
            layout::Damage::Snapshot { seq, offset } => ReadOnlyReason::Snapshot { seq, offset },
            layout::Damage::Audit { seq, offset } => ReadOnlyReason::Audit { seq, offset },
            layout::Damage::Coverage => ReadOnlyReason::SnapshotCoverage,
            layout::Damage::Layout(w) => ReadOnlyReason::Layout(w),
        });
        self.frames = a.live.frames.clone();
        // SEAM-19 INV-DEP-09: the shares are recounted from the disk, so a reopen never forgets a full audit share
        self.audit_used = audit_bytes(&self.frames);
        let logs = a
            .logs
            .iter()
            .fold(0u64, |s, l| s.saturating_add(len_u64(l.bytes.len())));
        self.journal_used = logs.saturating_sub(self.audit_used);
        self.announced = announced_after(&self.frames, &self.node_id, ReserveTier::Normal);
    }

    /// Loads a rule-0 or rule-1 journal after Phase B: the newest snapshot's kept frames and the live run (the marker
    /// hidden), the shares recounted from the files, the announced tier derived over `audit-` and then the frames.
    fn load(&mut self, dir: &Path, audit: &Path, a: &layout::Analysis) -> Result<(), PersistError> {
        let len = |p: PathBuf| fs::metadata(p).map(|m| m.len()).map_err(PersistError::Io);
        let mut frames = Vec::new();
        let mut snapshot_len = 0u64;
        if let Some(s) = a.s_new
            && let Some((l, Ok(scan))) = a.snapshots.get(&s)
        {
            frames.extend(scan.kept.iter().cloned());
            self.tombstones = scan.tombstones.clone();
            self.snapshot_seq = s;
            snapshot_len = *l;
        }
        let live: Vec<Frame> = a.live.frames.clone();
        self.marker_seq = live
            .iter()
            .find(|f| f.record_type == TOMBSTONE)
            .map(|f| f.seq);
        let live_audit = audit_bytes(&live);
        frames.extend(live.into_iter().filter(|f| f.record_type != TOMBSTONE));
        self.frames = frames;
        self.audit_files = a.audits.range(..=a.t).map(|(x, _)| *x).collect();
        self.audit_generation = self.audit_generation.wrapping_add(1);
        let audit_files = a
            .audits
            .range(..=a.t)
            .fold(0u64, |s, (_, f)| s.saturating_add(f.len));
        let mut logs_len = 0u64;
        let mut names = Vec::new();
        for l in a.logs.iter().skip(a.live_from) {
            let p = dir.join(log_name(l.seq));
            if p.exists() {
                logs_len = logs_len.saturating_add(len(p)?);
                names.push(l.seq);
            }
        }
        self.live_segments = names.len();
        // SEAM-19 INV-DEP-09: the shares are recounted from the disk, so a reopen never forgets a full audit share
        self.audit_used = live_audit.saturating_add(audit_files);
        self.journal_used = logs_len
            .saturating_sub(live_audit)
            .saturating_add(snapshot_len);
        // SEAM-18 INV-TEL-02: the announced tier is re-derived from the moved and the live frames, never persisted
        // (nv-stx T2; plan D8), so a crossing that was refused or never announced before a restart is pending again
        let mut announced = ReserveTier::Normal;
        for x in &self.audit_files {
            if let Some(f) = a.audits.get(x).and_then(|f| f.frames.as_ref().ok()) {
                announced = announced_after(f, &self.node_id, announced);
            }
        }
        self.announced = announced_after(&self.frames, &self.node_id, announced);
        self.next_seq = a.live.frames.last().map_or(1, |f| f.seq.saturating_add(1));
        let _ = audit;
        match names.last() {
            Some(last) => {
                let path = dir.join(log_name(*last));
                let file = OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .map_err(PersistError::Io)?;
                let seg_len = len(path)?;
                let header_only =
                    a.live.frames.last().is_some_and(|f| {
                        f.record_type == JOURNAL_HEADER || f.record_type == TOMBSTONE
                    });
                self.segment = Some(Segment {
                    file,
                    len: seg_len,
                    has_batches: !header_only,
                });
            }
            None => self.new_segment()?,
        }
        Ok(())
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
        self.live_segments = self.live_segments.saturating_add(1);
        Ok(())
    }

    /// Appends one ordinary mutation ([`Mutation`]) as one batch and returns its last `seq`, only after `fdatasync`
    /// succeeded.
    pub(crate) fn append_batch(
        &mut self,
        records: &[(u16, u16, Vec<u8>)],
    ) -> Result<u64, PersistError> {
        // S4c-2d owes: an Ordinary batch's 0x0100 gets append_audit_event's J1 and Node(self) checks (Q12, Q16)
        self.append::<Mutation>(records)
    }

    /// Appends one operation of kind `O` as one batch, with `O`'s [`BatchClass`], and returns its last `seq`, only
    /// after `fdatasync` succeeded. Refusals come before any byte is written, in this order: read-only, invalid, the
    /// audit share's tier, then the bytes.
    pub(crate) fn append<O: Operation>(
        &mut self,
        records: &[(u16, u16, Vec<u8>)],
    ) -> Result<u64, PersistError> {
        self.append_class(O::CLASS, records)
    }

    /// Appends one SEAM-18 audit event not tied to a state mutation as a one-frame batch (`batch_start | batch_end`,
    /// bit1) in the current `log-` segment, and returns that frame's `seq` only after `fdatasync` succeeded; the
    /// caller's `AuditRef` is `Journal { node, seq }` with it (SEAM-18 §3.7 J1; SEAM-19 §3.20, 0.41 interim, which
    /// t3c's compaction closes by moving the frame to `audit-` with its seq). The payload is the event's exact bytes,
    /// never a re-encoding. Refusals come before any byte is written, in this order: read-only; invalid (not a J1
    /// event, not scoped to `Node(<this store's node_id>)`, or the store has no node yet); the tier (`AuditReserveFull`
    /// at `recovery-floor` only); then the bytes (the audit share only, never the reserve: `AuditReserveFull`; the
    /// roll's header in the journal share: `Budget`).
    ///
    /// The tier-change door (SEAM-19 0.42): a `tel.audit.reserve_tier_changed` event is admitted, as
    /// [`BatchClass::TierChange`], only while a crossing is pending ([`Store::pending_crossing`]), its details'
    /// `from_tier`/`to_tier` equal the pending pair and its `reserve` is `HostJournalShare`; otherwise it is `Invalid`
    /// with nothing written, nothing pending included (Q-C4 (a)). It passes every tier and may use the reserve under
    /// the cap (MED-4, #691 MED-1: refused with `AuditReserveFull`, the crossing still pending, when it takes reserve
    /// bytes and would leave the reserve at its own `mutation-floor` or worse). Its commit re-derives the announced
    /// tier, which clears the crossing.
    pub(crate) fn append_audit_event(
        &mut self,
        ev: &DecodedAuditEvent,
    ) -> Result<u64, PersistError> {
        if self.read_only.is_some() {
            return Err(PersistError::ReadOnly);
        }
        // LOW-T3B-1: a decoded event always has a stream (the codec refuses one without); kept as defence
        let Some(stream) = ev.event().stream.as_ref() else {
            return Err(PersistError::Invalid);
        };
        // SEAM-18 INV-TEL-01: the J1 writer records only J1 events; the codec does not cross-check the stream
        // (OD-TEL-23 gap 4), so another path's event is refused here, not written under a Journal ref
        if stream.stream_kind != StreamKind::J1 as i32 {
            return Err(PersistError::Invalid);
        }
        // SEAM-18 INV-TEL-01: the store mints `Journal { node: self, seq }`, so the event's stream scope must be this
        // node (nv-stx ruling Q16 (a)). Whether the store has a node at all is the typed decode's call
        // (`NodeId::from_bytes` refuses all-zero, SEAM-02 §3.2; a validating decode, never a mint), and SEAM-18
        // defines no pre-claim J1 scope, so an unclaimed store refuses every audit-only event. The codec already
        // refuses an all-zero Node scope, so for a decoded event this check is defence in depth, not the first guard
        let this_node = match stream.scope.as_ref() {
            Some(s) => s.kind == ScopeKind::Node as i32 && s.node_id == self.node_id,
            None => false,
        };
        if NodeId::from_bytes(self.node_id).is_err() || !this_node {
            return Err(PersistError::Invalid);
        }
        // SEAM-18 INV-TEL-02: the tier-change door (SEAM-19 0.42; nv-stx ruling (b), T1, Q-C4 (a)). The class is the
        // store's, chosen from the decoded event; the event is the D4 writer's, and the store mints nothing
        let class = if ev.event().kind_code == TEL_AUDIT_RESERVE_TIER_CHANGED {
            // LOW-T3C-1 as ruled: a details decode failure (defence: the codec already refuses it), no crossing
            // pending, other tiers than the pending pair, or another reserve never claims the crossing
            let Some(t) = tier_change(ev) else {
                return Err(PersistError::Invalid);
            };
            let Some((from, to)) = self.pending_crossing() else {
                return Err(PersistError::Invalid);
            };
            if t.from_tier != from as i32
                || t.to_tier != to as i32
                || t.reserve != AuditReserve::HostJournalShare as i32
            {
                return Err(PersistError::Invalid);
            }
            BatchClass::TierChange
        } else {
            BatchClass::AuditOnly
        };
        let version = u16::try_from(SCHEMA_VERSION).map_err(|_| PersistError::Invalid)?;
        // SEAM-19 INV-DEP-09: the exact SEAM-18 bytes as one frame in `log-` (SEAM-19 0.41 interim, t3c closes), never
        // a re-encoding of `ev.event()` (§3.20 0x0100 row)
        self.append_class(class, &[(AUDIT_RECORD, version, ev.bytes().to_vec())])
    }

    /// The one append path: `class` comes from an [`Operation`] type or from [`Store::append_audit_event`], never
    /// from a caller. After the commit the announced tier is re-derived over the committed frames.
    fn append_class(
        &mut self,
        class: BatchClass,
        records: &[(u16, u16, Vec<u8>)],
    ) -> Result<u64, PersistError> {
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
        // SEAM-18 INV-TEL-02: a tier-changed event enters the journal only through the door (nv-stx Q-C4 (a), SEAM-19
        // 0.42): in any other batch a `0x0100` that decodes as that kind is refused before any write, so no frame the
        // door never judged can move the announced tier at the next open. Opaque `0x0100` bytes pass as before
        if class != BatchClass::TierChange
            && records.iter().any(|(t, _, p)| {
                *t == AUDIT_RECORD
                    && decode(p)
                        .is_ok_and(|ev| ev.event().kind_code == TEL_AUDIT_RESERVE_TIER_CHANGED)
            })
        {
            return Err(PersistError::Invalid);
        }
        // the door's batch is exactly its one event (defence: `append_audit_event` builds it)
        if class == BatchClass::TierChange && !matches!(records, [(t, _, _)] if *t == AUDIT_RECORD)
        {
            return Err(PersistError::Invalid);
        }
        // SEAM-18 INV-TEL-02: a recovery batch is admitted past the floors only with its own audit record and state
        // (nv-stx's A4 (b) ruling, widened for t3b): an audit-only write goes through `append_audit_event` alone
        if class == BatchClass::Recovery
            && !(records.iter().any(|r| r.0 == AUDIT_RECORD)
                && records.iter().any(|r| r.0 != AUDIT_RECORD))
        {
            return Err(PersistError::Invalid);
        }
        // SEAM-18 INV-TEL-02: a LocalOnly batch carries at least one state record (nv-stx's t3c-1 §7.8 ruling, SEAM-19
        // 0.43): audit-only bytes follow the audit class's own tier rules, so LocalOnly is no side door for audit
        // SEAM-19 INV-DEP-09: the §3.20 budgets row admits a LocalOnly batch only with a state record (t3c-1 §7.8)
        if class == BatchClass::LocalOnly && records.iter().all(|r| r.0 == AUDIT_RECORD) {
            return Err(PersistError::Invalid);
        }
        // SEAM-18 INV-TEL-02: "Tier first" (§3.7 J1): the audit share's tier before any side effect, the roll included
        // SEAM-19 INV-DEP-09: at the floors only recovery batches are admitted; every other mutation is audited, so a
        // batch cannot pass by carrying no audit record. An audit-only event passes `mutation-floor` (an A2 read-begin
        // record's treatment, SEAM-18 §3.9) and is refused at `recovery-floor` (nv-stx ruling Q10 (a), SEAM-19 0.41)
        let refused = match class {
            BatchClass::Ordinary | BatchClass::LocalOnly => matches!(
                self.audit_tier(),
                ReserveTier::MutationFloor | ReserveTier::RecoveryFloor
            ),
            BatchClass::AuditOnly => self.audit_tier() == ReserveTier::RecoveryFloor,
            // the tier-change event is "written from the recovery floor" (SEAM-18 §3.9; SEAM-19 0.42): every tier
            BatchClass::Recovery | BatchClass::TierChange => false,
        };
        if refused {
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
            .is_none_or(|s| s.has_batches && s.len.saturating_add(size) > self.segment_max);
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
        let written = if failpoint::fault(failpoint::Fault::AppendTorn) {
            // test harness only: half the batch reaches the file, then the write fails
            let half = bytes
                .get(..bytes.len().checked_div(2).unwrap_or(0))
                .unwrap_or_default();
            seg.file
                .write_all(half)
                .and_then(|()| Err(io::Error::other("failpoint: EIO after a partial write")))
        } else if failpoint::fault(failpoint::Fault::AppendSyncFails) {
            // test harness only: the whole batch reaches the file and its fdatasync fails
            seg.file
                .write_all(&bytes)
                .and_then(|()| Err(io::Error::other("failpoint: EIO on the batch's fdatasync")))
        } else {
            seg.file.write_all(&bytes).and_then(|()| {
                // Per SEAM-17 §3.18.6 (S2.13): `mgt.journal.after_append_before_fsync`, compiled only with
                // `dev-failpoints`; an injected error is a failed fdatasync (the batch's outcome unknown, read-only)
                #[cfg(feature = "dev-failpoints")]
                crate::mgmt::console::faults::journal_point(
                    self.failpoints.as_deref(),
                    crate::mgmt::console::faults::MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC,
                )?;
                seg.file.sync_data()
            })
        };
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
        // SEAM-18 INV-TEL-02: the same derivation as at open, continued over this commit's frames (nv-stx T2, H1), so
        // the live announced tier always equals the one a restart derives; the door's commit clears its crossing
        self.announced = announced_after(&frames, &self.node_id, self.announced);
        self.frames.extend(frames);
        self.observe();
        // Per SEAM-17 §3.18.6 (S2.13): `mgt.journal.after_persist_before_reply`, compiled only with `dev-failpoints`. The
        // batch is durable and committed here; an injected error is the lost reply of a durable write: `Io`, outcome
        // unknown, and the store read-only from here on, as every `Io` leaves it (the caller reconciles by identity)
        #[cfg(feature = "dev-failpoints")]
        if let Err(e) = crate::mgmt::console::faults::journal_point(
            self.failpoints.as_deref(),
            crate::mgmt::console::faults::MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY,
        ) {
            self.read_only = Some(ReadOnlyReason::AfterIoError);
            return Err(PersistError::Io(e));
        }
        Ok(last)
    }

    /// Hands the development-mode state's armed-failpoint registry to the two `mgt.journal.*` points (S2.13; only in a
    /// `dev-failpoints` build, where the agent calls it once at start).
    #[cfg(feature = "dev-failpoints")]
    pub(crate) fn set_failpoints(
        &mut self,
        registry: std::sync::Arc<crate::mgmt::console::faults::FaultRegistry>,
    ) {
        self.failpoints = Some(registry);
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
        // the door's refusals are all `AuditReserveFull`: its one record is audit (SEAM-19 0.42)
        let refuse = |audit_over: bool| {
            if audit_over || class == BatchClass::TierChange {
                PersistError::AuditReserveFull
            } else {
                PersistError::Budget
            }
        };
        let audit_over = has_audit && audit > b.audit;
        // what the reserve holds after the batch, and before it
        let spill = spill_of(journal, audit, b);
        let held = spill_of(self.journal_used, self.audit_used, b);
        match class {
            // an audit-only event never spills into the reserve (nv-stx ruling Q10 (a)): the shares only, like a
            // mutation
            BatchClass::Ordinary | BatchClass::AuditOnly => {
                if audit_over || journal > b.journal {
                    return Err(refuse(audit_over));
                }
            }
            // SEAM-19 INV-DEP-09: MED-4 (nv-stx ruling on #680), Q-C1 (SEAM-19 0.42) and #691 MED-1 (SEAM-19 0.43): a
            // LocalOnly batch or the tier-change event that takes reserve bytes is refused if the reserve's own tier
            // (SEAM-18 §3.9) after it would be mutation-floor or worse, so at least 10 % of the reserve is always left
            // for recovery batches; one that takes none passes the cap (the roll's header counts as taken)
            BatchClass::LocalOnly | BatchClass::TierChange => {
                if spill > held
                    && (spill > b.reserve || !above_mutation_floor(tier_of(spill, b.reserve)))
                {
                    return Err(refuse(audit_over));
                }
            }
            // recovery keeps the whole reserve
            BatchClass::Recovery => {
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

    /// The node this journal belongs to (all-zero before the node has an identity).
    pub(crate) fn node_id(&self) -> [u8; 16] {
        self.node_id
    }

    /// The SEAM-18 §3.9 tier of the audit share.
    pub(crate) fn audit_tier(&self) -> ReserveTier {
        tier_of(self.audit_used, self.budgets.audit)
    }

    /// The crossing of the audit share's tier that the journal has not announced yet, as `(from, to)`: the tier last
    /// announced and the current one, when they differ (nv-stx ruling (b), T2). Several crossings collapse into one
    /// pair (Q-C2), and a crossing back to the announced tier leaves nothing pending.
    pub(crate) fn pending_crossing(&self) -> Option<(ReserveTier, ReserveTier)> {
        let now = self.audit_tier();
        (self.announced != now).then_some((self.announced, now))
    }

    /// The Q9 status of the audit share (XO ruling Q9 (a)): `FullNoExporter` at `mutation-floor` or worse while no
    /// exporter exists (always, until CP-006), `FullExportPending` there when one exists (Q-E4: never `Ok` at a floor;
    /// compaction moves audit bytes but frees none). Queryable here; its readiness surface is owed (SEAM-19 with
    /// SEAM-11, OD-TOP-25).
    pub(crate) fn audit_status(&self) -> AuditShareStatus {
        let floor = matches!(
            self.audit_tier(),
            ReserveTier::MutationFloor | ReserveTier::RecoveryFloor
        );
        // SEAM-18 INV-TEL-02: a full audit share is reported at every floor, whether or not an exporter exists (Q-E4)
        match (floor, exporter()) {
            (false, _) => AuditShareStatus::Ok,
            (true, false) => AuditShareStatus::FullNoExporter,
            (true, true) => AuditShareStatus::FullExportPending,
        }
    }

    /// Opens the agent's journal under `state_root`: `state_root/journal` and `state_root/audit` (SEAM-19 §3.20
    /// layout).
    pub(crate) fn open_agent(state_root: &Path, node_id: [u8; 16]) -> Result<Store, PersistError> {
        Self::open_dirs(
            &state_root.join("journal"),
            &state_root.join("audit"),
            node_id,
            BUDGETS,
        )
    }

    /// Whether a compaction would cover a closed segment (at least two live `log-` segments). The caller is the
    /// journal's owner, after an acknowledged commit and once after open, never inside an append (INV-ERR-13); that
    /// caller is owed to the journal wiring (WP-D0-05 S4c-2d).
    pub(crate) fn compaction_due(&self) -> bool {
        self.read_only.is_none() && self.live_segments >= 2
    }

    /// Compacts the journal (SEAM-19 0.44 §3.20 Compaction): folds under `owners`, moves the covered `0x0100` frames to
    /// `audit-<S>`, writes `snapshot-<S>` and the marker segment `log-<S+1>`, and unlinks the covered `log-` segments.
    /// `Ok(None)`: nothing to compact, nothing written.
    ///
    /// # Errors
    /// [`PersistError::ReadOnly`]; [`PersistError::Invalid`] for an owner or fold refusal (nothing written, writable);
    /// [`PersistError::Budget`] when the transient does not fit the total (nothing written, writable);
    /// [`PersistError::Io`]: before the snapshot rename the store stays writable (L6), after it it is read-only until
    /// reopen.
    pub(crate) fn compact(
        &mut self,
        owners: &[&dyn FoldOwner],
    ) -> Result<Option<CompactReport>, PersistError> {
        if self.read_only.is_some() {
            return Err(PersistError::ReadOnly);
        }
        let s_prev = self.snapshot_seq;
        let (old, live): (Vec<&Frame>, Vec<&Frame>) =
            self.frames.iter().partition(|f| f.seq <= s_prev);
        // N6: nothing but headers (and the hidden marker) in the live run writes nothing
        if live.iter().all(|f| f.record_type == JOURNAL_HEADER) {
            return Ok(None);
        }
        let s = self.next_seq.saturating_sub(1);
        // step 1: the fold, the owners' checks and the store's post-condition, in memory
        let base: Vec<Frame> = old
            .iter()
            .chain(live.iter())
            .filter(|f| f.record_type != JOURNAL_HEADER && f.record_type != AUDIT_RECORD)
            .map(|f| (*f).clone())
            .collect();
        let plan = fold::plan(&base, owners).map_err(|r| {
            tracing::warn!(
                f.record_type = r.record_type,
                f.reason = r.why,
                "host journal compaction refused by the fold; nothing written"
            );
            PersistError::Invalid
        })?;
        let mut runs: std::collections::BTreeMap<u16, Tombstone> =
            self.tombstones.iter().map(|t| (t.family, *t)).collect();
        let mut add = |family: u16, seq: u64| {
            let r = runs.entry(family).or_insert(Tombstone {
                family,
                first_seq: seq,
                last_seq: seq,
                dropped: 0,
            });
            r.first_seq = r.first_seq.min(seq);
            r.last_seq = r.last_seq.max(seq);
            r.dropped = r.dropped.saturating_add(1);
        };
        for (seq, ty) in &plan.dropped {
            add(*ty, *seq);
        }
        // the covered headers and the covered marker count in the 0x8001 run (§8.16 M2)
        for f in live.iter().filter(|f| f.record_type == JOURNAL_HEADER) {
            add(JOURNAL_HEADER, f.seq);
        }
        if let Some(m) = self.marker_seq {
            add(JOURNAL_HEADER, m);
        }
        let sigma = runs.values().fold(0u64, |a, r| a.saturating_add(r.dropped));
        // F4: every kept frame as read, flags rewritten to bit0; the runs are the only frames compaction writes
        let kept: Vec<Frame> = base
            .iter()
            .filter(|f| !plan.dropped.contains(&(f.seq, f.record_type)))
            .map(|f| Frame {
                flags: FLAG_SNAPSHOT,
                ..f.clone()
            })
            .collect();
        let mut body: Vec<Frame> = kept.clone();
        for r in runs.values() {
            body.push(Frame {
                flags: FLAG_SNAPSHOT | FLAG_TOMBSTONE,
                seq: r.last_seq,
                record_type: TOMBSTONE,
                payload_version: tombstone::PAYLOAD_VERSION,
                payload: tombstone::encode(r),
            });
        }
        body.sort_by_key(|f| f.seq);
        let mut snap_bytes = Frame {
            flags: FLAG_SNAPSHOT,
            seq: s,
            record_type: JOURNAL_HEADER,
            payload_version: 1,
            payload: header_payload(&self.node_id, s),
        }
        .encode()
        .map_err(|_| PersistError::Invalid)?;
        for f in &body {
            snap_bytes.extend(f.encode().map_err(|_| PersistError::Invalid)?);
        }
        // SEAM-18 INV-TEL-05: the covered audit records, exact bytes and flags, in seq order
        let moved: Vec<Frame> = live
            .iter()
            .filter(|f| f.record_type == AUDIT_RECORD)
            .map(|f| (*f).clone())
            .collect();
        let mut audit_bytes_new = Vec::new();
        for f in &moved {
            audit_bytes_new.extend(f.encode().map_err(|_| PersistError::Invalid)?);
        }
        let marker = marker_bytes(&self.node_id, s, sigma).map_err(PersistError::Io)?;
        // Q-D1 (a), MED-3: the transient (new audit-, new snapshot, marker segment) fits the total, reserve included
        let transient = len_u64(snap_bytes.len())
            .saturating_add(len_u64(audit_bytes_new.len()))
            .saturating_add(len_u64(marker.len()));
        if self
            .journal_used
            .saturating_add(self.audit_used)
            .saturating_add(transient)
            > self.budgets.total()
        {
            tracing::warn!(
                f.transient = transient,
                "host journal compaction refused: the transient does not fit the total"
            );
            return Err(PersistError::Budget);
        }
        let report = CompactReport {
            snapshot_seq: s,
            kept: len_u64(kept.len()),
            dropped: sigma,
            moved: len_u64(moved.len()),
        };
        let live_frames: Vec<Frame> = live.iter().map(|f| (*f).clone()).collect();
        // step 0 (LOW-1): the in-memory close; next_seq is unchanged and no file is created
        self.segment = None;
        // steps 2 and 3: an L6 failure leaves the store writable
        match self.write_audit(s_prev, s, &audit_bytes_new, &moved, &live_frames) {
            Ok(()) => {}
            Err(AuditStep::Unproven(x)) => {
                tracing::warn!(
                    f.audit_seq = x,
                    "host journal: an orphan audit- file is unproven; read-only"
                );
                self.read_only = Some(ReadOnlyReason::AfterIoError);
                return Err(PersistError::ReadOnly);
            }
            Err(AuditStep::Io(e)) => {
                tracing::warn!(f.error = %e, "host journal compaction failed before the snapshot; writable");
                return Err(PersistError::Io(e));
            }
        }
        // steps 4-8: after the snapshot rename every failure is read-only until reopen
        let marker_len = match self.write_snapshot(s, &snap_bytes, &kept, sigma, &marker) {
            Ok(n) => n,
            Err((renamed, e)) => {
                tracing::warn!(f.error = %e, f.renamed = renamed, "host journal compaction failed");
                if renamed {
                    self.read_only = Some(ReadOnlyReason::AfterIoError);
                }
                return Err(PersistError::Io(e));
            }
        };
        let x = s.saturating_add(1);
        let file = OpenOptions::new()
            .append(true)
            .open(self.dir.join(log_name(x)))
            .map_err(|e| {
                self.read_only = Some(ReadOnlyReason::AfterIoError);
                PersistError::Io(e)
            })?;
        let mut frames = kept;
        frames.push(Frame {
            flags: 0,
            seq: x,
            record_type: JOURNAL_HEADER,
            payload_version: 1,
            payload: header_payload(&self.node_id, x),
        });
        self.frames = frames;
        self.tombstones = runs.into_values().collect();
        self.tombstones.sort_by_key(|t| t.last_seq);
        self.snapshot_seq = s;
        self.marker_seq = Some(x.saturating_add(1));
        self.audit_files.push(s);
        self.audit_generation = self.audit_generation.wrapping_add(1);
        self.live_segments = 1;
        // the audit share is unchanged (a moved frame costs the same); the journal share is the snapshot and the
        // marker segment
        self.journal_used = len_u64(snap_bytes.len()).saturating_add(marker_len);
        self.next_seq = x.saturating_add(2);
        self.segment = Some(Segment {
            file,
            len: marker_len,
            has_batches: false,
        });
        self.observe();
        Ok(Some(report))
    }

    /// Steps 2 and 3: the in-session orphan pass (H-B), `audit-<S>` written fresh (temp file, `fdatasync`, rename,
    /// `audit/` fsync) and read back two-way (M6). Nothing here unlinks a renamed `audit-<S>` (C1).
    fn write_audit(
        &self,
        s_prev: u64,
        s: u64,
        bytes: &[u8],
        moved: &[Frame],
        live: &[Frame],
    ) -> Result<(), AuditStep> {
        let dir = &self.audit_dir;
        if !dir.exists() {
            tick("audit.mkdir")?;
            fs::create_dir_all(dir)?;
            if let Some(parent) = dir.parent() {
                sync_dir(parent)?;
            }
        }
        // H-B: every audit-X above the newest snapshot is an orphan of an earlier failed attempt in this session
        let by_seq: std::collections::BTreeMap<u64, &Frame> =
            live.iter().map(|f| (f.seq, f)).collect();
        let mut removed = false;
        for n in fs::read_dir(dir)? {
            let n = n?.file_name().to_string_lossy().into_owned();
            let Some(x) = layout::seq_of(&n, "audit-") else {
                continue;
            };
            if x <= s_prev {
                continue;
            }
            let proven = read_frames_streamed(&dir.join(&n))?.is_some_and(|v| {
                v.iter()
                    .all(|r| by_seq.get(&r.seq).is_some_and(|l| *l == r))
            });
            if !proven {
                return Err(AuditStep::Unproven(x));
            }
            // SEAM-18 INV-TEL-05: every record of the orphan is still in log-
            tick("orphan.unlink")?;
            fs::remove_file(dir.join(&n))?;
            removed = true;
        }
        if removed {
            tick("orphan.dirsync")?;
            sync_dir(dir)?;
        }
        let tmp = dir.join(format!("{}.tmp", audit_name(s)));
        let path = dir.join(audit_name(s));
        let written = (|| -> io::Result<()> {
            tick("audit.tmp.write")?;
            if failpoint::fault(failpoint::Fault::AuditWrite) {
                return Err(io::Error::from_raw_os_error(28));
            }
            // A temp file left by a failed rename in this session is only ever ours, and no AuditRef or coverage
            // depends on it: remove it, or a retry at the same S fails `create_new` with EEXIST until the next open.
            // Part of this step (no tick of its own): a crash after it leaves no temp file, a state the open's tmp
            // cleanup already covers, so the recorded crash states (REAL_043) stay the same.
            if let Err(e) = fs::remove_file(&tmp)
                && e.kind() != io::ErrorKind::NotFound
            {
                return Err(e);
            }
            let mut t = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
            t.write_all(bytes)?;
            tick("audit.tmp.sync")?;
            t.sync_data()
        })();
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(AuditStep::Io(e));
        }
        tick("audit.rename")?;
        fs::rename(&tmp, &path)?;
        tick("audit.dirsync")?;
        if failpoint::fault(failpoint::Fault::AuditDirSync) {
            return Err(AuditStep::Io(io::Error::from_raw_os_error(5)));
        }
        sync_dir(dir)?;
        // step 3, M6: the read-back equals the moved records both ways, before anything is unlinked
        tick("audit.readback")?;
        let mut back = read_frames_streamed(&path)?.unwrap_or_default();
        if failpoint::fault(failpoint::Fault::AuditReadBack) {
            back.pop();
        }
        if back != moved {
            return Err(AuditStep::Io(io::Error::other("audit- read-back differs")));
        }
        Ok(())
    }

    /// Steps 4-8: `snapshot-<S>` (temp, `fdatasync`, rename, fsync), its read-back, the marker segment, the covered
    /// `log-` unlinks and the older snapshots. Returns the marker segment's length; an error says whether the
    /// snapshot was renamed.
    fn write_snapshot(
        &self,
        s: u64,
        bytes: &[u8],
        kept: &[Frame],
        sigma: u64,
        marker: &[u8],
    ) -> Result<u64, (bool, io::Error)> {
        let dir = &self.dir;
        let tmp = dir.join(format!("{}.tmp", snapshot_name(s)));
        let path = dir.join(snapshot_name(s));
        let before = (|| -> io::Result<()> {
            tick("snapshot.tmp.write")?;
            if failpoint::fault(failpoint::Fault::SnapshotWrite) {
                return Err(io::Error::from_raw_os_error(28));
            }
            let mut t = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
            t.write_all(bytes)?;
            tick("snapshot.tmp.sync")?;
            t.sync_data()?;
            drop(t);
            tick("snapshot.rename")?;
            fs::rename(&tmp, &path)
        })();
        if let Err(e) = before {
            let _ = fs::remove_file(&tmp);
            return Err((false, e));
        }
        let after = (|| -> io::Result<u64> {
            tick("snapshot.dirsync")?;
            if failpoint::fault(failpoint::Fault::SnapshotDirSync) {
                return Err(io::Error::from_raw_os_error(5));
            }
            sync_dir(dir)?;
            // step 5 (LOW-7): the snapshot as read from disk
            tick("snapshot.readback")?;
            let mut back = fs::read(&path)?;
            if failpoint::fault(failpoint::Fault::SnapshotReadBack)
                && let Some(b) = back.last_mut()
            {
                *b ^= 0x01;
            }
            let scan = recover::scan_snapshot(&back, s)
                .map_err(|e| io::Error::other(format!("snapshot read-back: {e:?}")))?;
            let same = scan.kept.len() == kept.len()
                && scan.kept.iter().zip(kept).all(|(a, b)| a == b)
                && scan
                    .tombstones
                    .iter()
                    .fold(0u64, |t, r| t.saturating_add(r.dropped))
                    == sigma;
            if !same {
                return Err(io::Error::other("snapshot read-back differs"));
            }
            // step 6
            let marker_len = write_marker(dir, &self.node_id, s, sigma)?;
            if len_u64(marker.len()) != marker_len {
                return Err(io::Error::other("marker length"));
            }
            // steps 7 and 8
            unlink_covered(dir, s)?;
            unlink_older_snapshots(dir, s)?;
            Ok(marker_len)
        })();
        after.map_err(|e| (true, e))
    }

    /// The `0x0100` frames moved to `audit-` files, re-read from disk in seq order, one frame at a time.
    pub(crate) fn audit_frames(&self) -> impl Iterator<Item = Result<Frame, PersistError>> + use<> {
        self.audit_window(None).frames()
    }

    /// The `audit-` files that can hold a record above `after` (every file for `None`), in seq order, with the
    /// current [`Store::audit_generation`]: a list to read outside the journal's lock (`GET /v1/system/audit`).
    pub(crate) fn audit_window(&self, after: Option<u64>) -> AuditWindow {
        let from = self
            .audit_files
            .partition_point(|x| after.is_some_and(|a| *x <= a));
        AuditWindow {
            dir: self.audit_dir.clone(),
            files: self.audit_files.get(from..).unwrap_or_default().to_vec(),
            generation: self.audit_generation,
        }
    }

    /// The generation of the `audit-` file list: it changes whenever the list does (a compaction adds a file, a
    /// reload re-lists them), so a reader that listed files under the lock can prove afterwards that its list held.
    pub(crate) fn audit_generation(&self) -> u64 {
        self.audit_generation
    }

    /// The newest snapshot's tombstone runs (diagnostic).
    pub(crate) fn tombstones(&self) -> &[Tombstone] {
        &self.tombstones
    }

    /// The newest snapshot's seq, 0 when none exists.
    pub(crate) fn snapshot_seq(&self) -> u64 {
        self.snapshot_seq
    }

    /// The `audit/` directory.
    pub(crate) fn audit_dir(&self) -> &Path {
        &self.audit_dir
    }

    /// The open rule this store was opened under.
    #[cfg(test)]
    pub(crate) fn open_rule(&self) -> Rule {
        self.open_rule
    }

    /// Test harness only: roll segments at `max` bytes (small segments for the crash matrix; a 0.43 reader accepts
    /// them).
    #[cfg(test)]
    pub(crate) fn set_segment_max(&mut self, max: u64) {
        self.segment_max = max;
    }

    /// Logs what changed since the last open or commit: a newly pending crossing (once per pending pair) and the Q9
    /// status's entry and exit (once each), never once per batch. The fields are free-form log context (SEAM-18 §3.4
    /// `f`, no registered field).
    fn observe(&mut self) {
        let pending = self.pending_crossing();
        if pending != self.warned_pending {
            if let Some((from, to)) = pending {
                tracing::warn!(
                    f.from = tier_name(from),
                    f.to = tier_name(to),
                    f.audit_used = self.audit_used,
                    f.audit_budget = self.budgets.audit,
                    "host journal audit share crossed a tier; tel.audit.reserve_tier_changed is pending"
                );
                #[cfg(test)]
                PENDING_WARNS.with(|n| n.set(n.get().saturating_add(1)));
            }
            self.warned_pending = pending;
        }
        let full = self.audit_status() == AuditShareStatus::FullNoExporter;
        if full != self.full_no_exporter {
            if full {
                tracing::warn!(
                    f.reason = AUDIT_FULL_NO_EXPORTER_REASON,
                    f.audit_used = self.audit_used,
                    f.audit_budget = self.budgets.audit,
                    "host journal audit status entered FullNoExporter"
                );
            } else {
                tracing::warn!(
                    f.audit_used = self.audit_used,
                    f.audit_budget = self.budgets.audit,
                    "host journal audit status left FullNoExporter"
                );
            }
            #[cfg(test)]
            STATUS_WARNS.with(|n| {
                let (entries, exits) = n.get();
                n.set(if full {
                    (entries.saturating_add(1), exits)
                } else {
                    (entries, exits.saturating_add(1))
                });
            });
            self.full_no_exporter = full;
        }
    }

    /// What the store holds against its shares.
    pub(crate) fn usage(&self) -> Usage {
        let b = self.budgets;
        Usage {
            journal_used: self.journal_used,
            audit_used: self.audit_used,
            reserve_used: spill_of(self.journal_used, self.audit_used, b),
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

// The CT-DEP-10 (compaction) and CT-DEP-86 (folding) store tests of t3c-2 (SEAM-19 0.44)
#[cfg(test)]
#[path = "compaction_tests.rs"]
mod compaction_tests;

// The in-place rebuild of a journal read-only after an I/O error (WP-D1-18 S2.18), and its store tests
#[path = "rebuild.rs"]
pub(crate) mod rebuild;
#[cfg(test)]
#[path = "rebuild_tests.rs"]
mod rebuild_tests;

pub(crate) use rebuild::{RebuildError, RebuildPlan, RebuildRefusal, Rebuilt};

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
    /// Where the journal tests put their stores: `/dev/shm` (tmpfs) when the host has one, else the temp dir. Every
    /// batch still ends in its `fdatasync` and every assertion is unchanged; on tmpfs the sync is not a disk flush, so
    /// the Q9 fills (one synced commit per batch, to the first refusal) take about 1 s instead of 145 s on the x86
    /// builder's EBS root (plan §7d item 2, measured 6 November 2026). No journal test reads the filesystem type.
    pub(super) fn scratch_root() -> PathBuf {
        let shm = Path::new("/dev/shm");
        if shm.is_dir() {
            shm.to_path_buf()
        } else {
            std::env::temp_dir()
        }
    }
    fn tmp(tag: &str) -> TmpDir {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = scratch_root().join(format!(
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

    /// PRESERVE: a torn final batch is cut durably at open; the store stays writable and seq continues. The shares are
    /// recounted after the cut (#680 LOW-1): the journal share is the file bytes left less the one 37-byte audit frame.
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
        // one batch's audit frame: (0x0100, 5 bytes) = 37 bytes, the rest of the file is the journal share
        assert_eq!(
            s.usage(),
            Usage {
                journal_used: cut - 37,
                audit_used: 37,
                reserve_used: 0,
                budgets: BUDGETS
            }
        );
        assert_eq!(s.append_batch(&batch(3, 10)).unwrap(), 7);
        assert_eq!(
            s.usage(),
            Usage {
                journal_used: cut - 37 + 42 + 35,
                audit_used: 37 + 37,
                reserve_used: 0,
                budgets: BUDGETS
            },
            "the next batch is charged on top of the recount"
        );
        assert_eq!(
            s.usage().journal_used + s.usage().audit_used,
            fs::metadata(&last).unwrap().len()
        );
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
        at_audit_on(d, NODE, budgets, used)
    }

    /// [`at_audit`] for a store of node `node`.
    fn at_audit_on(d: &Path, node: [u8; 16], budgets: Budgets, used: usize) -> Store {
        let mut s = Store::open_with_budgets(d, node, budgets).unwrap(); // a fresh directory: never contended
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

    fn invalid(e: &PersistError) -> bool {
        matches!(e, PersistError::Invalid)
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

    /// MED-2: the refused batch would have rolled a segment. DENY: no new segment appears, for the ordinary batch and
    /// (t3b) for a state-only teardown, which is `Invalid`. PRESERVE: the same state record as a teardown with its own
    /// audit record commits and does roll, so the fixture really is at the boundary.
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
        // t3b: a recovery batch needs its own audit record, so a state-only teardown is refused, before the roll
        assert_refused(&mut s, &d.0, invalid, |s| {
            s.append::<Teardown>(&[state(60_000)])
        });
        assert_eq!(logs(&d.0).len(), 1);
        s.append::<Teardown>(&[state(60_000), aud(10)]).unwrap();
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
    /// t3b: every recovery batch here carries a state record beside its audit record (32 bytes of the journal share,
    /// which has room, so no outcome changes); a state-only teardown is `Invalid` (nv-stx's widened A4 (b) ruling).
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
        s.append::<RecoveryAction>(&[state(0), aud(100)]).unwrap();
        assert_eq!(s.usage().reserve_used, 232);
        // DENY: 268 bytes of reserve are left; a 300-byte audit frame does not fit
        assert_refused(&mut s, &d.0, reserve_full, |s| {
            s.append::<RecoveryAction>(&[state(0), aud(268)])
        });
        // PRESERVE: exactly what is left fits
        s.append::<RecoveryAction>(&[state(0), aud(236)]).unwrap();
        let u = s.usage();
        assert_eq!(u.budgets, SMALL);
        assert_eq!(u.reserve_used, SMALL.reserve);
        assert_refused(&mut s, &d.0, reserve_full, |s| {
            s.append::<Teardown>(&[state(0), aud(0)])
        });
        // DENY (t3b): a state-only teardown is refused before any byte, although its state record would fit
        assert_refused(&mut s, &d.0, invalid, |s| s.append::<Teardown>(&[state(0)]));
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

    // ---- t3b: audit events outside a mutation (SEAM-19 0.41, interim until t3c; CT-DEP-85, unit), the recovery-batch
    // shape rule (CT-DEP-10 unit half, audit-reserve part), the bit1 rule on disk (CT-DEP-08) and #680's LOW-2. The
    // fixture events are golden vectors of the independent reference `tools/fixture-ref/telemetry/audit_ref.py`
    // (`schemas/telemetry/fixtures/audit/audit-event.v1.vectors.txt`), read by the `ct_tel_60` loader's rules and
    // decoded by the codec; none is built with the encoder.

    use nv_stx_telemetry::audit::decode;

    /// One golden vector: its exact bytes and its expectation lines.
    fn vector(name: &str) -> (Vec<u8>, Vec<String>) {
        let path = format!(
            "{}/../../schemas/telemetry/fixtures/audit/audit-event.v1.vectors.txt",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let (mut bytes, mut expect, mut cur, mut found) = (Vec::new(), Vec::new(), false, false);
        for line in text.lines() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            if let Some(n) = line.strip_prefix("== ") {
                cur = n == name;
                found |= cur;
                continue;
            }
            if !cur {
                continue;
            }
            if let Some(hex) = line.strip_prefix("hex: ") {
                for tok in hex.split_whitespace() {
                    if let Some((h, n)) = tok.split_once('*') {
                        let byte = u8::from_str_radix(h, 16).unwrap();
                        bytes.extend(std::iter::repeat_n(byte, n.parse::<usize>().unwrap()));
                    } else {
                        for i in (0..tok.len()).step_by(2) {
                            bytes.push(u8::from_str_radix(&tok[i..i + 2], 16).unwrap());
                        }
                    }
                }
            } else {
                expect.push(line.to_owned());
            }
        }
        assert!(found && !bytes.is_empty(), "harness: no vector {name}");
        (bytes, expect)
    }

    /// The node the J1 vectors' streams are scoped to (`stream.scope.node_id=6e64…01` in the vectors file).
    const VNODE: [u8; 16] = [0x6e, 0x64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    /// The decoded golden vector `name`; a J1 vector is checked to be scoped to `Node(VNODE)`.
    fn event(name: &str) -> DecodedAuditEvent {
        let (bytes, expect) = vector(name);
        let ev = decode(&bytes).unwrap_or_else(|e| panic!("harness: {name}: {e}"));
        assert_eq!(
            ev.bytes(),
            bytes.as_slice(),
            "harness: decode keeps the bytes"
        );
        if expect.iter().any(|l| l == "stream.stream_kind=4") {
            assert!(
                expect
                    .iter()
                    .any(|l| l == "stream.scope.node_id=6e640000000000000000000000000001"),
                "harness: {name} is scoped to VNODE"
            );
        }
        ev
    }

    /// The J1 golden vector `name` with its `stream` (and nothing else) changed by byte surgery on the reference's
    /// bytes: the stream scope's node set to `node` and the stream kind to `kind`. The stream field is found as the
    /// one occurrence of `22 18 0a 14 08 02 12 10 <VNODE> 10 04` (field 4; scope kind Node with its 16-byte node_id;
    /// stream_kind J1); lengths are unchanged, and the result is decoded by the codec, never encoded.
    pub(super) fn restream(name: &str, node: [u8; 16], kind: StreamKind) -> DecodedAuditEvent {
        let mut b = vector(name).0;
        let mut pat = vec![0x22, 0x18, 0x0a, 0x14, 0x08, 0x02, 0x12, 0x10];
        pat.extend_from_slice(&VNODE);
        pat.extend_from_slice(&[0x10, 0x04]);
        let at: Vec<usize> = b
            .windows(pat.len())
            .enumerate()
            .filter(|(_, w)| *w == pat.as_slice())
            .map(|(i, _)| i)
            .collect();
        assert_eq!(at.len(), 1, "harness: one J1 node stream field in {name}");
        b[at[0] + 8..at[0] + 24].copy_from_slice(&node);
        b[at[0] + 25] = u8::try_from(kind as i32).unwrap();
        let ev = decode(&b).unwrap_or_else(|e| panic!("harness: {name} restreamed: {e}"));
        let stream = ev.event().stream.as_ref().unwrap();
        assert_eq!(stream.stream_kind, kind as i32, "harness: restreamed kind");
        assert_eq!(
            stream.scope.as_ref().unwrap().node_id,
            node,
            "harness: restreamed node"
        );
        ev
    }

    /// An audit share of 100,000 bytes: `mutation-floor` from 90,000 bytes used, `recovery-floor` from 98,000.
    const B100K: Budgets = Budgets {
        journal: JOURNAL_BUDGET,
        audit: 100_000,
        reserve: 10_000,
    };

    /// Charges `bytes` of audit frames to the audit share in ordinary batches of at most 60,000 bytes each.
    fn charge_audit(s: &mut Store, mut bytes: usize) {
        while bytes > 0 {
            let n = bytes.min(60_000);
            assert!(n >= HEADER_LEN, "harness: a frame is at least its header");
            s.append_batch(&[aud(n - HEADER_LEN)]).unwrap();
            bytes -= n;
        }
    }

    /// DENY: an event of another stream is not the J1 writer's to record: the S1 golden `s3-access-denied`, and the
    /// per-scope `kind-reserve-tier-changed` vector moved to S1 with its scope still this node; nothing is written. PRESERVE: the
    /// `kind-local-only-refused` golden is one frame with both batch flags and bit1, at the next seq, holding the
    /// vector's exact bytes, charged 32 + 251 bytes to the audit share and nothing to the journal share, acknowledged
    /// after its own `fdatasync`, in a `log-` segment (nothing else appears), and found again after a reopen.
    #[test]
    fn ct_dep_85_an_event_outside_a_mutation_is_a_one_frame_batch() {
        let d = tmp("event");
        let ev = event("kind-local-only-refused");
        assert_eq!(ev.bytes().len(), 251, "harness: the vector");
        let mut s = Store::open_with_budgets(&d.0, VNODE, BUDGETS).unwrap(); // a fresh directory: never contended
        s.append_batch(&batch(1, 10)).unwrap();
        let s1 = event("s3-access-denied");
        assert_eq!(
            s1.event().stream.as_ref().unwrap().stream_kind,
            StreamKind::S1 as i32,
            "harness: an S1 event"
        );
        assert_refused(&mut s, &d.0, invalid, |s| s.append_audit_event(&s1));
        // a per-scope kind: the codec admits it on S1 (a J1-only kind on S1 is refused there already, SEAM-18 §3.6)
        let s1_here = restream("kind-reserve-tier-changed", VNODE, StreamKind::S1);
        assert_refused(&mut s, &d.0, invalid, |s| s.append_audit_event(&s1_here));
        let (last, before) = (s.frames().last().unwrap().seq, s.usage());
        let seq = s.append_audit_event(&ev).unwrap();
        assert_eq!(seq, last + 1);
        let f = s.frames().last().unwrap().clone();
        assert_eq!(f.seq, seq);
        assert_eq!(
            f.flags,
            FLAG_BATCH_START | FLAG_BATCH_END | FLAG_AUDIT,
            "one frame: both batch flags and bit1"
        );
        assert_eq!((f.record_type, f.payload_version), (AUDIT_RECORD, 1));
        assert_eq!(f.payload, ev.bytes());
        assert_eq!(s.syncs(), 2, "acknowledged after its own fdatasync");
        let u = s.usage();
        assert_eq!(
            (u.journal_used, u.audit_used, u.reserve_used),
            (before.journal_used, before.audit_used + 283, 0)
        );
        let names: Vec<String> = snapshot(&d.0).into_iter().map(|(n, _)| n).collect();
        assert!(
            names
                .iter()
                .all(|n| n == "journal.lock" || n.starts_with("log-")),
            "{names:?}: only log- segments (audit- is t3c's)"
        );
        let frames = s.frames().to_vec();
        drop(s);
        let s = Store::open_settled(&d.0, VNODE).unwrap();
        assert_eq!(s.read_only(), None);
        assert_eq!(s.frames(), frames.as_slice());
        assert_eq!(s.usage(), u);
    }

    /// PRESERVE (oracle: the vector's `reencode=lossy`, a member this build does not define): the stored payload is
    /// the input byte for byte, before and after a reopen, so a re-encoding (which drops the member) cannot pass.
    #[test]
    fn ct_dep_85_the_stored_bytes_are_never_re_encoded() {
        let d = tmp("event-bytes");
        let (bytes, expect) = vector("unknown-kind-raw-member");
        assert!(
            expect.iter().any(|l| l == "reencode=lossy"),
            "harness: the vector carries a member a re-encoding drops"
        );
        let ev = event("unknown-kind-raw-member");
        let mut s = Store::open_with_budgets(&d.0, VNODE, BUDGETS).unwrap(); // a fresh directory: never contended
        let seq = s.append_audit_event(&ev).unwrap();
        assert_eq!(s.frames().last().unwrap().payload, bytes);
        drop(s);
        let s = Store::open_settled(&d.0, VNODE).unwrap();
        let f = s.frames().iter().find(|f| f.seq == seq).unwrap();
        assert_eq!(f.payload, bytes, "stored byte for byte");
        let file = fs::read(logs(&d.0).pop().unwrap()).unwrap();
        assert!(file.windows(bytes.len()).any(|w| w == bytes.as_slice()));
    }

    /// Q10 (a). DENY: at `mutation-floor` an ordinary mutation is refused; at `recovery-floor` the event is refused
    /// with `AuditReserveFull` although its bytes fit the audit share, nothing is written and the reserve is
    /// untouched. PRESERVE: at `mutation-floor` the event commits into the audit share; at `recovery-floor` a teardown
    /// with its state and audit records still commits.
    #[test]
    fn ct_dep_85_events_pass_mutation_floor_not_recovery_floor() {
        let d = tmp("event-floors");
        let ev = event("kind-local-only-refused");
        let mut s = Store::open_with_budgets(&d.0, VNODE, B100K).unwrap(); // a fresh directory: never contended
        charge_audit(&mut s, 90_000);
        assert_eq!(
            s.audit_tier(),
            ReserveTier::MutationFloor,
            "harness: fixture tier"
        );
        assert_refused(&mut s, &d.0, reserve_full, |s| s.append_batch(&[state(10)]));
        s.append_audit_event(&ev).unwrap();
        assert_eq!(s.usage().audit_used, 90_283);
        assert_eq!(s.usage().reserve_used, 0);
        // to recovery-floor through a teardown, the one class that passes mutation-floor with state
        s.append::<Teardown>(&[state(10), aud(98_000 - 90_283 - HEADER_LEN)])
            .unwrap();
        assert_eq!(s.usage().audit_used, 98_000);
        assert_eq!(
            s.audit_tier(),
            ReserveTier::RecoveryFloor,
            "harness: fixture tier"
        );
        let u = s.usage();
        assert!(
            u.audit_used + frame_cost(ev.bytes()) <= u.budgets.audit,
            "harness: the event fits by bytes"
        );
        assert_refused(&mut s, &d.0, reserve_full, |s| s.append_audit_event(&ev));
        assert_eq!(s.usage().reserve_used, 0);
        s.append::<Teardown>(&[state(10), aud(10)]).unwrap();
    }

    /// Q10 (a), the shares only. DENY: at `mutation-floor` (900 of 1,000 bytes) the 283-byte event does not fit the
    /// audit share and is refused with `AuditReserveFull`, the reserve untouched. PRESERVE: the same bytes as a
    /// teardown's audit record commit into the reserve.
    #[test]
    fn ct_dep_85_an_event_never_spills_into_the_reserve() {
        let d = tmp("event-reserve");
        let ev = event("kind-local-only-refused");
        let mut s = at_audit_on(&d.0, VNODE, SMALL, 900);
        assert_eq!(
            s.audit_tier(),
            ReserveTier::MutationFloor,
            "harness: fixture tier"
        );
        assert_refused(&mut s, &d.0, reserve_full, |s| s.append_audit_event(&ev));
        assert_eq!(s.usage().reserve_used, 0);
        s.append::<Teardown>(&[state(10), (AUDIT_RECORD, 1, ev.bytes().to_vec())])
            .unwrap();
        assert_eq!(s.usage().reserve_used, 900 + 283 - SMALL.audit);
    }

    /// A fresh store of [`VNODE`] with [`B100K`] whose audit share holds `audit` bytes and whose one segment is 100
    /// bytes short of `SEGMENT_MAX`, so a 283-byte event must roll a new segment.
    fn at_roll_boundary(d: &Path, audit: usize) -> Store {
        let mut s = Store::open_with_budgets(d, VNODE, B100K).unwrap(); // a fresh directory: never contended
        for _ in 0..15 {
            s.append_batch(&[state(60_000)]).unwrap();
        }
        let len = fs::metadata(logs(d).pop().unwrap()).unwrap().len() as usize;
        let filler = SEGMENT_MAX as usize - 100 - audit - len;
        s.append_batch(&[state(filler - HEADER_LEN)]).unwrap();
        charge_audit(&mut s, audit);
        let segs = logs(d);
        assert_eq!(segs.len(), 1, "harness: one segment");
        assert_eq!(
            fs::metadata(&segs[0]).unwrap().len(),
            SEGMENT_MAX - 100,
            "harness: 100 bytes short of a roll"
        );
        s
    }

    /// DENY: at `recovery-floor` and a roll boundary the event is refused and no segment appears (the tier is checked
    /// before the roll). PRESERVE: at `mutation-floor` at the same boundary the event commits in a new segment, whose
    /// `JournalHeader` takes seq n and the event n + 1; the reopen is writable (no seq gap) with the same frames.
    #[test]
    fn ct_dep_85_an_event_at_a_roll_boundary() {
        let ev = event("kind-local-only-refused");
        let d = tmp("event-roll-deny");
        let mut s = at_roll_boundary(&d.0, 98_000);
        assert_eq!(
            s.audit_tier(),
            ReserveTier::RecoveryFloor,
            "harness: fixture tier"
        );
        assert_refused(&mut s, &d.0, reserve_full, |s| s.append_audit_event(&ev));
        assert_eq!(logs(&d.0).len(), 1, "no segment appears");
        drop(s);
        let d = tmp("event-roll-preserve");
        let mut s = at_roll_boundary(&d.0, 90_000);
        assert_eq!(
            s.audit_tier(),
            ReserveTier::MutationFloor,
            "harness: fixture tier"
        );
        let n = s.frames().last().unwrap().seq + 1;
        let seq = s.append_audit_event(&ev).unwrap();
        assert_eq!(logs(&d.0).len(), 2, "the event rolled a segment");
        let tail = &s.frames()[s.frames().len() - 2..];
        assert_eq!((tail[0].record_type, tail[0].seq), (JOURNAL_HEADER, n));
        assert_eq!(
            (tail[1].record_type, tail[1].seq, seq),
            (AUDIT_RECORD, n + 1, n + 1)
        );
        let frames = s.frames().to_vec();
        drop(s);
        let s = Store::open_settled_with(&d.0, VNODE, B100K).unwrap();
        assert_eq!(
            s.read_only(),
            None,
            "no seq gap: the header and the event follow on"
        );
        assert_eq!(s.frames(), frames.as_slice());
    }

    /// PRESERVE: batch, event, batch, event take consecutive seqs, and a reopen recounts the same usage. DENY: a bit
    /// flipped inside the first event's payload (data after it) makes the reopened journal read-only, appends and
    /// events are refused, and the file is never rewritten.
    #[test]
    fn ct_dep_85_events_and_mutations_interleave() {
        let d = tmp("event-interleave");
        let ev = event("kind-local-only-refused");
        let mut s = Store::open_settled(&d.0, VNODE).unwrap();
        assert_eq!(s.append_batch(&batch(1, 10)).unwrap(), 4);
        assert_eq!(s.append_audit_event(&ev).unwrap(), 5);
        assert_eq!(s.append_batch(&batch(2, 10)).unwrap(), 8);
        assert_eq!(s.append_audit_event(&ev).unwrap(), 9);
        let seqs: Vec<u64> = s.frames().iter().map(|f| f.seq).collect();
        assert_eq!(seqs, (1..=9).collect::<Vec<_>>());
        let (frames, usage) = (s.frames().to_vec(), s.usage());
        drop(s);
        let s = Store::open_settled(&d.0, VNODE).unwrap();
        assert_eq!(s.read_only(), None);
        assert_eq!(s.frames(), frames.as_slice());
        assert_eq!(s.usage(), usage, "the recount equals the running count");
        drop(s);
        let path = logs(&d.0).pop().unwrap();
        let mut b = fs::read(&path).unwrap();
        let at = b
            .windows(ev.bytes().len())
            .position(|w| w == ev.bytes())
            .unwrap();
        b[at + 100] ^= 0x40;
        fs::write(&path, &b).unwrap();
        let mut s = Store::open_settled(&d.0, VNODE).unwrap();
        assert!(
            matches!(
                s.read_only(),
                Some(ReadOnlyReason::Scan(recover::ReadOnly::Corruption { .. }))
            ),
            "{:?}",
            s.read_only()
        );
        assert_eq!(
            s.frames(),
            &frames[..4],
            "the frames before it, for diagnosis"
        );
        assert!(matches!(
            s.append_batch(&batch(3, 10)),
            Err(PersistError::ReadOnly)
        ));
        assert!(matches!(
            s.append_audit_event(&ev),
            Err(PersistError::ReadOnly)
        ));
        drop(s);
        assert_eq!(
            fs::read(&path).unwrap(),
            b,
            "a read-only journal is never touched"
        );
    }

    /// Q16 (a). DENY: an event whose J1 stream is scoped to another node is `Invalid` with nothing written, on a store
    /// of this node; and a store with no node yet (all-zero, which `NodeId::from_bytes` refuses: SEAM-02 §3.2) refuses
    /// every audit-only event, since SEAM-18 defines no pre-claim J1 scope. PRESERVE: the same vector re-scoped to this
    /// node commits, and the unclaimed store still takes a mutation.
    #[test]
    fn ct_dep_85_an_event_of_another_node_is_refused() {
        let ev = event("kind-local-only-refused");
        let d = tmp("event-node");
        let mut s = Store::open_with_budgets(&d.0, NODE, BUDGETS).unwrap(); // a fresh directory: never contended
        assert_refused(&mut s, &d.0, invalid, |s| s.append_audit_event(&ev));
        let mine = restream("kind-local-only-refused", NODE, StreamKind::J1);
        let seq = s.append_audit_event(&mine).unwrap();
        assert_eq!(s.frames().last().unwrap().payload, mine.bytes());
        assert_eq!(s.frames().last().unwrap().seq, seq);
        let third = restream("kind-local-only-refused", [9; 16], StreamKind::J1);
        assert_refused(&mut s, &d.0, invalid, |s| s.append_audit_event(&third));
        drop(s);
        let d = tmp("event-unclaimed");
        let mut s = Store::open_with_budgets(&d.0, [0; 16], BUDGETS).unwrap(); // a fresh directory: never contended
        for e in [&ev, &mine, &third] {
            assert_refused(&mut s, &d.0, invalid, |s| s.append_audit_event(e));
        }
        s.append_batch(&batch(1, 10)).unwrap();
    }

    /// The A4 (b) shape checks of one store: each DENY refused `Invalid` with nothing written and rendered
    /// `MGT_LOCAL_PERSIST_FAILED`; each PRESERVE commits.
    fn recovery_shape(s: &mut Store, d: &Path, refusal: &Rec) {
        let persist = nv_stx_errors::registry::lookup_name("MGT_LOCAL_PERSIST_FAILED")
            .unwrap()
            .code();
        for recs in [vec![state(10)], vec![refusal.clone()]] {
            assert_refused(s, d, invalid, |s| s.append::<Teardown>(&recs));
            assert_refused(s, d, invalid, |s| s.append::<RecoveryAction>(&recs));
        }
        let e = s
            .append::<RecoveryAction>(std::slice::from_ref(refusal))
            .unwrap_err();
        assert_eq!(e.code(PersistPhase::Append), persist);
        s.append::<Teardown>(&[state(10), aud(10)]).unwrap();
        s.append::<RecoveryAction>(&[state(10), refusal.clone()])
            .unwrap();
    }

    /// nv-stx's A4 (b) ruling, widened for t3b (CT-DEP-85, the recovery-batch shape of the §3.20 budgets row; it also
    /// keeps CT-DEP-10's unit half, audit-reserve part, honest about Recovery batches). DENY: a teardown or recovery
    /// action with only state, or with only an audit record (the `kind-local-only-refused` vector, the refusal-record
    /// shape), is `Invalid` at `normal` and at `recovery-floor`, nothing written, `MGT_LOCAL_PERSIST_FAILED` (Q15 (a)).
    /// PRESERVE: with a state record and its audit record both commit at both tiers (a real teardown at
    /// `recovery-floor`); an ordinary state-only batch and an ordinary audit-only batch still commit at `normal`.
    #[test]
    fn ct_dep_85_recovery_batches_carry_audit() {
        let refusal: Rec = (
            AUDIT_RECORD,
            1,
            event("kind-local-only-refused").bytes().to_vec(),
        );
        let d = tmp("recovery-shape-normal");
        let mut s = Store::open_with_budgets(&d.0, NODE, SMALL).unwrap(); // a fresh directory: never contended
        assert_eq!(s.audit_tier(), ReserveTier::Normal, "harness: fixture tier");
        recovery_shape(&mut s, &d.0, &refusal);
        assert_eq!(s.audit_tier(), ReserveTier::Normal, "harness: still normal");
        s.append_batch(&[state(10)]).unwrap();
        s.append_batch(std::slice::from_ref(&refusal)).unwrap();
        drop(s);
        let d = tmp("recovery-shape-floor");
        let mut s = at_audit(&d.0, SMALL, 1000);
        assert_eq!(
            s.audit_tier(),
            ReserveTier::RecoveryFloor,
            "harness: fixture tier"
        );
        recovery_shape(&mut s, &d.0, &refusal);
        assert!(
            s.usage().reserve_used > 0,
            "the recovery batches used the reserve"
        );
    }

    /// #680 LOW-2: the roll's `JournalHeader` is charged to the journal share before the roll, as a 64-byte bound. The
    /// bound is the worst case (a seq ≥ 2^32 takes a 9-byte CBOR head, so the header payload is 31 bytes and the frame
    /// 63); at these seqs the real header frame is 55 bytes, so the DENY pins the bound, not the frame size. DENY: with
    /// the batch's cost + 63 bytes left in the journal share at a roll boundary, the batch is `Budget` and no segment
    /// appears. PRESERVE: with + 64 left it commits and rolls, and the journal share stays within its budget.
    #[test]
    fn the_roll_header_is_charged() {
        let used = 55 + 17 * 60_032u64;
        let cost = 30_032u64;
        assert!(used + cost > SEGMENT_MAX, "harness: the batch rolls");
        let fill = |d: &Path, journal: u64| {
            let budgets = Budgets { journal, ..BUDGETS };
            let mut s = Store::open_with_budgets(d, NODE, budgets).unwrap(); // a fresh directory: never contended
            for _ in 0..17 {
                s.append_batch(&[state(60_000)]).unwrap();
            }
            assert_eq!(s.usage().journal_used, used, "harness: header and fills");
            assert_eq!(logs(d).len(), 1, "harness: one segment");
            s
        };
        let d = tmp("roll-charge-deny");
        let mut s = fill(&d.0, used + cost + 63);
        assert_refused(&mut s, &d.0, budget, |s| s.append_batch(&[state(30_000)]));
        assert_eq!(logs(&d.0).len(), 1);
        drop(s);
        let d = tmp("roll-charge-preserve");
        let journal = used + cost + 64;
        let mut s = fill(&d.0, journal);
        s.append_batch(&[state(30_000)]).unwrap();
        assert_eq!(logs(&d.0).len(), 2, "it rolled");
        let u = s.usage().journal_used;
        assert_eq!(
            u,
            used + 55 + cost,
            "the real header frame at this seq is 55 bytes"
        );
        assert!(u <= journal);
    }

    /// CT-DEP-08 on disk (SEAM-19 0.41). DENY: a CRC-valid `0x0100` frame without bit1, or a `0x8013` frame with it,
    /// opens `ReadOnly(Scan(AuditFlagMismatch))` at that frame; appends and events are refused and the file stays
    /// byte-identical. PRESERVE: the flag-correct twin opens writable with every frame.
    #[test]
    fn ct_dep_08_a_flag_mismatch_on_disk_opens_read_only() {
        let both = FLAG_BATCH_START | FLAG_BATCH_END;
        let frame = |seq: u64, record_type: u16, flags: u16| Frame {
            flags,
            seq,
            record_type,
            payload_version: 1,
            payload: vec![0x11; 9],
        };
        let header = Frame {
            flags: 0,
            seq: 1,
            record_type: JOURNAL_HEADER,
            payload_version: 1,
            payload: header_payload(&VNODE, 1),
        };
        let cases = [
            ("0x0100 without bit1", AUDIT_RECORD, 0, FLAG_AUDIT),
            ("0x8013 with bit1", 0x8013, FLAG_AUDIT, 0),
        ];
        for (what, ty, wrong, right) in cases {
            let write = |d: &Path, bits: u16| -> (PathBuf, Vec<u8>, Vec<Frame>) {
                fs::create_dir_all(d).unwrap();
                let frames = vec![
                    header.clone(),
                    frame(2, 0x8013, both),
                    frame(3, ty, both | bits),
                    frame(4, 0x8013, both),
                ];
                let b: Vec<u8> = frames.iter().flat_map(|f| f.encode().unwrap()).collect();
                let path = d.join("log-0000000000000001.nvj");
                fs::write(&path, &b).unwrap();
                (path, b, frames)
            };
            let d = tmp("flag-mismatch");
            let (path, b, frames) = write(&d.0, wrong);
            let mut s = Store::open_settled(&d.0, VNODE).unwrap();
            let offset = frames[..2]
                .iter()
                .map(|f| HEADER_LEN + f.payload.len())
                .sum();
            assert_eq!(
                s.read_only(),
                Some(&ReadOnlyReason::Scan(
                    recover::ReadOnly::AuditFlagMismatch { segment: 0, offset }
                )),
                "{what}"
            );
            assert_eq!(
                s.frames(),
                &frames[..2],
                "{what}: the frames before it kept"
            );
            assert!(matches!(
                s.append_batch(&batch(1, 10)),
                Err(PersistError::ReadOnly)
            ));
            assert!(matches!(
                s.append_audit_event(&event("kind-local-only-refused")),
                Err(PersistError::ReadOnly)
            ));
            drop(s);
            assert_eq!(fs::read(&path).unwrap(), b, "{what}: never rewritten");
            let d = tmp("flag-match");
            let (_, _, frames) = write(&d.0, right);
            let s = Store::open_settled(&d.0, VNODE).unwrap();
            assert_eq!(s.read_only(), None, "{what}: the twin is writable");
            assert_eq!(s.frames(), frames.as_slice());
        }
    }

    // ---- t3c-0: the tier-change door (SEAM-19 0.42; nv-stx ruling (b), T1, T2, Q-C1, Q-C2, Q-C4 (a); CT-DEP-85,
    // unit), the MED-4 reserve cap, and the Q9 status and measurement. The door events are SEAM-18's golden vector
    // `kind-reserve-tier-changed` (J1, `Node(VNODE)`, from 2 to 3, reserve 2), restreamed to this node by `restream`
    // and with its details byte-patched by `tier_event`; each is decoded by the codec and none is built with the
    // encoder.

    use nv_stx_telemetry::audit::proto::ReserveTier::{
        MutationFloor as MF, Normal, RecoveryFloor as RF, Warn,
    };
    use std::cell::Cell;

    const HJ: AuditReserve = AuditReserve::HostJournalShare;

    /// The `kind-reserve-tier-changed` golden vector restreamed to J1 `Node(node)`, with its details' tail
    /// `06 08 02 10 03 18 02` (length 6; from_tier 2, to_tier 3, reserve 2) patched to `from`, `to` and `reserve`
    /// (one occurrence asserted). The codec decodes the result, and the harness checks that it reads back the patched
    /// values.
    pub(super) fn tier_event(
        node: [u8; 16],
        from: ReserveTier,
        to: ReserveTier,
        reserve: AuditReserve,
    ) -> DecodedAuditEvent {
        let mut b = restream("kind-reserve-tier-changed", node, StreamKind::J1)
            .bytes()
            .to_vec();
        let pat = [0x06, 0x08, 0x02, 0x10, 0x03, 0x18, 0x02];
        let at: Vec<usize> = b
            .windows(pat.len())
            .enumerate()
            .filter(|(_, w)| *w == pat.as_slice())
            .map(|(i, _)| i)
            .collect();
        assert_eq!(at.len(), 1, "harness: one details tail in the vector");
        b[at[0] + 2] = u8::try_from(from as i32).unwrap();
        b[at[0] + 4] = u8::try_from(to as i32).unwrap();
        b[at[0] + 6] = u8::try_from(reserve as i32).unwrap();
        let ev = decode(&b).unwrap_or_else(|e| panic!("harness: patched tier event: {e}"));
        assert_eq!(
            ev.event().kind_code,
            TEL_AUDIT_RESERVE_TIER_CHANGED,
            "harness: kind"
        );
        let Some(Details::TelAuditReserveTierChanged(t)) =
            ev.event().details.as_ref().and_then(|d| d.details.as_ref())
        else {
            panic!("harness: no tier-changed details");
        };
        assert_eq!(
            (t.from_tier, t.to_tier, t.reserve),
            (from as i32, to as i32, reserve as i32),
            "harness: decode reports the patched values"
        );
        ev
    }

    /// Live == restart (check-your-plan H1): drops `s`, reopens the journal with `budgets`, and asserts that the
    /// announced tier, the pending crossing, the usage and the frames equal their values before the drop.
    fn reopen_same(s: Store, d: &Path, node: [u8; 16], budgets: Budgets) -> Store {
        let (announced, pending, usage, frames) = (
            s.announced,
            s.pending_crossing(),
            s.usage(),
            s.frames().to_vec(),
        );
        drop(s);
        let s = Store::open_settled_with(d, node, budgets).unwrap();
        assert_eq!(s.read_only(), None);
        assert_eq!(
            s.announced, announced,
            "the live announced tier equals the re-derived one"
        );
        assert_eq!(s.pending_crossing(), pending, "live == restart: pending");
        assert_eq!(s.usage(), usage);
        assert_eq!(s.frames(), frames.as_slice());
        s
    }

    /// A fresh store of [`NODE`] with [`SMALL`] whose audit share is full (`recovery-floor`, 1,000 of 1,000 bytes) and
    /// that has announced nothing: the crossing `normal -> recovery-floor` is pending and the reserve is untouched.
    fn at_floor_pending(d: &Path) -> Store {
        let s = at_audit(d, SMALL, 1000);
        assert_eq!(s.audit_tier(), RF, "harness: fixture tier");
        assert_eq!(
            s.pending_crossing(),
            Some((Normal, RF)),
            "harness: fixture pending"
        );
        assert_eq!(
            s.usage().reserve_used,
            0,
            "harness: the reserve is untouched"
        );
        s
    }

    /// Whether any committed frame decodes as a tier-changed event.
    fn holds_tier_event(s: &Store) -> bool {
        s.frames().iter().any(|f| {
            f.record_type == AUDIT_RECORD
                && decode(&f.payload)
                    .is_ok_and(|e| e.event().kind_code == TEL_AUDIT_RESERVE_TIER_CHANGED)
        })
    }

    /// The door (ruling (b), T1). DENY on the fixture (`recovery-floor`, `normal -> recovery-floor` pending): another
    /// J1 kind of this node (the `kind-local-only-refused` refusal record) is `AuditReserveFull`, nothing written.
    /// PRESERVE: the matching tier-changed event commits as one frame with both batch flags and bit1 and its exact
    /// bytes, takes its 187 bytes from the reserve (the audit share is full), and clears the crossing; a reopen derives
    /// the same.
    #[test]
    fn ct_dep_85_the_tier_change_event_commits_at_recovery_floor() {
        let d = tmp("door");
        let mut s = at_floor_pending(&d.0);
        let other = restream("kind-local-only-refused", NODE, StreamKind::J1);
        assert_refused(&mut s, &d.0, reserve_full, |s| s.append_audit_event(&other));
        let ev = tier_event(NODE, Normal, RF, HJ);
        assert_eq!(ev.bytes().len(), 155, "harness: the vector");
        let last = s.frames().last().unwrap().seq;
        let seq = s.append_audit_event(&ev).unwrap();
        assert_eq!(seq, last + 1);
        let f = s.frames().last().unwrap();
        assert_eq!(
            (f.record_type, f.flags),
            (AUDIT_RECORD, FLAG_BATCH_START | FLAG_BATCH_END | FLAG_AUDIT)
        );
        assert_eq!(f.payload, ev.bytes(), "the exact bytes");
        assert_eq!(s.usage().reserve_used, 187, "the event used the reserve");
        assert_eq!(s.audit_tier(), RF);
        assert_eq!(
            s.pending_crossing(),
            None,
            "the commit cleared the crossing"
        );
        assert_eq!(s.announced, RF);
        reopen_same(s, &d.0, NODE, SMALL);
    }

    /// At most one event per crossing (ruling (b), Q-C4 (a)). DENY: once the crossing's event committed, the same event
    /// again, and an event for the reverse pair, are `Invalid` with nothing written (nothing is pending, and a
    /// tier-changed event with nothing pending is never an ordinary audit-only event), also after a restart. PRESERVE:
    /// the first event commits.
    #[test]
    fn ct_dep_85_a_second_event_for_the_same_crossing_is_refused() {
        let d = tmp("door-second");
        let mut s = at_floor_pending(&d.0);
        let ev = tier_event(NODE, Normal, RF, HJ);
        s.append_audit_event(&ev).unwrap();
        assert_eq!(s.pending_crossing(), None, "harness: nothing pending");
        let back = tier_event(NODE, RF, Normal, HJ);
        assert_refused(&mut s, &d.0, invalid, |s| s.append_audit_event(&ev));
        assert_refused(&mut s, &d.0, invalid, |s| s.append_audit_event(&back));
        let mut s = reopen_same(s, &d.0, NODE, SMALL);
        assert_refused(&mut s, &d.0, invalid, |s| s.append_audit_event(&ev));
    }

    /// T1 and nv-stx's `reserve == 2` ruling. DENY on the fixture: from/to swapped, a stale `to`, a wrong `from`, the
    /// node spool's reserve, and another node's event are each `Invalid` with nothing written, and the crossing is
    /// still pending after each. PRESERVE: then the matching event commits.
    #[test]
    fn ct_dep_85_wrong_tiers_or_reserve_never_claim_the_crossing() {
        let d = tmp("door-wrong");
        let mut s = at_floor_pending(&d.0);
        for (what, ev) in [
            ("swapped", tier_event(NODE, RF, Normal, HJ)),
            ("stale to", tier_event(NODE, Normal, MF, HJ)),
            ("wrong from", tier_event(NODE, Warn, RF, HJ)),
            (
                "node spool",
                tier_event(NODE, Normal, RF, AuditReserve::NodeSpool),
            ),
            ("another node", tier_event([9; 16], Normal, RF, HJ)),
        ] {
            assert_refused(&mut s, &d.0, invalid, |s| s.append_audit_event(&ev));
            assert_eq!(
                s.pending_crossing(),
                Some((Normal, RF)),
                "{what}: still pending"
            );
        }
        s.append_audit_event(&tier_event(NODE, Normal, RF, HJ))
            .unwrap();
        assert_eq!(s.pending_crossing(), None);
        reopen_same(s, &d.0, NODE, SMALL);
    }

    /// Q-C4 (a). DENY: at `normal` with nothing pending, tier-changed events (normal -> warn, warn -> normal,
    /// normal -> recovery-floor) are `Invalid` with nothing written, not ordinary audit-only events. PRESERVE: the
    /// refusal-record vector of this node still commits as an audit-only event (the audit share only).
    #[test]
    fn ct_dep_85_no_crossing_pending_is_invalid() {
        let d = tmp("door-nothing");
        let mut s = Store::open_with_budgets(&d.0, NODE, SMALL).unwrap(); // a fresh directory: never contended
        assert_eq!(
            (s.audit_tier(), s.pending_crossing()),
            (Normal, None),
            "harness: fixture"
        );
        for ev in [
            tier_event(NODE, Normal, Warn, HJ),
            tier_event(NODE, Warn, Normal, HJ),
            tier_event(NODE, Normal, RF, HJ),
        ] {
            assert_refused(&mut s, &d.0, invalid, |s| s.append_audit_event(&ev));
        }
        let other = restream("kind-local-only-refused", NODE, StreamKind::J1);
        s.append_audit_event(&other).unwrap();
        assert_eq!(
            s.usage().audit_used,
            283,
            "the 251-byte event, the audit share"
        );
        assert_eq!(s.usage().reserve_used, 0);
        assert_eq!(s.pending_crossing(), None);
        reopen_same(s, &d.0, NODE, SMALL);
    }

    /// Refused, never lost (ruling (b), T2, Q-C1). DENY: with the reserve at 300 of 500 bytes the event's 187 bytes
    /// would take the reserve to its own `mutation-floor`, so it is `AuditReserveFull` with nothing written, the
    /// crossing still pending; after a reopen it is pending again and still refused. PRESERVE: reopened with a larger
    /// reserve and the same audit share (MED-T3C-2, so the tier and the pending pair are unchanged) the same event
    /// commits.
    #[test]
    fn ct_dep_85_refused_not_lost_and_re_derived_after_restart() {
        let d = tmp("door-refused");
        let mut s = at_floor_pending(&d.0);
        s.append::<Teardown>(&[state(0), aud(300 - HEADER_LEN)])
            .unwrap();
        assert_eq!(s.usage().reserve_used, 300, "harness: fixture reserve");
        assert_eq!(
            tier_of(300 + 187, SMALL.reserve),
            MF,
            "harness: the event would take the reserve to its floor"
        );
        let ev = tier_event(NODE, Normal, RF, HJ);
        assert_refused(&mut s, &d.0, reserve_full, |s| s.append_audit_event(&ev));
        assert_eq!(
            s.pending_crossing(),
            Some((Normal, RF)),
            "refused, never dropped"
        );
        let mut s = reopen_same(s, &d.0, NODE, SMALL);
        assert_refused(&mut s, &d.0, reserve_full, |s| s.append_audit_event(&ev));
        drop(s);
        let relief = Budgets {
            reserve: 5000,
            ..SMALL
        };
        let mut s = Store::open_settled_with(&d.0, NODE, relief).unwrap();
        assert_eq!(s.audit_tier(), RF, "harness: the same tier");
        assert_eq!(
            s.pending_crossing(),
            Some((Normal, RF)),
            "T2: pending again after the restart"
        );
        s.append_audit_event(&ev).unwrap();
        assert_eq!(s.usage().reserve_used, 487);
        assert_eq!(s.pending_crossing(), None);
        reopen_same(s, &d.0, NODE, relief);
    }

    /// Q-C2 and the open rule. PRESERVE: normal -> warn -> mutation-floor -> recovery-floor with nothing announced is
    /// one pending pair from `normal` at each step, logged once per new pair and never per batch; after a restart (no
    /// tier-changed event, tier not `normal`) it is pending again. DENY: the intermediate pairs never claim it.
    /// PRESERVE: the collapsed pair's event commits.
    #[test]
    fn ct_dep_85_crossings_collapse_to_one_pending_pair() {
        let warns = || PENDING_WARNS.with(Cell::get);
        let d = tmp("door-collapse");
        let w0 = warns();
        let mut s = Store::open_with_budgets(&d.0, NODE, B100K).unwrap(); // a fresh directory: never contended
        assert_eq!(s.pending_crossing(), None, "harness: fixture");
        charge_audit(&mut s, 75_000);
        assert_eq!(s.audit_tier(), Warn, "harness: fixture tier");
        assert_eq!(s.pending_crossing(), Some((Normal, Warn)));
        charge_audit(&mut s, 15_000);
        assert_eq!(s.audit_tier(), MF, "harness: fixture tier");
        assert_eq!(s.pending_crossing(), Some((Normal, MF)), "one pair");
        s.append::<Teardown>(&[state(10), aud(8_000 - HEADER_LEN)])
            .unwrap();
        assert_eq!(s.audit_tier(), RF, "harness: fixture tier");
        assert_eq!(s.pending_crossing(), Some((Normal, RF)), "one pair");
        assert_eq!(warns() - w0, 3, "one warn per new pending pair");
        let w1 = warns();
        let mut s = reopen_same(s, &d.0, NODE, B100K);
        assert_eq!(warns() - w1, 1, "a reopen logs its pending crossing once");
        for ev in [
            tier_event(NODE, Normal, Warn, HJ),
            tier_event(NODE, Normal, MF, HJ),
            tier_event(NODE, Warn, MF, HJ),
        ] {
            assert_refused(&mut s, &d.0, invalid, |s| s.append_audit_event(&ev));
        }
        s.append_audit_event(&tier_event(NODE, Normal, RF, HJ))
            .unwrap();
        assert_eq!(s.pending_crossing(), None);
        reopen_same(s, &d.0, NODE, B100K);
    }

    /// Q-C2's condition (nv-stx). PRESERVE: a store at `mutation-floor` that never wrote its event, reopened with a
    /// larger audit share (relief), is back at `normal`: from == to, so nothing is pending and no event is owed. DENY:
    /// both directions' events are `Invalid`, and the journal holds no tier-changed event.
    #[test]
    fn ct_dep_85_a_crossing_back_down_collapses_to_nothing() {
        let d = tmp("door-back");
        let s = at_audit(&d.0, SMALL, 900);
        assert_eq!(
            s.pending_crossing(),
            Some((Normal, MF)),
            "harness: fixture pending"
        );
        drop(s);
        let relief = Budgets {
            audit: 10_000,
            ..SMALL
        };
        let mut s = Store::open_settled_with(&d.0, NODE, relief).unwrap();
        assert_eq!(s.audit_tier(), Normal, "harness: relief");
        assert_eq!(s.pending_crossing(), None, "from == to: nothing pending");
        for ev in [
            tier_event(NODE, Normal, MF, HJ),
            tier_event(NODE, MF, Normal, HJ),
        ] {
            assert_refused(&mut s, &d.0, invalid, |s| s.append_audit_event(&ev));
        }
        assert!(!holds_tier_event(&s), "no event was written");
        reopen_same(s, &d.0, NODE, relief);
    }

    /// Q-C4 (a): a tier-changed event enters the journal only through the door. DENY: at `normal` with nothing
    /// pending, the tier-changed vector through `append_audit_event`, alone or beside state in an ordinary batch, in a
    /// `LocalOnly` batch, a teardown and a recovery action is `Invalid` with the whole directory unchanged; at a real
    /// pending crossing (`recovery-floor`) a teardown or recovery action carrying the matching event is still
    /// `Invalid`. PRESERVE: the refusal-record vector of this node commits through both paths, an opaque `aud` in a
    /// mutation batch still commits (the t3a/t3b shape), the announced tier never moves, and at the floor the door's
    /// own event and a teardown with the refusal record commit.
    #[test]
    fn ct_dep_85_a_tier_changed_event_outside_the_door_never_moves_announced() {
        let refusal = restream("kind-local-only-refused", NODE, StreamKind::J1);
        let refusal_rec: Rec = (AUDIT_RECORD, 1, refusal.bytes().to_vec());
        let d = tmp("door-outside-normal");
        let mut s = Store::open_with_budgets(&d.0, NODE, SMALL).unwrap(); // a fresh directory: never contended
        let ev = tier_event(NODE, Normal, Warn, HJ);
        let rec: Rec = (AUDIT_RECORD, 1, ev.bytes().to_vec());
        assert_eq!(s.pending_crossing(), None, "harness: nothing pending");
        assert_refused(&mut s, &d.0, invalid, |s| s.append_audit_event(&ev));
        assert_refused(&mut s, &d.0, invalid, |s| {
            s.append_batch(std::slice::from_ref(&rec))
        });
        assert_refused(&mut s, &d.0, invalid, |s| {
            s.append_batch(&[state(10), rec.clone()])
        });
        assert_refused(&mut s, &d.0, invalid, |s| {
            s.append::<LocalOnlyMutation>(&[state(10), rec.clone()])
        });
        assert_refused(&mut s, &d.0, invalid, |s| {
            s.append::<Teardown>(&[state(10), rec.clone()])
        });
        assert_refused(&mut s, &d.0, invalid, |s| {
            s.append::<RecoveryAction>(&[state(10), refusal_rec.clone(), rec.clone()])
        });
        s.append_audit_event(&refusal).unwrap();
        s.append_batch(&[state(10), refusal_rec.clone()]).unwrap();
        s.append_batch(&[state(10), aud(10)]).unwrap();
        assert_eq!(s.announced, Normal);
        assert!(!holds_tier_event(&s));
        drop(reopen_same(s, &d.0, NODE, SMALL));
        let d = tmp("door-outside-floor");
        let mut s = at_floor_pending(&d.0);
        let ev = tier_event(NODE, Normal, RF, HJ);
        let rec: Rec = (AUDIT_RECORD, 1, ev.bytes().to_vec());
        assert_refused(&mut s, &d.0, invalid, |s| {
            s.append::<Teardown>(&[state(10), rec.clone()])
        });
        assert_refused(&mut s, &d.0, invalid, |s| {
            s.append::<RecoveryAction>(&[state(10), rec.clone()])
        });
        assert_eq!(s.pending_crossing(), Some((Normal, RF)));
        s.append_audit_event(&ev).unwrap();
        s.append::<Teardown>(&[state(10), refusal_rec]).unwrap();
        assert_eq!(s.pending_crossing(), None);
        reopen_same(s, &d.0, NODE, SMALL);
    }

    /// Q-C4 (a) regression (check-your-plan H1's example). DENY: at `warn` (normal -> warn pending) a stale
    /// `warn -> recovery-floor` event is `Invalid` through the door and through an ordinary batch, and a reopen still
    /// announces `normal`. PRESERVE: when the tier really reaches `recovery-floor`, `normal -> recovery-floor` is
    /// pending and its event is written.
    #[test]
    fn ct_dep_85_a_stale_event_never_hides_a_real_crossing() {
        let d = tmp("door-stale");
        let mut s = Store::open_with_budgets(&d.0, NODE, B100K).unwrap(); // a fresh directory: never contended
        charge_audit(&mut s, 75_000);
        assert_eq!(
            s.pending_crossing(),
            Some((Normal, Warn)),
            "harness: fixture pending"
        );
        let stale = tier_event(NODE, Warn, RF, HJ);
        assert_refused(&mut s, &d.0, invalid, |s| s.append_audit_event(&stale));
        assert_refused(&mut s, &d.0, invalid, |s| {
            s.append_batch(&[(AUDIT_RECORD, 1, stale.bytes().to_vec())])
        });
        let mut s = reopen_same(s, &d.0, NODE, B100K);
        assert_eq!(s.announced, Normal, "the stale event never moved it");
        charge_audit(&mut s, 15_000);
        s.append::<Teardown>(&[state(10), aud(8_000 - HEADER_LEN)])
            .unwrap();
        assert_eq!(s.pending_crossing(), Some((Normal, RF)));
        s.append_audit_event(&tier_event(NODE, Normal, RF, HJ))
            .unwrap();
        assert_eq!(s.pending_crossing(), None);
        reopen_same(s, &d.0, NODE, B100K);
    }

    /// MED-4 (nv-stx ruling on #680; SEAM-19 0.42), judged after the batch. Journal share full, reserve 1,000 bytes,
    /// whose own `mutation-floor` starts at 900 bytes used. DENY: a `LocalOnly` batch whose 900-byte frame would take
    /// the reserve to its floor is `Budget` with nothing written, and so is the smallest one once the reserve holds 899
    /// bytes. PRESERVE: the 899-byte batch commits (the reserve at `warn`), and a teardown at the same reserve level
    /// commits past the cap (recovery keeps the whole reserve).
    #[test]
    fn ct_dep_85_local_only_leaves_the_reserve_above_its_floor() {
        let d = tmp("med4");
        let budgets = Budgets {
            journal: 400,
            audit: 10_000,
            reserve: 1000,
        };
        let mut s = Store::open_with_budgets(&d.0, NODE, budgets).unwrap(); // a fresh directory: never contended
        fill_journal(&mut s);
        assert_eq!(s.usage().reserve_used, 0, "harness: fixture reserve");
        assert_eq!(tier_of(900, 1000), MF, "harness: 900 bytes is the floor");
        assert_eq!(tier_of(899, 1000), Warn, "harness: 899 bytes is not");
        assert_refused(&mut s, &d.0, budget, |s| {
            s.append::<LocalOnlyMutation>(&[state(900 - HEADER_LEN)])
        });
        s.append::<LocalOnlyMutation>(&[state(899 - HEADER_LEN)])
            .unwrap();
        assert_eq!(s.usage().reserve_used, 899);
        assert_refused(&mut s, &d.0, budget, |s| {
            s.append::<LocalOnlyMutation>(&[state(0)])
        });
        s.append::<Teardown>(&[state(0), aud(0)]).unwrap();
        assert_eq!(s.usage().reserve_used, 931, "past the LocalOnly cap");
        reopen_same(s, &d.0, NODE, budgets);
    }

    /// Q9 (XO ruling (a); nv-stx Q-C3). PRESERVE: `Ok` with no reason at `normal` and at `warn`. DENY: at
    /// `mutation-floor` and at `recovery-floor` the status is `FullNoExporter` with the exact reason text, and an
    /// audited mutation is indeed refused. The entry is logged once per store, never per batch.
    #[test]
    fn ct_dep_85_audit_status_is_full_no_exporter_at_mutation_floor() {
        let warns = || STATUS_WARNS.with(Cell::get);
        let d = tmp("q9-normal");
        let s = Store::open_with_budgets(&d.0, NODE, SMALL).unwrap(); // a fresh directory: never contended
        assert_eq!(s.audit_tier(), Normal, "harness: fixture tier");
        assert_eq!(
            (s.audit_status(), s.audit_status().reason()),
            (AuditShareStatus::Ok, None)
        );
        let d = tmp("q9-warn");
        let s = at_audit(&d.0, SMALL, 899);
        assert_eq!(s.audit_tier(), Warn, "harness: fixture tier");
        assert_eq!(s.audit_status(), AuditShareStatus::Ok);
        let w0 = warns();
        let d = tmp("q9-floor");
        let mut s = at_audit(&d.0, SMALL, 900);
        assert_eq!(s.audit_tier(), MF, "harness: fixture tier");
        assert_eq!(s.audit_status(), AuditShareStatus::FullNoExporter);
        assert_eq!(
            s.audit_status().reason(),
            Some("audit share full, no exporter")
        );
        assert_refused(&mut s, &d.0, reserve_full, |s| s.append_batch(&[state(10)]));
        s.append::<Teardown>(&[state(10), aud(100 - HEADER_LEN)])
            .unwrap();
        s.append::<Teardown>(&[state(10), aud(10)]).unwrap();
        assert_eq!(s.audit_tier(), RF, "harness: fixture tier");
        assert_eq!(s.audit_status(), AuditShareStatus::FullNoExporter);
        assert_eq!(
            warns(),
            (w0.0 + 1, w0.1),
            "one warn on entry, none per batch"
        );
        let s = reopen_same(s, &d.0, NODE, SMALL);
        assert_eq!(s.audit_status(), AuditShareStatus::FullNoExporter);
        assert_eq!(warns(), (w0.0 + 2, w0.1), "a reopen logs its entry once");
    }

    // ---- t3c-1: the reserve cap counts only the reserve bytes a batch takes (SEAM-19 0.43; nv-stx #691 MED-1, LOW-1,
    // LOW-2 and the §7.8 LocalOnly shape ruling; CT-DEP-85, unit). Door events are `tier_event`'s byte-patched golden
    // vector, decoded by the codec.

    /// MED-1 (nv-stx #691): the cap applies only to a batch that takes reserve bytes. Fixture: the journal share full,
    /// a teardown left the reserve at 920 of 1,000 bytes (its own `mutation-floor`), the audit share at 1,532 of 2,000
    /// bytes (`warn`) with `normal -> warn` pending. DENY: a `LocalOnly` batch with state (the journal share is full,
    /// so its state takes reserve bytes) is `Budget` with nothing written. PRESERVE: the door event fits the audit
    /// share without a roll, so it takes no reserve bytes: it commits, the reserve is unchanged at 920 and nothing is
    /// pending (before t3c-1 it was `AuditReserveFull`, the cap judged on the reserve's tier alone).
    #[test]
    fn ct_dep_85_a_batch_taking_no_reserve_bytes_passes_the_cap() {
        let d = tmp("cap-zero-add");
        let budgets = Budgets {
            journal: 400,
            audit: 2000,
            reserve: 1000,
        };
        let mut s = at_audit(&d.0, budgets, 1500);
        fill_journal(&mut s);
        s.append::<Teardown>(&[state(920 - HEADER_LEN), aud(0)])
            .unwrap();
        let held = s.usage().reserve_used;
        assert_eq!(held, 920, "harness: fixture reserve");
        assert_eq!(
            tier_of(held, budgets.reserve),
            MF,
            "harness: the reserve at its floor"
        );
        assert_eq!(s.usage().audit_used, 1532, "harness: fixture audit share");
        assert_eq!(s.audit_tier(), Warn, "harness: fixture tier");
        assert_eq!(
            s.pending_crossing(),
            Some((Normal, Warn)),
            "harness: fixture pending"
        );
        for recs in [vec![state(0), aud(0)], vec![state(0)]] {
            assert_refused(&mut s, &d.0, budget, |s| {
                s.append::<LocalOnlyMutation>(&recs)
            });
        }
        let ev = tier_event(NODE, Normal, Warn, HJ);
        assert_eq!(frame_cost(ev.bytes()), 187, "harness: the event's frame");
        let n = logs(&d.0).len();
        s.append_audit_event(&ev).unwrap();
        assert_eq!(logs(&d.0).len(), n, "harness: no roll");
        assert_eq!(s.usage().reserve_used, held, "no reserve bytes taken");
        assert_eq!(s.usage().audit_used, 1532 + 187);
        assert_eq!(s.audit_tier(), Warn);
        assert_eq!(
            s.pending_crossing(),
            None,
            "the commit cleared the crossing"
        );
        assert_eq!(s.announced, Warn);
        let mut s = reopen_same(s, &d.0, NODE, budgets);
        assert_refused(&mut s, &d.0, budget, |s| {
            s.append::<LocalOnlyMutation>(&[state(0), aud(0)])
        });
    }

    /// The T2 fixture (nv-stx #691's roll edge; LOW-2 sizing): a fresh store of [`NODE`] whose one segment is `margin`
    /// bytes short of `SEGMENT_MAX`, whose journal share is exactly full, whose audit share holds 75,032 of 100,000
    /// bytes (`warn`, `normal -> warn` pending) and whose reserve holds 920 of 1,000 bytes (its own `mutation-floor`,
    /// and at most `reserve - 64`), put there by a teardown. The journal budget is the segment less `margin`, the
    /// reserve and the audit bytes, so two twins differ only in the journal budget and the filler, by the same delta.
    fn at_full_journal_roll(d: &Path, margin: u64) -> (Store, Budgets) {
        const HELD: u64 = 920;
        const AUDIT: u64 = 75_032;
        let budgets = Budgets {
            journal: SEGMENT_MAX - margin - HELD - AUDIT,
            audit: 100_000,
            reserve: 1000,
        };
        let mut s = Store::open_with_budgets(d, NODE, budgets).unwrap(); // a fresh directory: never contended
        let mut left = budgets.journal - s.usage().journal_used;
        while left > 0 {
            let n = if left > 60_000 {
                60_000u64.min(left - len_u64(HEADER_LEN))
            } else {
                left
            };
            s.append_batch(&[state(n as usize - HEADER_LEN)]).unwrap();
            left -= n;
        }
        assert_eq!(
            s.usage().journal_used,
            budgets.journal,
            "harness: the journal share is full"
        );
        charge_audit(&mut s, 75_000);
        s.append::<Teardown>(&[state(HELD as usize - HEADER_LEN), aud(0)])
            .unwrap();
        let u = s.usage();
        assert_eq!(
            (u.journal_used, u.audit_used, u.reserve_used),
            (budgets.journal + HELD, AUDIT, HELD),
            "harness: fixture shares"
        );
        assert_eq!(
            tier_of(HELD, budgets.reserve),
            MF,
            "harness: the reserve at its floor"
        );
        assert!(
            HELD + 64 <= budgets.reserve,
            "harness: held <= reserve - 64"
        );
        assert_eq!(s.audit_tier(), Warn, "harness: fixture tier");
        assert_eq!(
            s.pending_crossing(),
            Some((Normal, Warn)),
            "harness: fixture pending"
        );
        let segs = logs(d);
        assert_eq!(segs.len(), 1, "harness: one segment");
        assert_eq!(
            fs::metadata(&segs[0]).unwrap().len(),
            SEGMENT_MAX - margin,
            "harness: the segment margin"
        );
        (s, budgets)
    }

    /// nv-stx #691's edge: a roll's `JournalHeader` into a full journal share takes reserve bytes (its 64-byte charge),
    /// so the cap applies to the door event that needs the roll. DENY: with a 100-byte segment margin the 187-byte
    /// event must roll; the header takes the reserve from 920 to 984 bytes (within the reserve, so the floor arm
    /// decides), and the event is `AuditReserveFull` with nothing written, no segment created and the crossing still
    /// pending, also after a reopen. PRESERVE: the twin with a 200-byte margin (journal budget and filler 100 bytes
    /// smaller; the same reserve and tier) commits the event without a roll, the reserve unchanged.
    #[test]
    fn ct_dep_85_a_roll_header_into_a_full_journal_share_takes_reserve_bytes() {
        let ev = tier_event(NODE, Normal, Warn, HJ);
        let cost = frame_cost(ev.bytes());
        assert_eq!(cost, 187, "harness: the event's frame");
        let d = tmp("cap-roll-deny");
        let (mut s, budgets) = at_full_journal_roll(&d.0, 100);
        assert!(100 < cost, "harness: the event must roll");
        let held = s.usage().reserve_used;
        let spill = held + len_u64(HEADER_LEN) + 32;
        assert!(
            spill <= budgets.reserve,
            "harness: the over-size arm cannot decide"
        );
        assert!(
            !above_mutation_floor(tier_of(spill, budgets.reserve)),
            "harness: the floor arm refuses"
        );
        let tier = s.audit_tier();
        assert_refused(&mut s, &d.0, reserve_full, |s| s.append_audit_event(&ev));
        assert_eq!(logs(&d.0).len(), 1, "no segment appears");
        assert_eq!(s.pending_crossing(), Some((Normal, Warn)), "still pending");
        let mut s = reopen_same(s, &d.0, NODE, budgets);
        assert_refused(&mut s, &d.0, reserve_full, |s| s.append_audit_event(&ev));
        drop(s);
        let d = tmp("cap-roll-preserve");
        let (mut s, twin) = at_full_journal_roll(&d.0, 200);
        assert!(200 >= cost, "harness: the twin's event fits the segment");
        assert_eq!(
            twin.journal,
            budgets.journal - 100,
            "harness: the twin's delta"
        );
        assert_eq!(
            (s.usage().reserve_used, s.audit_tier()),
            (held, tier),
            "harness: the twins hold the same reserve and tier"
        );
        s.append_audit_event(&ev).unwrap();
        assert_eq!(logs(&d.0).len(), 1, "no roll");
        assert_eq!(s.usage().reserve_used, held, "no reserve bytes taken");
        assert_eq!(s.pending_crossing(), None);
        reopen_same(s, &d.0, NODE, twin);
    }

    /// #691 LOW-1: the door event's frame torn off the tail (2 bytes cut from the file's end, as recover.rs's
    /// `a_torn_final_frame_is_truncated_with_its_batch` does) is truncated at open with its batch, so the file is back
    /// to its length before the event, the frames are those before it, and the crossing is pending again with the same
    /// pair: the announced tier is re-derived, never persisted. PRESERVE: the same event commits once more and a reopen
    /// derives the same.
    #[test]
    fn ct_dep_85_a_truncated_tier_change_event_is_pending_again() {
        let d = tmp("door-torn");
        let mut s = at_floor_pending(&d.0);
        let path = logs(&d.0).pop().unwrap();
        let (len, frames) = (fs::metadata(&path).unwrap().len(), s.frames().to_vec());
        let ev = tier_event(NODE, Normal, RF, HJ);
        s.append_audit_event(&ev).unwrap();
        assert_eq!(s.pending_crossing(), None, "harness: the commit cleared it");
        assert_eq!(logs(&d.0), vec![path.clone()], "harness: no roll");
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            len + 187,
            "harness: the event's frame"
        );
        drop(s);
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(len + 187 - 2)
            .unwrap();
        let mut s = Store::open_settled_with(&d.0, NODE, SMALL).unwrap();
        assert_eq!(s.read_only(), None, "a torn tail is not damage");
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            len,
            "cut with its batch"
        );
        assert_eq!(s.frames(), frames.as_slice());
        assert!(!holds_tier_event(&s));
        assert_eq!(s.announced, Normal);
        assert_eq!(
            s.pending_crossing(),
            Some((Normal, RF)),
            "pending again, the same pair"
        );
        s.append_audit_event(&ev).unwrap();
        assert_eq!(s.pending_crossing(), None);
        reopen_same(s, &d.0, NODE, SMALL);
    }

    /// #691 LOW-2: a tier-changed event counts towards the announced tier only alone in its batch (both batch flags),
    /// as the door writes it. Hand-written segments (the raw writer of
    /// `ct_dep_08_a_flag_mismatch_on_disk_opens_read_only`) with the event `normal -> warn` and an audit share of 220
    /// bytes, so its 187 bytes put the share at `warn`. DENY:
    /// the event first (`batch_start`), last (`batch_end`) or in the middle (no batch flag) of a batch beside state
    /// records: the journal opens writable with every frame, announced stays `normal` and `normal -> warn` is pending.
    /// PRESERVE: the same frames with the state record and the event each alone in its batch: announced is `warn`,
    /// nothing is pending, and a reopen derives the same.
    #[test]
    fn ct_dep_85_an_event_not_alone_in_its_batch_never_counts() {
        let ev = tier_event(NODE, Normal, Warn, HJ);
        let budgets = Budgets {
            audit: 220,
            ..BUDGETS
        };
        assert_eq!(
            tier_of(frame_cost(ev.bytes()), budgets.audit),
            Warn,
            "harness: the event alone puts the share at warn"
        );
        let (start, end) = (FLAG_BATCH_START, FLAG_BATCH_END);
        let header = Frame {
            flags: 0,
            seq: 1,
            record_type: JOURNAL_HEADER,
            payload_version: 1,
            payload: header_payload(&NODE, 1),
        };
        let st = |seq: u64, flags: u16| Frame {
            flags,
            seq,
            record_type: 0x8013,
            payload_version: 1,
            payload: vec![0x11; 9],
        };
        let au = |seq: u64, flags: u16| Frame {
            flags: flags | FLAG_AUDIT,
            seq,
            record_type: AUDIT_RECORD,
            payload_version: 1,
            payload: ev.bytes().to_vec(),
        };
        let open = |tag: &str, frames: Vec<Frame>| -> (TmpDir, Store) {
            let d = tmp(tag);
            fs::create_dir_all(&d.0).unwrap();
            let mut all = vec![header.clone()];
            all.extend(frames);
            let b: Vec<u8> = all.iter().flat_map(|f| f.encode().unwrap()).collect();
            fs::write(d.0.join("log-0000000000000001.nvj"), &b).unwrap();
            let s = Store::open_settled_with(&d.0, NODE, budgets).unwrap();
            assert_eq!(s.read_only(), None, "{tag}: harness: a well-formed journal");
            assert_eq!(
                s.frames(),
                all.as_slice(),
                "{tag}: harness: every frame committed"
            );
            assert_eq!(s.audit_tier(), Warn, "{tag}: harness: fixture tier");
            (d, s)
        };
        for (what, frames) in [
            ("event-first", vec![au(2, start), st(3, end)]),
            ("event-last", vec![st(2, start), au(3, end)]),
            ("event-middle", vec![st(2, start), au(3, 0), st(4, end)]),
        ] {
            let (_d, s) = open(what, frames);
            assert_eq!(s.announced, Normal, "{what}: never counts");
            assert_eq!(
                s.pending_crossing(),
                Some((Normal, Warn)),
                "{what}: pending"
            );
        }
        let (d, s) = open("event-alone", vec![st(2, start | end), au(3, start | end)]);
        assert_eq!(s.announced, Warn, "alone in its batch, it counts");
        assert_eq!(s.pending_crossing(), None);
        reopen_same(s, &d.0, NODE, budgets);
    }

    /// nv-stx's §7.8 ruling: a `LocalOnly` batch carries at least one state record (audit-only bytes follow the audit
    /// class's own tier rules, so `LocalOnly` is no side door writing audit past the cap). DENY: a `LocalOnly` batch of
    /// one or two `0x0100` records is `Invalid` with the whole directory unchanged, rendered
    /// `MGT_LOCAL_PERSIST_FAILED`. PRESERVE: on the same store a `LocalOnly` batch with a state record and its audit
    /// record commits, and so does one with state only. At `mutation-floor` and `recovery-floor` (#698 MED-1, the check
    /// order): the audit-only batch is still `Invalid`, and its twin with a state record is `AuditReserveFull`.
    #[test]
    fn ct_dep_85_a_local_only_batch_without_state_is_invalid() {
        let persist = nv_stx_errors::registry::lookup_name("MGT_LOCAL_PERSIST_FAILED")
            .unwrap()
            .code();
        let d = tmp("local-only-shape");
        let mut s = Store::open_with_budgets(&d.0, NODE, SMALL).unwrap(); // a fresh directory: never contended
        assert_eq!(s.audit_tier(), Normal, "harness: fixture tier");
        for recs in [vec![aud(0)], vec![aud(0), aud(1)]] {
            assert_refused(&mut s, &d.0, invalid, |s| {
                s.append::<LocalOnlyMutation>(&recs)
            });
        }
        let e = s.append::<LocalOnlyMutation>(&[aud(0)]).unwrap_err();
        assert_eq!(e.code(PersistPhase::Append), persist);
        s.append::<LocalOnlyMutation>(&[state(0), aud(0)]).unwrap();
        s.append::<LocalOnlyMutation>(&[state(0)]).unwrap();
        reopen_same(s, &d.0, NODE, SMALL);
        // nv-stx's #698 MED-1: the shape check runs before the tier gate, so "at every tier" holds. At both floors the
        // audit-only LocalOnly batch is still `Invalid` (never `AuditReserveFull`), while its twin with a state record
        // at the same tier is refused by the tier gate; a shape check moved after the tier gate turns the DENY red
        for (used, tier) in [(900, MF), (1000, RF)] {
            let d = tmp("local-only-shape-floor");
            let mut s = at_audit(&d.0, SMALL, used);
            assert_eq!(s.audit_tier(), tier, "harness: fixture tier");
            for recs in [vec![aud(0)], vec![aud(0), aud(1)]] {
                assert_refused(&mut s, &d.0, invalid, |s| {
                    s.append::<LocalOnlyMutation>(&recs)
                });
            }
            let e = s.append::<LocalOnlyMutation>(&[aud(0)]).unwrap_err();
            assert_eq!(e.code(PersistPhase::Append), persist, "{tier:?}");
            assert_refused(&mut s, &d.0, reserve_full, |s| {
                s.append::<LocalOnlyMutation>(&[state(0), aud(0)])
            });
            reopen_same(s, &d.0, NODE, SMALL);
        }
    }

    // ---- Q9 measurement (XO ruling Q9 (a); plan §5.3 task 7, H3, MED-T3C-4, LOW-T3C-4): the real store at the product
    // BUDGETS, filled with mutations of the DEV-0 shape (one real state record and one real J1 audit event, both golden
    // vectors of independent references), until the first refusal. Each count is checked against an arithmetic oracle.

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The J1 golden events a mutation's batch may carry, as (name, bytes), by size: every J1 vector of the SEAM-18
    /// vectors file (`schemas/telemetry/fixtures/audit/audit-event.v1.vectors.txt`, reference `audit_ref.py`) that
    /// decodes and has a registered kind other than the door's (`tel.audit.reserve_tier_changed` is door-only, Q-C4
    /// (a)).
    pub(super) fn j1_mutation_events() -> Vec<(String, Vec<u8>)> {
        let path = format!(
            "{}/../../schemas/telemetry/fixtures/audit/audit-event.v1.vectors.txt",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let mut v: Vec<(String, Vec<u8>)> = text
            .lines()
            .filter_map(|l| l.strip_prefix("== "))
            .filter(|n| !n.starts_with("refuse-"))
            .filter_map(|n| {
                let (bytes, expect) = vector(n);
                let j1 = expect.iter().any(|l| l == "stream.stream_kind=4");
                let kind = expect.iter().find(|l| l.starts_with("kind="))?;
                let registered = !kind.starts_with("kind=unknown(")
                    && kind != "kind=tel.audit.reserve_tier_changed";
                (j1 && registered).then(|| {
                    assert!(decode(&bytes).is_ok(), "harness: {n} decodes");
                    (n.to_owned(), bytes)
                })
            })
            .collect();
        v.sort_by(|a, b| (a.1.len(), &a.0).cmp(&(b.1.len(), &b.0)));
        assert!(v.len() >= 3, "harness: J1 vectors {}", v.len());
        v
    }

    /// The golden state records this agent writes, as (name, record type, payload), by size: `0x8013 IdentityFloors`
    /// (`crates/nv-stx-identity/tests/vectors/identity-floors-v1.txt`, its `v-*` cases, reference
    /// `identity_floors_ref.py`), and the `0x8023` kind-4 claims and `0x8060` accounts
    /// (`crates/nv-stx-auth/tests/vectors/host-journal-auz-v1.txt`, its `accept` lines, reference
    /// `auz_host_journal_ref.py`), the records `identity_floors.rs` and `bootstrap_store.rs` write.
    pub(super) fn state_records() -> Vec<(String, u16, Vec<u8>)> {
        let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
        let floors = fs::read_to_string(format!(
            "{root}/crates/nv-stx-identity/tests/vectors/identity-floors-v1.txt"
        ))
        .unwrap();
        let auz = fs::read_to_string(format!(
            "{root}/crates/nv-stx-auth/tests/vectors/host-journal-auz-v1.txt"
        ))
        .unwrap();
        let mut v = Vec::new();
        let mut case = String::new();
        for l in floors.lines() {
            if let Some(c) = l.strip_prefix("[case ") {
                case = c.trim_end_matches(']').to_owned();
            } else if let Some(h) = l.strip_prefix("bytes=")
                && case.starts_with("v-")
            {
                v.push((format!("0x8013 {case}"), 0x8013, unhex(h)));
            }
        }
        for l in auz.lines() {
            let t: Vec<&str> = l.split_whitespace().collect();
            if t.first() != Some(&"accept") || t.len() < 5 {
                continue;
            }
            let ty = u16::from_str_radix(t[1], 16).unwrap();
            if ty == 0x8060 || (ty == 0x8023 && t[3].starts_with("k=4;")) {
                v.push((format!("{:#06x} {}", ty, t[2]), ty, unhex(t[t.len() - 1])));
            }
        }
        v.sort_by(|a, b| (a.2.len(), &a.0).cmp(&(b.2.len(), &b.0)));
        assert!(
            v.iter().any(|r| r.1 == 0x8013)
                && v.iter().any(|r| r.1 == 0x8023)
                && v.iter().any(|r| r.1 == 0x8060),
            "harness: the three record types"
        );
        v
    }

    /// One fill to the first refusal: (commits, the commit after which the audit share first reached
    /// `mutation-floor`, the refusal).
    fn fill(d: &Path, budgets: Budgets, recs: &[Rec]) -> (u64, Option<u64>, &'static str) {
        let mut s = Store::open_with_budgets(d, NODE, budgets).unwrap(); // a fresh directory: never contended
        let (mut commits, mut floor_at) = (0u64, None);
        loop {
            assert!(commits < 400_000, "harness: no refusal");
            match s.append_batch(recs) {
                Ok(_) => {
                    commits += 1;
                    if floor_at.is_none() && s.audit_tier() == MF {
                        floor_at = Some(commits);
                    }
                }
                Err(PersistError::Budget) => return (commits, floor_at, "Budget"),
                Err(PersistError::AuditReserveFull) => {
                    return (commits, floor_at, "AuditReserveFull");
                }
                Err(e) => panic!("batch {}: {e}", commits + 1),
            }
        }
    }

    /// Arithmetic oracle, audit share: the smallest n with (A − n × frame) × 100 ≤ pct × A, pct read from SEAM-18
    /// §3.9's `mutation-floor` row.
    fn oracle_audit(frame: u64) -> u64 {
        let pct = doc_free_percent("mutation-floor");
        (AUDIT_BUDGET * (100 - pct)).div_ceil(100 * frame)
    }

    /// Arithmetic oracle, journal share: the most batches whose `state`-byte frames fit the 4 MiB share beside one
    /// header per 1 MiB segment (a header frame is 55-59 bytes; 57 is used), when each batch is `state + audit` bytes.
    fn oracle_journal(state: u64, audit: u64) -> u64 {
        let per_segment = (SEGMENT_MAX - 57) / (state + audit);
        let used = |n: u64| n.div_ceil(per_segment).max(1) * 57 + n * state;
        let mut n = JOURNAL_BUDGET / state;
        while used(n) > JOURNAL_BUDGET {
            n -= 1;
        }
        n
    }

    /// Measures one pairing in three runs at once (each in its own directory and thread): the product BUDGETS (which
    /// limit refuses first, after how many mutations); the audit share alone widened four times (the journal share's
    /// limit); the journal share alone widened four times (the audit share's `mutation-floor`). Every share is charged
    /// only by its own record types, so a widened share leaves the other's count unchanged, and the product run must
    /// equal the smaller of the two exactly. Asserts each count within one batch of its oracle and prints the line the
    /// manifest quotes.
    #[allow(clippy::print_stdout)] // harness output: the Q9 numbers, quoted in the verification manifest
    fn measure(tag: &str, st: &(String, u16, Vec<u8>), au: &(String, Vec<u8>)) {
        let recs: Vec<Rec> = vec![(st.1, 1, st.2.clone()), (AUDIT_RECORD, 1, au.1.clone())];
        let (cs, ca) = (frame_cost(&st.2), frame_cost(&au.1));
        let run = |budgets: Budgets, what: &str| {
            let d = tmp(&format!("q9-{tag}-{what}"));
            fill(&d.0, budgets, &recs)
        };
        let (product, audit_wide, journal_wide) = std::thread::scope(|sc| {
            let p = sc.spawn(|| run(BUDGETS, "product"));
            let a = sc.spawn(|| {
                run(
                    Budgets {
                        audit: 4 * AUDIT_BUDGET,
                        ..BUDGETS
                    },
                    "audit-wide",
                )
            });
            let j = sc.spawn(|| {
                run(
                    Budgets {
                        journal: 4 * JOURNAL_BUDGET,
                        ..BUDGETS
                    },
                    "journal-wide",
                )
            });
            (p.join().unwrap(), a.join().unwrap(), j.join().unwrap())
        });
        assert_eq!(audit_wide.2, "Budget", "{tag}: the journal share binds");
        assert_eq!(
            journal_wide.2, "AuditReserveFull",
            "{tag}: the audit share binds"
        );
        assert_eq!(
            journal_wide.1,
            Some(journal_wide.0),
            "{tag}: refused right after the floor"
        );
        let (floor_at, journal_full_at) = (journal_wide.0, audit_wide.0);
        assert_eq!(
            product.0,
            floor_at.min(journal_full_at),
            "{tag}: the product run stops at the first limit"
        );
        assert_eq!(
            product.2,
            if floor_at <= journal_full_at {
                "AuditReserveFull"
            } else {
                "Budget"
            },
            "{tag}: the product run's refusal"
        );
        let (oa, oj) = (oracle_audit(ca), oracle_journal(cs, ca));
        assert!(
            floor_at.abs_diff(oa) <= 1,
            "{tag}: floor {floor_at}, oracle {oa}"
        );
        assert!(
            journal_full_at.abs_diff(oj) <= 1,
            "{tag}: journal {journal_full_at}, oracle {oj}"
        );
        let first_limit = if product.2 == "Budget" {
            "journal share"
        } else {
            "audit share (mutation-floor)"
        };
        println!(
            "Q9 {tag}: state {} ({} B frame) + audit {} ({} B frame): audit share at mutation-floor after {floor_at} \
             mutations (oracle {oa}); journal share full after {journal_full_at} (oracle {oj}); first: {first_limit} \
             after {}",
            st.0,
            cs,
            au.0,
            ca,
            floor_at.min(journal_full_at)
        );
    }

    /// Q9, the smallest state record with the smallest J1 event.
    #[test]
    fn q9_measurement_smallest_sizes() {
        let (st, au) = (state_records(), j1_mutation_events());
        measure("min", &st[0], &au[0]);
    }

    /// Q9, the median state record with the median J1 event.
    #[test]
    fn q9_measurement_median_sizes() {
        let (st, au) = (state_records(), j1_mutation_events());
        measure("median", &st[st.len() / 2], &au[au.len() / 2]);
    }

    /// Q9, the largest state record with the largest J1 event.
    #[test]
    fn q9_measurement_largest_sizes() {
        let (st, au) = (state_records(), j1_mutation_events());
        measure("max", &st[st.len() - 1], &au[au.len() - 1]);
    }

    /// Q9, the largest state record with the smallest J1 event: the pairing in which the journal share binds first
    /// (check-your-plan H3).
    #[test]
    fn q9_measurement_largest_state_smallest_event() {
        let (st, au) = (state_records(), j1_mutation_events());
        measure("cross", &st[st.len() - 1], &au[0]);
    }

    /// Q9, the second line (plan task 7; LOW-T3C-4): S4c-2d's refusal records (the `kind-local-only-refused` vector of
    /// this node, 283-byte frames) through `append_audit_event` alone, counted to `mutation-floor` and to the first
    /// refusal (`recovery-floor`), checked against the oracle. The time figure is an ESTIMATE under a stated model: one
    /// uid refused continuously at the ruled rate of one record per 60 s, nothing else written.
    #[test]
    #[allow(clippy::print_stdout)] // harness output: the Q9 numbers, quoted in the verification manifest
    fn q9_measurement_refusal_records() {
        let ev = restream("kind-local-only-refused", NODE, StreamKind::J1);
        let d = tmp("q9-refusals");
        let mut s = Store::open_with_budgets(&d.0, NODE, BUDGETS).unwrap(); // a fresh directory: never contended
        let (mut commits, mut floor_at) = (0u64, None);
        let refused = loop {
            assert!(commits < 100_000, "harness: no refusal");
            match s.append_audit_event(&ev) {
                Ok(_) => {
                    commits += 1;
                    if floor_at.is_none() && s.audit_tier() == MF {
                        floor_at = Some(commits);
                    }
                }
                Err(e) => break e,
            }
        };
        assert!(
            matches!(refused, PersistError::AuditReserveFull),
            "{refused}"
        );
        assert_eq!(s.audit_tier(), RF, "refused at recovery-floor");
        let floor_at = floor_at.unwrap();
        let frame = frame_cost(ev.bytes());
        let oa = oracle_audit(frame);
        let rf_pct = doc_free_percent("recovery-floor");
        let orf = (AUDIT_BUDGET * (100 - rf_pct)).div_ceil(100 * frame);
        assert!(floor_at.abs_diff(oa) <= 1, "floor {floor_at}, oracle {oa}");
        assert!(
            commits.abs_diff(orf) <= 1,
            "refused after {commits}, oracle {orf}"
        );
        println!(
            "Q9 refusal records: {frame} B frames: mutation-floor after {floor_at} (oracle {oa}), refused after \
             {commits} (oracle {orf}); ESTIMATE, one uid at one record per 60 s: {:.1} h to mutation-floor",
            floor_at as f64 / 60.0
        );
    }
}
