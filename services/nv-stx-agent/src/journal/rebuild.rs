//! The in-place rebuild of a host journal that is `ReadOnly(AfterIoError)` (WP-D1-18 S2.18; SEAM-17 §3.19 Journal
//! rebuild row: "From the last valid snapshot and readable frames; never resets identity or floors"). A restart of
//! nv-stx-agent is the documented first remedy: its open runs exactly this recovery. The rebuild is the in-place
//! alternative, under the SEAM-19 owner's rulings Q2 (a)-(f) (nv-stx, 12 November 2026):
//!
//! - **Plan** ([`Store::rebuild_plan`], Phase A only, nothing written): only `AfterIoError` is rebuildable (a journal
//!   damaged at open stays a refusal, Q1: a later slice). The files must classify as rule 0 or 1 with a writable live
//!   scan, no compaction left to finish, and committed frames equal to the acknowledged frames this store holds; a
//!   complete batch past them is refused (d). The audit share must be below `recovery-floor`, where the rebuild's own
//!   audit record is refused.
//! - **Cut** (b): the torn tail is cut back to the last acknowledged frame boundary through a fresh descriptor:
//!   `ftruncate`, `fdatasync` of the file, `fsync` of the directory; temporary files of a failed roll go the same way.
//!   Any failure leaves the journal `ReadOnly(AfterIoError)` with nothing appended.
//! - **Verify** (c), (d), (e): after the cut, Phase A runs again on fresh reads, and the journal is reopened on fresh
//!   descriptors (a; the `journal.lock` description is kept, duplicated: it never saw the error, and letting it go
//!   would open a window for a second writer). Every acknowledged frame's seq and CRC must be read back equal, nothing
//!   may lie past them, and the identity, floors and recovery-policy frames and the node must be byte-identical. Any
//!   difference keeps the old store, `ReadOnly`.
//! - **Audit** (f): exactly one audit record, the caller's, as the first append on the reopened journal. One refused
//!   before its write leaves the journal `ReadOnly(AfterIoError)` again (nothing appended, nothing acknowledged).
//!
//! What a rebuild drops is only what was never acknowledged; it is reported, never silent.

use std::ops::Bound;

use super::*;

/// The record types a rebuild must leave byte-identical (SEAM-17 §3.19 "never resets identity or floors"): `0x8012`
/// `RecoveryPolicy`, `0x8013` `IdentityFloors`, `0x8023` `EnrollmentClaim` (the activation claim and its node realm) and
/// `0x8050` the development-mode records the floors' mode reading folds.
const PRESERVED: [u16; 4] = [0x8012, 0x8013, 0x8023, 0x8050];
/// `0x8013` `IdentityFloors` (SEAM-19 §3.20 registry).
const IDENTITY_FLOORS: u16 = 0x8013;

/// Why a rebuild is not possible now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RebuildRefusal {
    /// The journal takes appends: nothing to rebuild.
    JournalWritable,
    /// Read-only for damage (not after an I/O error), or the files diverge from the acknowledged frames.
    Damaged,
    /// The files hold a complete batch past the acknowledged frames: the restart's replay decides it (SEAM-20
    /// INV-ERR-13).
    UnacknowledgedFramesDurable,
    /// An interrupted compaction is left for the open to finish.
    CompactionPending,
    /// The audit share is at `recovery-floor`, where the rebuild's audit record is refused.
    AuditFloor,
    /// A journal file or directory could not be read.
    Unreadable,
}

/// The cut of the live run's last segment: its name's seq, the acknowledged boundary in it (its whole length when
/// nothing is torn: the cut then only makes the length durable) and whether nothing in it was ever whole (a roll whose
/// own `JournalHeader` is torn), so it goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cut {
    seq: u64,
    at: u64,
    remove: bool,
}

/// What Phase A found (nothing written).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RebuildPlan {
    /// `None`: an apply would rebuild.
    pub(crate) refusal: Option<RebuildRefusal>,
    /// The store's read-only reason now.
    pub(crate) read_only: Option<ReadOnlyReason>,
    /// The open rule Phase A picked; `None` when the files were not read.
    pub(crate) open_rule: Option<Rule>,
    /// The newest snapshot's seq (0: none).
    pub(crate) snapshot_seq: u64,
    /// The acknowledged frames kept, and the last one's seq (0: none).
    pub(crate) records: u64,
    pub(crate) last_seq: u64,
    /// The seq of the last `0x8013` frame.
    pub(crate) floors_seq: Option<u64>,
    /// The unacknowledged tail the cut removes, and the whole frames it holds.
    pub(crate) truncated_bytes: u64,
    pub(crate) unacknowledged_frames: u64,
    /// Temporary files of a failed roll, both directories.
    pub(crate) temporary_files: u64,
    cut: Option<Cut>,
    journal_tmps: Vec<String>,
    audit_tmps: Vec<String>,
}

/// Why an apply did not complete. Every variant leaves the store `ReadOnly`.
#[derive(Debug)]
pub(crate) enum RebuildError {
    /// The plan refuses (nothing done).
    Refused(RebuildRefusal),
    /// (b) failed: the cut or its syncs (nothing appended).
    Cut(io::Error),
    /// (c), (d) or (e) failed after the cut: the check that failed (nothing appended).
    Verify(&'static str),
    /// (f) failed: the audit record was not written. `Io` is an unknown outcome; any other refusal wrote nothing.
    Audit(PersistError),
}

impl std::fmt::Display for RebuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(r) => write!(f, "refused: {r:?}"),
            Self::Cut(e) => write!(f, "the cut failed: {e}"),
            Self::Verify(w) => write!(f, "the reopened journal failed {w}"),
            Self::Audit(e) => write!(f, "the audit record was not written: {e}"),
        }
    }
}

/// A completed rebuild: its plan and the seq of its audit record.
#[derive(Debug)]
pub(crate) struct Rebuilt {
    pub(crate) plan: RebuildPlan,
    pub(crate) audit_seq: u64,
}

impl ReadOnlyReason {
    /// The snake_case name `POST /v1/recovery/journal/rebuild` reports.
    pub(crate) fn wire_name(&self) -> &'static str {
        match self {
            Self::Scan(_) => "corruption",
            Self::BadSegmentName(_) => "bad_segment_name",
            Self::AfterIoError => "after_io_error",
            Self::Layout(_) => "layout",
            Self::Snapshot { .. } => "snapshot",
            Self::SnapshotCoverage => "snapshot_coverage",
            Self::Audit { .. } => "audit",
            Self::OrphanUnproven(_) => "orphan_unproven",
        }
    }
}

/// The open rule's text form (`0`, `1`, `1b`, `2`, `3`, `4`, `5`).
pub(crate) fn rule_name(r: Rule) -> &'static str {
    match r {
        Rule::Zero => "0",
        Rule::One => "1",
        Rule::OneB => "1b",
        Rule::Two => "2",
        Rule::Three => "3",
        Rule::Four => "4",
        Rule::Five => "5",
    }
}

/// The committed frames of `a` as [`Store::load`] composes them: the newest snapshot's kept frames, then the live run
/// without its marker.
fn committed(a: &layout::Analysis) -> Vec<Frame> {
    let mut v = Vec::new();
    if let Some(s) = a.s_new
        && let Some((_, Ok(scan))) = a.snapshots.get(&s)
    {
        v.extend(scan.kept.iter().cloned());
    }
    v.extend(
        a.live
            .frames
            .iter()
            .filter(|f| f.record_type != TOMBSTONE)
            .cloned(),
    );
    v
}

/// SEAM-19 owner ruling Q2 (c): each frame's seq and CRC equal. The encoded bytes carry the header and payload CRCs,
/// so equal bytes at an equal seq are equal CRCs; a frame that does not encode is never equal.
fn same_frames(a: &[Frame], b: &[Frame]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| {
            x.seq == y.seq && matches!((x.encode(), y.encode()), (Ok(p), Ok(q)) if p == q)
        })
}

/// The frames of the [`PRESERVED`] types, in order.
fn preserved(frames: &[Frame]) -> Vec<Frame> {
    frames
        .iter()
        .filter(|f| PRESERVED.contains(&f.record_type))
        .cloned()
        .collect()
}

/// The whole frames in `tail`, from its start.
fn whole_frames(tail: &[u8]) -> u64 {
    let mut n = 0u64;
    let mut off = 0usize;
    while let Some(rest) = tail.get(off..) {
        match nv_stx_journal::frame::decode(rest) {
            nv_stx_journal::frame::Decoded::Ok(_, len) if len > 0 => {
                n = n.saturating_add(1);
                off = off.saturating_add(len);
            }
            _ => break,
        }
    }
    n
}

/// Why the files `a` describe are not a clean rule-0 or rule-1 journal the open would only load: `None` when they are.
fn not_clean(a: &layout::Analysis) -> Option<RebuildRefusal> {
    match a.rule() {
        Rule::Zero | Rule::One => {}
        Rule::Five => return Some(RebuildRefusal::Damaged),
        Rule::OneB | Rule::Two | Rule::Three | Rule::Four => {
            return Some(RebuildRefusal::CompactionPending);
        }
    }
    if a.live.state != State::Writable {
        return Some(RebuildRefusal::Damaged);
    }
    // the open would unlink an older snapshot, or run its orphan pass over an audit- file above T
    let orphans = a
        .audits
        .range((Bound::Excluded(a.t), Bound::Unbounded))
        .next()
        .is_some();
    if a.snapshots.len() > 1 || orphans {
        return Some(RebuildRefusal::CompactionPending);
    }
    None
}

/// SEAM-19 owner ruling Q2 (b): the cut through a fresh descriptor, then the temporary files, each followed by its
/// syncs. Every step ticks a failpoint first.
fn cut(dir: &Path, audit: &Path, p: &RebuildPlan) -> io::Result<()> {
    if let Some(c) = p.cut {
        let path = dir.join(log_name(c.seq));
        tick("rebuild.truncate")?;
        let f = OpenOptions::new().write(true).open(&path)?;
        f.set_len(c.at)?;
        tick("rebuild.fdatasync")?;
        if failpoint::fault(failpoint::Fault::RebuildDataSync) {
            return Err(io::Error::other("failpoint: EIO on the cut's fdatasync"));
        }
        f.sync_data()?;
        drop(f);
        if c.remove {
            // its own JournalHeader was never whole: the segment holds nothing acknowledged, so it goes
            tick("rebuild.unlink")?;
            fs::remove_file(&path)?;
        }
        tick("rebuild.dirsync")?;
        sync_dir(dir)?;
    }
    for (d, tmps) in [(dir, &p.journal_tmps), (audit, &p.audit_tmps)] {
        if tmps.is_empty() {
            continue;
        }
        for n in tmps {
            tick("rebuild.tmp.unlink")?;
            fs::remove_file(d.join(n))?;
        }
        tick("rebuild.tmp.dirsync")?;
        sync_dir(d)?;
    }
    Ok(())
}

impl Store {
    /// Phase A of a rebuild (module doc): what an apply would keep and cut, or why it would refuse. Reads the files;
    /// writes nothing.
    pub(crate) fn rebuild_plan(&self) -> RebuildPlan {
        let mut p = RebuildPlan {
            refusal: None,
            read_only: self.read_only.clone(),
            open_rule: None,
            snapshot_seq: self.snapshot_seq,
            records: len_u64(self.frames.len()),
            last_seq: self.frames.last().map_or(0, |f| f.seq),
            floors_seq: self
                .frames
                .iter()
                .rev()
                .find(|f| f.record_type == IDENTITY_FLOORS)
                .map(|f| f.seq),
            truncated_bytes: 0,
            unacknowledged_frames: 0,
            temporary_files: 0,
            cut: None,
            journal_tmps: Vec::new(),
            audit_tmps: Vec::new(),
        };
        let refuse = |mut p: RebuildPlan, r| {
            p.refusal = Some(r);
            p
        };
        match &self.read_only {
            None => return refuse(p, RebuildRefusal::JournalWritable),
            Some(ReadOnlyReason::AfterIoError) => {}
            // SEAM-17 INV-MGT-32: a journal damaged at open is never rewritten here (owner ruling Q1: a later slice)
            Some(_) => return refuse(p, RebuildRefusal::Damaged),
        }
        // SEAM-18 INV-TEL-02: the rebuild's audit-only record is refused at recovery-floor, so the rebuild is refused
        // before anything is cut
        if self.audit_tier() == ReserveTier::RecoveryFloor {
            return refuse(p, RebuildRefusal::AuditFloor);
        }
        let a = match layout::analyse(&self.dir, &self.audit_dir) {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(
                    f.errno_class = ?e.kind(),
                    "host journal rebuild: the files could not be read; nothing is cut"
                );
                return refuse(p, RebuildRefusal::Unreadable);
            }
        };
        p.open_rule = Some(a.rule());
        p.journal_tmps.clone_from(&a.journal_tmps);
        p.audit_tmps.clone_from(&a.audit_tmps);
        p.temporary_files = len_u64(a.journal_tmps.len().saturating_add(a.audit_tmps.len()));
        if let Some(r) = not_clean(&a) {
            return refuse(p, r);
        }
        if let Some((i, at)) = a.live.truncate
            && let Some(l) = a.logs.get(a.live_from.saturating_add(i))
        {
            let tail = l.bytes.get(at..).unwrap_or_default();
            p.cut = Some(Cut {
                seq: l.seq,
                at: len_u64(at),
                remove: at == 0,
            });
            p.truncated_bytes = len_u64(tail.len());
            p.unacknowledged_frames = whole_frames(tail);
        } else if let Some(l) = a.logs.last() {
            // nothing torn: the cut still syncs the last segment at its length before any append (ruling Q2 (b)), so a
            // retry after a failed cut's fdatasync makes the earlier truncation durable
            p.cut = Some(Cut {
                seq: l.seq,
                at: len_u64(l.bytes.len()),
                remove: false,
            });
        }
        // owner ruling Q2 (d): nothing complete past the acknowledged frames; a complete batch the store never
        // acknowledged is the restart replay's to decide (SEAM-20 INV-ERR-13)
        let disk = committed(&a);
        if !same_frames(&disk, &self.frames) {
            let acked = self.frames.len();
            let prefix = disk.len() > acked
                && disk
                    .get(..acked)
                    .is_some_and(|d| same_frames(d, &self.frames));
            return refuse(
                p,
                if prefix {
                    RebuildRefusal::UnacknowledgedFramesDurable
                } else {
                    RebuildRefusal::Damaged
                },
            );
        }
        p
    }

    /// Rebuilds a `ReadOnly(AfterIoError)` journal in place and writes `ev` as the first append on the reopened
    /// journal (module doc, rulings (a)-(f)).
    ///
    /// # Errors
    /// [`RebuildError`]; the store stays `ReadOnly` after every one.
    pub(crate) fn rebuild(&mut self, ev: &DecodedAuditEvent) -> Result<Rebuilt, RebuildError> {
        let plan = self.rebuild_plan();
        if let Some(r) = plan.refusal {
            return Err(RebuildError::Refused(r));
        }
        // the lock's open file description is kept (it never saw the error); the reopened store holds a duplicate
        let lock = self._lock.try_clone().map_err(RebuildError::Cut)?;
        // owner ruling Q2 (b): cut back to the acknowledged boundary, durably, before any append
        if let Err(e) = cut(&self.dir, &self.audit_dir, &plan) {
            tracing::error!(
                f.errno_class = ?e.kind(),
                "host journal rebuild: the cut failed; the journal stays read-only and nothing is appended"
            );
            return Err(RebuildError::Cut(e));
        }
        // owner ruling Q2 (c), (d): read back on fresh reads after the cut; the open must have nothing left to do
        let after = layout::analyse(&self.dir, &self.audit_dir)
            .map_err(|_| RebuildError::Verify("(c) the read-back after the cut"))?;
        if not_clean(&after).is_some()
            || after.live.truncate.is_some()
            || !after.journal_tmps.is_empty()
            || !after.audit_tmps.is_empty()
        {
            return Err(RebuildError::Verify("(d) the cut files' classification"));
        }
        if !same_frames(&committed(&after), &self.frames) {
            return Err(RebuildError::Verify(
                "(c) the acknowledged frames' seq and CRC",
            ));
        }
        // owner ruling Q2 (a): the reopened journal reads and appends through descriptors of its own
        let mut new =
            Self::open_locked(&self.dir, &self.audit_dir, self.node_id, self.budgets, lock)
                .map_err(|_| RebuildError::Verify("(a) the reopen"))?;
        new.segment_max = self.segment_max;
        if new.read_only.is_some() {
            return Err(RebuildError::Verify("(a) the reopen"));
        }
        if !same_frames(&new.frames, &self.frames) {
            return Err(RebuildError::Verify("(c) the reopened frames' seq and CRC"));
        }
        // owner ruling Q2 (e): identity, floors and recovery policy byte-identical
        if new.node_id != self.node_id
            || !same_frames(&preserved(&new.frames), &preserved(&self.frames))
        {
            return Err(RebuildError::Verify(
                "(e) the identity, floors and recovery policy",
            ));
        }
        new.observe();
        // the armed failpoints are the node's, not the file's: the reopened store keeps the registry handle, so a fault
        // armed before the rebuild still fires after it (S2.13 review MED)
        #[cfg(feature = "dev-failpoints")]
        {
            new.failpoints = self.failpoints.take();
        }
        let old = std::mem::replace(self, new);
        drop(old);
        tracing::warn!(
            f.truncated_bytes = plan.truncated_bytes,
            f.unacknowledged_frames = plan.unacknowledged_frames,
            f.last_seq = plan.last_seq,
            "host journal rebuild: reopened in place; writing its audit record"
        );
        // owner ruling Q2 (f): exactly one audit record, the first append on the reopened journal
        match self.append_audit_event(ev) {
            Ok(audit_seq) => Ok(Rebuilt { plan, audit_seq }),
            Err(PersistError::Io(e)) => Err(RebuildError::Audit(PersistError::Io(e))),
            Err(e) => {
                // nothing was written: the rebuild is not acknowledged, so the journal goes back to read-only
                self.read_only = Some(ReadOnlyReason::AfterIoError);
                Err(RebuildError::Audit(e))
            }
        }
    }
}
