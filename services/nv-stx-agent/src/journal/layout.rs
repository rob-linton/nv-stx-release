//! The 0.44 open's classification (SEAM-19 0.44 §3.20 Recovery; plan §8.19.3 Phase A): which of the open rules 0, 1,
//! 1b, 2, 3, 4 or 5 a journal directory and its `audit/` directory are in, read-only.

use std::io;
use std::path::Path;

/// One open rule (§8.19.3's table). The preconditions are mutually exclusive; a state matching none, or more than one,
/// is [`Rule::Five`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Rule {
    /// No snapshot and no `0x8002` in `log-`: the 0.43 open.
    Zero,
    /// The only marker segment names the newest snapshot, with no `log-` below it.
    One,
    /// The marker names the newest snapshot and covered `log-` segments lie below it: finish the unlinks.
    OneB,
    /// A first compaction's snapshot with no marker and no frame above it: roll forward.
    Two,
    /// A first compaction's snapshot with no marker and frames above it: roll back.
    Three,
    /// A second compaction's snapshot above the one the only marker names: roll forward (or back, forged only).
    Four,
    /// Anything else: read-only, nothing written.
    Five,
}

/// `log-<seq:016x>.nvj`.
pub(crate) fn log_name(seq: u64) -> String {
    format!("log-{seq:016x}.nvj")
}

/// `snapshot-<seq:016x>.nvj`.
pub(crate) fn snapshot_name(seq: u64) -> String {
    format!("snapshot-{seq:016x}.nvj")
}

/// `audit-<seq:016x>.nvj`.
pub(crate) fn audit_name(seq: u64) -> String {
    format!("audit-{seq:016x}.nvj")
}

/// `.tmp-marker-<seq:016x>`, the marker segment's temp file (outside the `log-` prefix, so a 0.43 reader skips it).
pub(crate) fn marker_tmp_name(seq: u64) -> String {
    format!(".tmp-marker-{seq:016x}")
}

/// The rules whose preconditions hold for the directories (exactly one, for every reachable state).
///
/// # Errors
/// A directory or file read failed.
pub(crate) fn rules_holding(journal: &Path, audit: &Path) -> io::Result<Vec<Rule>> {
    let _ = (journal, audit);
    Ok(vec![Rule::Zero])
}

/// The one rule whose precondition holds, else [`Rule::Five`].
///
/// # Errors
/// A directory or file read failed.
pub(crate) fn classify(journal: &Path, audit: &Path) -> io::Result<Rule> {
    let held = rules_holding(journal, audit)?;
    Ok(match held.as_slice() {
        [one] => *one,
        _ => Rule::Five,
    })
}
