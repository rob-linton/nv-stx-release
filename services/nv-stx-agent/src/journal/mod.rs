//! The NVJ1 host installation journal (SEAM-19 §3.20, the only definition of its bytes; WP-D0-04 task 3).
//!
//! The frame codec, its CRC-32C, the recovery scan and the `JournalHeader` payload are `nv-stx-journal`'s, the one
//! NVJ1 codec of the agent and the root core updater (SEAM-01 0.48, INV-WS-61); this module keeps no copy. Here is the
//! durable store ([`store`]: one `fdatasync` per batch before any acknowledgement, segment roll by temp file, `fsync`,
//! rename and directory `fsync`, `MGT_LOCAL_PERSIST_FAILED` before a write and `ERR_OUTCOME_UNKNOWN` after a failed
//! write or sync); its first caller is the bootstrap store (`bootstrap_store`, WP-D0-05 S4b).
//!
//! Budgets (t3a): the store holds three shares of the 16 MiB state budget, journal 4 MiB, audit 6 MiB and reserve
//! 1 MiB, charged by record type (`0x0100` frames to the audit share, everything else to the journal share) with the
//! file sum bounded by their total. The audit share follows the SEAM-18 §3.9 tiers through
//! `nv_stx_telemetry::audit::reserve::tier_of`, checked before any side effect: at `mutation-floor` and
//! `recovery-floor` only recovery batches (teardown, recovery identity, break-glass) are admitted, and every other
//! mutation is refused with `TEL_AUDIT_RESERVE_FULL`. A batch's class follows from its operation's type, never from a
//! caller flag. `LocalOnly`, teardown and recovery batches may spill into the reserve (SEAM-17 §3.13.1); a `LocalOnly`
//! batch that takes reserve bytes is refused if the reserve's own tier after it would be `mutation-floor` or worse, and
//! one that takes none passes the cap (MED-4, SEAM-19 0.42; #691 MED-1, SEAM-19 0.43). A `LocalOnly` batch carries at
//! least one state record.
//!
//! Audit events outside a mutation (t3b; SEAM-19 0.41, interim until t3c's compaction moves them to `audit-` with
//! their seq): `Store::append_audit_event` writes one codec-checked SEAM-18 J1 event scoped to this node as a one-frame
//! batch (both batch flags, bit1) in the current `log-` segment, charged to the audit share only, admitted up to
//! `mutation-floor` and refused at `recovery-floor`; it is the only path for an audit event not tied to a mutation.
//! An ordinary batch of `0x0100` records alone is also an audit-only write but is refused at both floors, so the only
//! audit-only writes admitted at a floor are that one-frame event plus the tier-change door.
//! A recovery-class batch must carry its own `0x0100` record and a state record. The recovery scan makes a frame
//! whose bit1 disagrees with its type `ReadOnly`.
//!
//! The tier-change door (t3c-0; SEAM-19 0.42): the store decides from its own tier of the audit share whether a
//! crossing is pending (the announced tier, derived from the committed frames at open and after every commit, never
//! persisted, differs from the current one). `Store::append_audit_event` admits the agent's
//! `tel.audit.reserve_tier_changed` event only while a crossing is pending and its from/to and reserve match it, at
//! every tier, using the reserve under the same cap (a roll's header into a full journal share counts as reserve bytes
//! taken); a tier-changed event enters the journal only through the door, and only one alone in its batch moves the
//! announced tier (SEAM-19 0.43).
//! `Store::audit_status` reports the Q9 "audit share full, no exporter" status.
//!
//! Compaction (SEAM-19 0.44): `Store::compact` folds under the owners of `fold::FOLD_ELIGIBLE`, moves the covered
//! audit frames to `audit-` byte for byte, writes a snapshot and the `log-` marker segment and unlinks the covered
//! segments; the open classifies the directories (`layout`, rules 0-5) before it acts.
//!
//! Not yet in scope: group commit, the product caller of `Store::compact` (WP-D0-05 S4c-2d), the journal-share status
//! and the readiness surface for the Q9 status, the R0/R1 trim of `audit-` files.
//!
//! SEAM-19 INV-DEP-09: a mutation whose state or audit record cannot be persisted is rejected, and read-only
//! diagnosis remains. Recovery never resets state: a damaged journal becomes `ReadOnly`, never empty.
// On-disk journal bytes are untrusted at recovery: the parser must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub(crate) mod fold;
pub(crate) mod layout;
#[cfg(test)]
pub(crate) mod old_reader;
pub(crate) mod store;

use std::io;
use std::path::Path;

use nv_stx_journal::frame::{Decoded, JOURNAL_HEADER, decode};
use nv_stx_journal::header::header_payload;

/// The `NodeId` bytes the agent's journal under `state_root` was written for (`state_root/journal`, the
/// [`store::Store::open_agent`] layout), read before the journal is opened, because opening it needs them: the node of
/// the first `log-` segment whose leading frame is a `JournalHeader` that re-encodes byte for byte from that node and
/// its seq (`nv_stx_journal::header::header_payload`, the one codec). `None` when no segment exists: a node never
/// activated.
///
/// # Errors
/// An I/O error reading the directories; `InvalidData` when segments exist but none starts with such a header. That is
/// damage, never a fresh node (SEAM-19 INV-DEP-09: recovery never resets state).
pub(crate) fn recorded_node(state_root: &Path) -> io::Result<Option<[u8; 16]>> {
    let a = layout::analyse(&state_root.join("journal"), &state_root.join("audit"))?;
    if a.logs.is_empty() && a.snapshots.is_empty() {
        return Ok(None);
    }
    for log in &a.logs {
        if let Decoded::Ok(f, _) = decode(&log.bytes) {
            if f.record_type != JOURNAL_HEADER {
                continue;
            }
            // map(3) {1: format, 2: bytes(16) node, 3: seq}: the node starts after `a3 01 <fmt> 02 50`
            let node = f
                .payload
                .get(5..21)
                .and_then(|b| <[u8; 16]>::try_from(b).ok());
            if let Some(node) = node
                && header_payload(&node, f.seq) == f.payload
            {
                return Ok(Some(node));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "journal segments exist but none starts with a JournalHeader",
    ))
}
