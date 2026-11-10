//! Ledger integration, minimal (SEAM-25 §3.7, §3.11): the attribution principal and the pure counter-checkpoint
//! position classifier of the §3.11 intake loop.
//!
//! [`checkpoint_position`] is the dedup and gap oracle for one producer's checkpoints in one namespace: given the
//! producer's cursor (`IntakeCursor` kind 2, §3.24) and a checkpoint's position, it says whether intake applies it,
//! skips it as a duplicate, holds it for its predecessor, opens a new epoch (with or without a `producer-restart` gap)
//! or records a `reset_seen` restart. It is pure: no clock, no I/O, no state. The producer tests use it as their
//! independent oracle, and task 2's `plan_batch` reuses it. Parts within a seq, the cumulative cross-check and the
//! interval rows are `plan_batch`'s.

use nv_stx_types::id::{PrincipalId, ProducerId};

/// Who a row is attributed to (§3.7). Producers write `Principal` or `Anonymous`; `Deleted` is the ledger's view of a
/// principal deleted after it was charged (INV-BIL-28).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum PrincipalRef {
    /// An authenticated principal.
    Principal(PrincipalId),
    /// An anonymous request.
    Anonymous,
    /// A principal deleted after it was charged; its rows stay.
    Deleted(PrincipalId),
}

/// `SeriesDelta.principal_kind` of a principal.
pub const PRINCIPAL_KIND_PRINCIPAL: u32 = 1;
/// `SeriesDelta.principal_kind` of an anonymous request.
pub const PRINCIPAL_KIND_ANONYMOUS: u32 = 2;

/// The SEAM-18 `ProducerEpoch` fields of a packed `boot_epoch` (`(boot_seq << 32) | boot_nonce`, §3.9).
#[must_use]
pub fn unpack_epoch(boot_epoch: u64) -> (u32, u32) {
    // SEAM-25 INV-BIL-03: the high half is boot_seq, the low half boot_nonce, so epochs order by boot_seq; each half
    // is 32 bits after the shift or mask, so neither conversion can fail
    let boot_seq = u32::try_from(boot_epoch >> 32).unwrap_or(u32::MAX);
    let boot_nonce = u32::try_from(boot_epoch & 0xFFFF_FFFF).unwrap_or(u32::MAX);
    (boot_seq, boot_nonce)
}

/// A producer's intake cursor in one namespace (`IntakeCursor` kind 2, §3.11/§3.24): its latest epoch and what was
/// applied in it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CheckpointCursor {
    /// The producer.
    pub producer: ProducerId,
    /// The latest epoch seen, packed.
    pub boot_epoch: u64,
    /// The last applied seq in that epoch.
    pub last_applied_seq: u64,
    /// `interval_end_ms` of the last applied checkpoint.
    pub last_interval_end_ms: i64,
    /// The last applied checkpoint carried `final`.
    pub final_seen: bool,
}

/// The position fields of one checkpoint.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CheckpointPosition {
    /// The producer.
    pub producer: ProducerId,
    /// Its packed epoch.
    pub boot_epoch: u64,
    /// Its seq.
    pub seq: u64,
    /// Its `interval_start_ms`.
    pub interval_start_ms: i64,
}

/// A `producer-restart` gap's span (§3.11).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GapSpan {
    /// The previous epoch's `last_interval_end_ms`.
    pub from_ms: i64,
    /// The new epoch's first `interval_start_ms`.
    pub to_ms: i64,
}

/// What intake does with a checkpoint (§3.11).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Position {
    /// `seq == last_applied_seq + 1` in the cursor's epoch (or seq 1 of a producer's first epoch): apply it.
    Apply,
    /// `seq ≤ last_applied_seq` in the cursor's epoch: already applied, skip it.
    Duplicate,
    /// A seq past the next one (or a new epoch not starting at 1): hold it until its predecessor or the epoch's end.
    Hold,
    /// seq 1 of a higher `boot_seq`: a new epoch. `gap` is the `producer-restart` gap when the previous epoch ended
    /// without `final`; `None` after a `final`.
    NewEpoch {
        /// The gap to record, if any.
        gap: Option<GapSpan>,
    },
    /// An equal or lower `boot_seq` with another nonce (lost producer state, SEAM-18 OD-TEL-11): a `producer-restart`
    /// gap with `reset_seen`.
    ResetSeen,
    /// The cursor belongs to another producer: the caller passed the wrong cursor.
    ForeignProducer,
}

/// The §3.11 classification of `ckpt` against the producer's cursor (`None`: the producer's first checkpoint in this
/// namespace).
#[must_use]
pub fn checkpoint_position(
    cursor: Option<&CheckpointCursor>,
    ckpt: &CheckpointPosition,
) -> Position {
    let Some(c) = cursor else {
        // the first epoch intake sees starts at seq 1; anything later waits for its predecessor
        return if ckpt.seq == 1 {
            Position::Apply
        } else {
            Position::Hold
        };
    };
    if c.producer != ckpt.producer {
        return Position::ForeignProducer;
    }
    if ckpt.boot_epoch == c.boot_epoch {
        // SEAM-25 INV-BIL-03: a checkpoint is applied once, by its durable position (producer, epoch, seq)
        return if ckpt.seq <= c.last_applied_seq {
            Position::Duplicate
        } else if c.last_applied_seq.checked_add(1) == Some(ckpt.seq) {
            Position::Apply
        } else {
            Position::Hold
        };
    }
    let (seq_now, _) = unpack_epoch(c.boot_epoch);
    let (seq_new, _) = unpack_epoch(ckpt.boot_epoch);
    if seq_new <= seq_now {
        // SEAM-25 INV-BIL-04: lost producer state is a recorded gap with reset_seen, never a merge into the old epoch
        return Position::ResetSeen;
    }
    if ckpt.seq != 1 {
        return Position::Hold;
    }
    // SEAM-25 INV-BIL-04: an epoch that ended without `final` leaves a visible producer-restart gap
    Position::NewEpoch {
        gap: (!c.final_seen).then_some(GapSpan {
            from_ms: c.last_interval_end_ms,
            to_ms: ckpt.interval_start_ms,
        }),
    }
}
