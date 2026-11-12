//! SEAM-21 §3.7.2-§3.7.5 escrow arithmetic for slice 2 (`logical_total_bytes` per bucket): pure, no I/O.
//!
//! Slice 2 keeps one `UsageCounterShard` per limited bucket (`S = 1`, inside OD-ADM-07's range 1..=64; owner ruling
//! R2): the shard's counters are the scope's totals, so no allowance slice and no rebalance exist. The ceiling is the
//! bucket's `Max(n)` read from its limits document at W1 and carried to the commit (E8), never re-read there.
//!
//! Every function here is one step of the mode-T protocol (OD-ADM-02) on the counters a CP-019 transaction read for
//! update; the caller writes the result back in that same transaction (INV-ADM-03: no read-only headroom check
//! guards). `committed` never goes below zero: with `S = 1` a free larger than the counted usage can only be bytes
//! stored before the limit was set (slice 2's known gap F5), which were never counted, so they are not credited.

/// One shard's counters (`S = 1`: the bucket's totals).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShardCounts {
    /// Committed usage.
    pub committed: u64,
    /// Open reservations.
    pub reserved: u64,
}

/// Why a step refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscrowRefusal {
    /// The ceiling cannot admit the amount (`ADM_QUOTA_EXCEEDED`; SEAM-21 §6.1 row 1).
    Exceeded,
    /// The shard holds less reserved than the reservation names: a broken record, refused rather than repaired.
    Inconsistent,
}

/// The net stock change of publishing `new_len` bytes where `replaced` bytes stop counting: an unversioned overwrite
/// replaces the current version (`Some(len)`, SEAM-21 §3.6); a new key, or a versioned bucket, replaces nothing
/// (`None`).
#[must_use]
pub fn net_delta(new_len: u64, replaced: Option<u64>) -> i128 {
    i128::from(new_len) - i128::from(replaced.unwrap_or(0))
}

/// `committed + reserved + pending + amount <= ceiling`, with no overflow (an overflow never fits).
fn within(s: ShardCounts, pending: u64, amount: u64, ceiling: u64) -> bool {
    s.committed
        .checked_add(s.reserved)
        .and_then(|t| t.checked_add(pending))
        .and_then(|t| t.checked_add(amount))
        .is_some_and(|t| t <= ceiling)
}

/// The growth part of `delta`: 0 for a net change at or below zero.
fn growth(delta: i128) -> u64 {
    if delta <= 0 {
        0
    } else {
        u64::try_from(delta).unwrap_or(u64::MAX)
    }
}

/// Whether a PUT of net change `delta` fits beside `pending` in-process bytes (the one-sync hold's check, owner ruling
/// R6). A net change at or below zero always fits (OD-ADM-06: only growth is blocked, INV-ADM-11).
#[must_use]
pub fn fits(s: ShardCounts, pending: u64, delta: i128, ceiling: u64) -> bool {
    let g = growth(delta);
    g == 0 || within(s, pending, g, ceiling)
}

/// W1 (§3.7.5 `reserve`): reserves the growth of `delta` against `ceiling`, counting `pending` in-process bytes.
/// Returns the new counters and the amount reserved (0 for a net change at or below zero, which writes no
/// reservation: OD-ADM-06).
///
/// # Errors
/// [`EscrowRefusal::Exceeded`] when `committed + reserved + pending + growth > ceiling`; nothing is debited.
pub fn reserve(
    s: ShardCounts,
    pending: u64,
    delta: i128,
    ceiling: u64,
) -> Result<(ShardCounts, u64), EscrowRefusal> {
    let amount = growth(delta);
    if amount == 0 {
        return Ok((s, 0));
    }
    // SEAM-21 INV-ADM-03: the check and the debit are one step on the counters read for update
    if !within(s, pending, amount, ceiling) {
        return Err(EscrowRefusal::Exceeded);
    }
    Ok((
        ShardCounts {
            committed: s.committed,
            reserved: s.reserved.saturating_add(amount),
        },
        amount,
    ))
}

/// `committed` moved by `d`, floored at zero and saturating at `u64::MAX`.
fn apply(committed: u64, d: i128) -> u64 {
    if d >= 0 {
        committed.saturating_add(u64::try_from(d).unwrap_or(u64::MAX))
    } else {
        committed.saturating_sub(u64::try_from(d.unsigned_abs()).unwrap_or(u64::MAX))
    }
}

/// E8 for a durable reservation (§3.7.5 `commit_reservation`): `reserved -= r`, `committed += d`. A net change
/// larger than what was reserved (an overwrite whose replaced version shrank since W1) is rechecked against `ceiling`
/// on the same counters (INV-ADM-11).
///
/// # Errors
/// [`EscrowRefusal::Inconsistent`] when the shard holds less than `r` reserved; [`EscrowRefusal::Exceeded`] when the
/// excess over `r` does not fit.
pub fn commit_reserved(
    s: ShardCounts,
    d: i128,
    r: u64,
    ceiling: u64,
) -> Result<ShardCounts, EscrowRefusal> {
    let reserved = s
        .reserved
        .checked_sub(r)
        .ok_or(EscrowRefusal::Inconsistent)?;
    let out = ShardCounts {
        committed: apply(s.committed, d),
        reserved,
    };
    if d > i128::from(r) && !within(out, 0, 0, ceiling) {
        return Err(EscrowRefusal::Exceeded);
    }
    Ok(out)
}

/// E8 for a PUT admitted in process (the one-sync hold, owner ruling R6, or its crash replay): `committed += d`. It
/// never refuses: the in-process gate admitted it, and the hold is dropped only after this commit.
#[must_use]
pub fn commit_local(s: ShardCounts, d: i128) -> ShardCounts {
    ShardCounts {
        committed: apply(s.committed, d),
        reserved: s.reserved,
    }
}

/// A released reservation (§3.7.4 `Reserved -> Released`): `reserved -= r`, floored at zero.
#[must_use]
pub fn release(s: ShardCounts, r: u64) -> ShardCounts {
    ShardCounts {
        committed: s.committed,
        reserved: s.reserved.saturating_sub(r),
    }
}

/// A free (a DELETE of `len` counted bytes): `committed -= len`, floored at zero.
#[must_use]
pub fn free(s: ShardCounts, len: u64) -> ShardCounts {
    ShardCounts {
        committed: s.committed.saturating_sub(len),
        reserved: s.reserved,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn c(committed: u64, reserved: u64) -> ShardCounts {
        ShardCounts {
            committed,
            reserved,
        }
    }

    /// DENY: growth past the ceiling, pending bytes included, is refused with nothing debited; an overflow never
    /// fits. ALLOW: growth up to the ceiling exactly, and any net change at or below zero (no reservation).
    #[test]
    fn reserve_admits_up_to_the_ceiling_counting_pending() {
        assert_eq!(reserve(c(40, 10), 0, 50, 100), Ok((c(40, 60), 50)));
        assert_eq!(reserve(c(40, 10), 1, 50, 100), Err(EscrowRefusal::Exceeded));
        assert_eq!(reserve(c(40, 10), 0, 51, 100), Err(EscrowRefusal::Exceeded));
        assert_eq!(
            reserve(c(u64::MAX, 0), 0, 1, u64::MAX),
            Err(EscrowRefusal::Exceeded)
        );
        // Max(0) admits nothing that grows (INV-ADM-16)
        assert_eq!(reserve(c(0, 0), 0, 1, 0), Err(EscrowRefusal::Exceeded));
        // over the ceiling already (a lowering): a shrink or an equal overwrite is admitted, unreserved
        assert_eq!(reserve(c(500, 0), 0, 0, 100), Ok((c(500, 0), 0)));
        assert_eq!(reserve(c(500, 0), 0, -7, 100), Ok((c(500, 0), 0)));
        assert!(fits(c(40, 10), 0, 50, 100));
        assert!(!fits(c(40, 10), 1, 50, 100));
        assert!(fits(c(500, 0), 9, -1, 100));
    }

    /// ALLOW: the reservation converts (committed += d, reserved -= r), a shrink lands below r, a PUT that grew less
    /// than reserved. DENY: an excess over r that no longer fits; a shard holding less than r.
    #[test]
    fn commit_converts_and_rechecks_only_the_excess() {
        assert_eq!(commit_reserved(c(40, 60), 50, 50, 100), Ok(c(90, 10)));
        assert_eq!(commit_reserved(c(40, 50), 20, 50, 100), Ok(c(60, 0)));
        assert_eq!(commit_reserved(c(40, 0), -30, 0, 100), Ok(c(10, 0)));
        // the replaced version shrank after W1: the growth over the reservation must still fit
        assert_eq!(
            commit_reserved(c(95, 0), 10, 0, 100),
            Err(EscrowRefusal::Exceeded)
        );
        assert_eq!(commit_reserved(c(90, 0), 10, 0, 100), Ok(c(100, 0)));
        assert_eq!(
            commit_reserved(c(40, 10), 50, 50, 100),
            Err(EscrowRefusal::Inconsistent)
        );
    }

    /// The in-process path, release and free never refuse and never go below zero (F5: uncounted bytes are never
    /// credited).
    #[test]
    fn local_release_and_free_floor_at_zero() {
        assert_eq!(commit_local(c(10, 5), 7), c(17, 5));
        assert_eq!(commit_local(c(10, 5), -70), c(0, 5));
        assert_eq!(release(c(10, 5), 5), c(10, 0));
        assert_eq!(release(c(10, 5), 9), c(10, 0));
        assert_eq!(free(c(10, 5), 4), c(6, 5));
        assert_eq!(free(c(10, 5), 40), c(0, 5));
        assert_eq!(net_delta(10, Some(4)), 6);
        assert_eq!(net_delta(10, None), 10);
        assert_eq!(net_delta(0, Some(u64::MAX)), -i128::from(u64::MAX));
    }
}
