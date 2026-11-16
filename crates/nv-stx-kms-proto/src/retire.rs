//! The timing constants of key-version retirement (S4.3; SEAM-03 rulings R-S43C1 and R-S43C1-c, SEAM-22 owner ruling
//! of 16 Nov 2026), shared by the KMS's RetireKey gate and storage's publication guard so both read one number.
//!
//! A version that stopped issuing at `s` (its `Active` → `DecryptOnly` time) can still be sealed under while a lease
//! granted before `s` lasts (at most [`LEASE_TTL_CEILING_MS`]), and a record sealed then can still publish while
//! storage's publication guard lets it: until its lease's local deadline + [`PUBLISH_GRACE_MS`], checked in a
//! publication whose commit lands within [`PUBLICATION_COMMIT_MAX_MS`]. The local deadline is anchored at the
//! request's first send, so it never trails the KMS's grant by more than one call ([`KMS_CALL_DEADLINE_MAX_MS`]),
//! plus [`CLOCK_RATE_SLACK_MS`] for clock rates. A census proves the version quiet only at or after
//! `s + RETIRE_QUIET_AFTER_MS`.

/// The longest lease any grant carries (SEAM-15 §3.11.3 `standard` revocation class `max_ttl`, 900 s), applied on top
/// of the domain policy: a policy cannot raise it.
pub const LEASE_TTL_CEILING_MS: u32 = 900_000;

/// `G`: how long after its DEK lease's local deadline a sealed record may still publish (R-S43C1-c).
pub const PUBLISH_GRACE_MS: u64 = 3_600_000;

/// `D`: the longest a guarded publication's metadata commit may take after the guard's check (R-S43C1-c).
pub const PUBLICATION_COMMIT_MAX_MS: u64 = 30_000;

/// The longest a KMS client call may wait (`Request.deadline_ms`); storage's `kms.call_deadline_ms` is bounded by it.
pub const KMS_CALL_DEADLINE_MAX_MS: u64 = 60_000;

/// Clock-rate allowance between the storage node's boot clock and the KMS's qualified time.
pub const CLOCK_RATE_SLACK_MS: u64 = 1_000;

/// `S` (R-S43C1-c): a local deadline can trail the KMS's issuance by up to one call, plus the clock-rate allowance.
pub const ISSUANCE_SLACK_MS: u64 = KMS_CALL_DEADLINE_MAX_MS + CLOCK_RATE_SLACK_MS;

/// SEAM-03's `MAX_SNAPSHOT_HOLD` (INV-MD-62, 300 s): a read snapshot opened just before the census can still read
/// for this long after it, so a retirement takes effect only this long after the census (R-S43C1-e). Storage asserts
/// it equals `nv_stx_metadata::authority::MAX_SNAPSHOT_HOLD`, which CP-019's census pin check uses.
pub const RETIRE_SNAPSHOT_HOLD_MS: u64 = 300_000;

/// The allowance between PD's TSO physical clock (which orders the census snapshot against other snapshots, and
/// times CP-019's broker leases) and trusted time, plus a snapshot's TSO-to-open latency (R-S43C1-e note). No SEAM-06
/// bound covers PD's clock, so this is an ASSUMPTION: PD TSO physical time within 1 s of trusted time (MINOR-LOG,
/// 16 Nov 2026). The census's own time uncertainty is not in it: storage reports the census's qualified upper bound
/// (`RewrapCensus.census_until_ms`) and the KMS waits from that.
pub const TSO_TRUSTED_SKEW_MS: u64 = 1_000;

/// The drift margin on top of the rest.
pub const RETIRE_DRIFT_MARGIN_MS: u64 = 1_000;

/// `ceiling + G + D + S + margin`: how long after a version stopped issuing a census may prove it quiet.
pub const RETIRE_QUIET_AFTER_MS: u64 = LEASE_TTL_CEILING_MS as u64
    + PUBLISH_GRACE_MS
    + PUBLICATION_COMMIT_MAX_MS
    + ISSUANCE_SLACK_MS
    + RETIRE_DRIFT_MARGIN_MS;

#[cfg(test)]
mod tests {
    use super::*;

    /// The quiet bound is exactly the named parts (R-S43C1-c: "assert the KMS bound from them").
    #[test]
    fn the_quiet_bound_is_the_sum_of_its_named_parts() {
        assert_eq!(
            RETIRE_QUIET_AFTER_MS,
            900_000 + 3_600_000 + 30_000 + (60_000 + 1_000) + 1_000
        );
        assert_eq!(
            ISSUANCE_SLACK_MS,
            KMS_CALL_DEADLINE_MAX_MS + CLOCK_RATE_SLACK_MS
        );
    }
}
