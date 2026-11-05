//! Audit reserve tiers (SEAM-18 §3.9): the one tier classifier every audit reserve uses (the host journal's audit
//! share, the node spool, the K1/V1/C1 stores). §3.9: "no service defines its own reserve threshold or reserve-full
//! code", so the thresholds live here and nowhere else.
//!
//! A tier is measured as the free fraction of the reserve's budget. The table's cells are inclusive at the lower tier:
//! `warn` is free ≤ 25 %, `mutation-floor` free ≤ 10 %, `recovery-floor` free ≤ 2 %, and `normal` is free > 25 %.

use super::proto::ReserveTier;

/// `warn` starts at this free percentage or below (§3.9 table, `warn` row).
pub const WARN_FREE_PERCENT: u8 = 25;
/// `mutation-floor` starts at this free percentage or below (§3.9 table, `mutation-floor` row).
pub const MUTATION_FLOOR_FREE_PERCENT: u8 = 10;
/// `recovery-floor` starts at this free percentage or below (§3.9 table, `recovery-floor` row).
pub const RECOVERY_FLOOR_FREE_PERCENT: u8 = 2;

/// The §3.9 tier of a reserve whose `budget` bytes hold `used` bytes.
///
/// `free = budget − used` (saturating: an overfull reserve has nothing free). The comparison is exact integer
/// arithmetic (`free × 100` against `percent × budget` in `u128`), so a threshold that is not a whole number of bytes
/// is never rounded. A budget of 0 has nothing free and is `RecoveryFloor`. Never returns `Unspecified`.
// SEAM-18 INV-TEL-02 OD-TEL-03: one classifier, so every reserve refuses A1 mutations at the same floors
// SEAM-18 INV-TEL-03: the floors are what keeps required audit from silently disappearing when a reserve fills
pub fn tier_of(used: u64, budget: u64) -> ReserveTier {
    let free = u128::from(budget.saturating_sub(used)).saturating_mul(100);
    let at = |percent: u8| u128::from(percent).saturating_mul(u128::from(budget));
    if free > at(WARN_FREE_PERCENT) {
        ReserveTier::Normal
    } else if free > at(MUTATION_FLOOR_FREE_PERCENT) {
        ReserveTier::Warn
    } else if free > at(RECOVERY_FLOOR_FREE_PERCENT) {
        ReserveTier::MutationFloor
    } else {
        ReserveTier::RecoveryFloor
    }
}
