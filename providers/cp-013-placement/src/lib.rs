//! `nv-stx-cp-013-placement`: CP-013 provider (static); implements SEAM-11.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! So far: [`LocalDevPlacement`], the `local-dev` allocation slice of DEV-0 (SEAM-11 §3.20, §9; WP-D0-15 task 5). It
//! proposes; `nv-stx-kernel`'s placement guard decides. [`pick_home`] (WP-D3-05 slice 1) scores which of the pools the
//! guard already admitted a write takes first.
#![forbid(unsafe_code)]

use nv_stx_topology::placement::{
    AllocationProposal, AllocationRequest, CLUSTER_REPAIR_RESERVE_PCT, NodeLifecycle,
    POOL_HIGH_WATER_PCT, PlacementError, PlacementPolicy, PoolCapacityView, PoolState,
    ProposalRationale, ProtectionPolicyId, RelocationRequest, ScopedInventory, SlotTarget,
    WriteClass,
};

/// CP-013's `local-dev` planner: every slot on the one member, ready node's first granted, active pool that stays
/// below high-water after the request. It accepts `local-dev` only and never relocates (there is no second node).
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalDevPlacement;

/// Whether `need` more bytes of `class` keep `pool` at or below its limit: high-water, or its usable bytes for a class
/// that [`WriteClass::may_use_repair_reserve`]. An unknown or inconsistent size never fits.
fn fits(pool: &PoolCapacityView, need: u64, class: WriteClass) -> bool {
    let Some(used) = pool.usable_bytes.checked_sub(pool.free_bytes) else {
        return false;
    };
    // SEAM-11 INV-TOP-11 OD-TOP-11: repair and relocation may fill the repair reserve, up to usable
    let pct = if class.may_use_repair_reserve() {
        POOL_HIGH_WATER_PCT + CLUSTER_REPAIR_RESERVE_PCT
    } else {
        POOL_HIGH_WATER_PCT
    };
    let after = u128::from(used) + u128::from(need);
    pool.usable_bytes > 0 && after * 100 <= u128::from(pool.usable_bytes) * u128::from(pct)
}

impl PlacementPolicy for LocalDevPlacement {
    fn propose_allocation(
        &self,
        req: &AllocationRequest,
        inv: &ScopedInventory<'_>,
    ) -> Result<AllocationProposal, PlacementError> {
        if req.policy.id != ProtectionPolicyId::LocalDev {
            return Err(PlacementError::UnsupportedPolicy);
        }
        let need = req
            .slot_bytes
            .checked_mul(u64::from(req.slots))
            .filter(|_| req.slots > 0)
            .ok_or(PlacementError::InvalidRequest)?;
        if inv.namespace_grants.namespace != req.namespace {
            return Err(PlacementError::GrantMismatch);
        }
        // SEAM-11 INV-TOP-11: local-dev is one node; two eligible nodes or none is no proposal, never another shape
        let mut eligible = inv
            .snapshot
            .nodes
            .iter()
            .filter(|n| n.lifecycle == NodeLifecycle::Member && n.instance_ready);
        let (Some(node), None) = (eligible.next(), eligible.next()) else {
            return Err(PlacementError::NotOneEligibleNode);
        };
        // SEAM-11 INV-TOP-12: the planner proposes only from its scoped inventory, here this namespace's grants
        let mut candidates = inv
            .pools
            .iter()
            .filter(|p| {
                p.node == node.node
                    && p.state == PoolState::Active
                    && inv.namespace_grants.holds(&p.pool)
            })
            .peekable();
        if candidates.peek().is_none() {
            return Err(PlacementError::NoEligiblePool);
        }
        // SEAM-11 INV-TOP-11 OD-TOP-11: a pool past its limit after the request is no candidate, never a fallback
        let pool = candidates
            .find(|p| fits(p, need, req.class))
            .ok_or(PlacementError::OverHighWater)?;
        let slots = (0..req.slots)
            .map(|index| SlotTarget {
                index,
                node: node.node,
                pool: pool.pool,
                node_epoch: node.placement_epoch,
            })
            .collect();
        Ok(AllocationProposal {
            slots,
            topology_generation: inv.snapshot.generation,
            cluster_epoch: inv.cluster_epoch,
            rationale: ProposalRationale::SingleNodeLocalDev,
        })
    }

    fn propose_relocation(
        &self,
        _req: &RelocationRequest,
        _inv: &ScopedInventory<'_>,
    ) -> Result<AllocationProposal, PlacementError> {
        // one node: there is nowhere to move a slot to
        Err(PlacementError::RelocationUnsupported)
    }
}

/// The near-best band, in percent of the best headroom: pools at or above `100 - NEAR_BEST_BAND_PCT` percent of it
/// share the home rotation (SEAM-11 §3.21 `near_best_band_pct`, MVP §12 L895, applied to pool headroom).
pub const NEAR_BEST_BAND_PCT: u8 = 10;

/// What a [`HomePick`] was based on.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HomeBasis {
    /// The rotation over the known, active pools whose headroom after the write is within the near-best band.
    Headroom,
    /// No pool's capacity is known and has room below high-water: the plain rotation over every pool.
    RoundRobin,
}

/// The pool a write takes first, as an index into the caller's pools.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HomePick {
    /// The index, below the `n` given to [`pick_home`] (0 when `n` is 0).
    pub index: usize,
    /// What it was based on.
    pub basis: HomeBasis,
}

/// The bytes `pool` keeps below high-water after `need` more, or `None` when it is no candidate: not active, of
/// unknown or inconsistent size, or past high-water after the write.
fn headroom(pool: &PoolCapacityView, need: u64) -> Option<u128> {
    if pool.state != PoolState::Active || pool.usable_bytes == 0 {
        return None;
    }
    let used = pool.usable_bytes.checked_sub(pool.free_bytes)?;
    let high = u128::from(pool.usable_bytes) * u128::from(POOL_HIGH_WATER_PCT) / 100;
    high.checked_sub(u128::from(used) + u128::from(need))
}

/// Filter-then-score (WP-D3-05 task 1) over `n` pools a write may already use: the pool it takes first. `view(i)` is
/// pool `i`'s capacity as last read, `None` when unknown or stale. The candidates are the active pools with room for
/// `need` below high-water; among those whose headroom is within [`NEAR_BEST_BAND_PCT`] of the best, the first at or
/// after `cursor % n` wins. With no candidate, `cursor % n`: the plain rotation. Pure and deterministic; `view` is
/// called at most `2n` times.
pub fn pick_home(
    n: usize,
    view: impl Fn(usize) -> Option<PoolCapacityView>,
    need: u64,
    cursor: usize,
) -> HomePick {
    let start = cursor % n.max(1);
    let score = |i: usize| view(i).and_then(|p| headroom(&p, need));
    // SEAM-11 INV-TOP-27: a pool whose capacity is unknown or stale is never counted as room
    let Some(best) = (0..n).filter_map(score).max() else {
        return HomePick {
            index: start,
            basis: HomeBasis::RoundRobin,
        };
    };
    let floor = best * u128::from(100 - NEAR_BEST_BAND_PCT);
    let index = (0..n)
        .map(|k| (start + k) % n)
        .find(|&i| score(i).is_some_and(|h| h * 100 >= floor))
        .unwrap_or(start);
    HomePick {
        index,
        basis: HomeBasis::Headroom,
    }
}

#[cfg(test)]
mod tests;
