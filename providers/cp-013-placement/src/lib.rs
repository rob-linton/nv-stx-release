//! `nv-stx-cp-013-placement`: CP-013 provider (static); implements SEAM-11.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! So far: [`LocalDevPlacement`], the `local-dev` allocation slice of DEV-0 (SEAM-11 §3.20, §9; WP-D0-15 task 5). It
//! proposes; `nv-stx-kernel`'s placement guard decides. [`pick_home`] (WP-D3-05 slice 1) scores which of the pools the
//! guard already admitted a write takes first. [`LocalDevPlacement`]'s relocation (WP-D3-05 slice 5) proposes the
//! node's other granted pool with the most room as the destination of moved slots.
#![forbid(unsafe_code)]

use nv_stx_topology::placement::{
    AllocationProposal, AllocationRequest, CLUSTER_REPAIR_RESERVE_PCT, NodeLifecycle, NodeView,
    OpaquePoolRef, POOL_HIGH_WATER_PCT, PlacementError, PlacementPolicy, PoolCapacityView,
    PoolState, ProposalRationale, ProtectionPolicyId, RelocationRequest, ScopedInventory,
    SlotTarget, WriteClass,
};

/// CP-013's `local-dev` planner: every slot on the one member, ready node's first granted, active pool that stays
/// below high-water after the request. It accepts `local-dev` only and never relocates (there is no second node).
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalDevPlacement;

/// The room `pool` keeps below its limit after `need` more bytes of `class`, in hundredths of a byte: high-water, or
/// its usable bytes for a class that [`WriteClass::may_use_repair_reserve`]. `None` when it does not fit; an unknown or
/// inconsistent size never fits.
fn room(pool: &PoolCapacityView, need: u64, class: WriteClass) -> Option<u128> {
    let used = pool.usable_bytes.checked_sub(pool.free_bytes)?;
    if pool.usable_bytes == 0 {
        return None;
    }
    // SEAM-11 INV-TOP-11 OD-TOP-11: repair and relocation may fill the repair reserve, up to usable
    let pct = if class.may_use_repair_reserve() {
        POOL_HIGH_WATER_PCT + CLUSTER_REPAIR_RESERVE_PCT
    } else {
        POOL_HIGH_WATER_PCT
    };
    let after = (u128::from(used) + u128::from(need)) * 100;
    (u128::from(pool.usable_bytes) * u128::from(pct)).checked_sub(after)
}

/// Whether `need` more bytes of `class` keep `pool` at or below its limit ([`room`]).
fn fits(pool: &PoolCapacityView, need: u64, class: WriteClass) -> bool {
    room(pool, need, class).is_some()
}

/// The bytes `req` asks for in all, or `InvalidRequest` when it asks for no slot or overflows.
fn needed(req: &AllocationRequest) -> Result<u64, PlacementError> {
    req.slot_bytes
        .checked_mul(u64::from(req.slots))
        .filter(|_| req.slots > 0)
        .ok_or(PlacementError::InvalidRequest)
}

/// The one member, ready node of `inv`, or `NotOneEligibleNode`.
fn one_node<'a>(inv: &ScopedInventory<'a>) -> Result<&'a NodeView, PlacementError> {
    // SEAM-11 INV-TOP-11: local-dev is one node; two eligible nodes or none is no proposal, never another shape
    let mut eligible = inv
        .snapshot
        .nodes
        .iter()
        .filter(|n| n.lifecycle == NodeLifecycle::Member && n.instance_ready);
    match (eligible.next(), eligible.next()) {
        (Some(node), None) => Ok(node),
        _ => Err(PlacementError::NotOneEligibleNode),
    }
}

/// Every slot of `req` on `pool` of `node`, as a proposal from `inv`.
fn on_pool(
    req: &AllocationRequest,
    inv: &ScopedInventory<'_>,
    node: &NodeView,
    pool: OpaquePoolRef,
) -> AllocationProposal {
    let slots = (0..req.slots)
        .map(|index| SlotTarget {
            index,
            node: node.node,
            pool,
            node_epoch: node.placement_epoch,
        })
        .collect();
    AllocationProposal {
        slots,
        topology_generation: inv.snapshot.generation,
        cluster_epoch: inv.cluster_epoch,
        rationale: ProposalRationale::SingleNodeLocalDev,
    }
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
        let need = needed(req)?;
        if inv.namespace_grants.namespace != req.namespace {
            return Err(PlacementError::GrantMismatch);
        }
        let node = one_node(inv)?;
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
        Ok(on_pool(req, inv, node, pool.pool))
    }

    /// WP-D3-05 slice 5 (§3.29; the destination S4.4's rebalance moves to): every slot of `req.current` moved together
    /// to one other pool of the one eligible node: an `Active` pool in the namespace's grants, holding none of the
    /// current slots, with room for the request under its class; the one with the most room left wins (the first in
    /// inventory order of equals). It proposes; the kernel guard validates the result as an allocation of `req.base`.
    fn propose_relocation(
        &self,
        req: &RelocationRequest,
        inv: &ScopedInventory<'_>,
    ) -> Result<AllocationProposal, PlacementError> {
        let base = &req.base;
        if base.policy.id != ProtectionPolicyId::LocalDev {
            return Err(PlacementError::UnsupportedPolicy);
        }
        let need = needed(base)?;
        if req.current.len() != usize::from(base.slots) {
            return Err(PlacementError::InvalidRequest);
        }
        if inv.namespace_grants.namespace != base.namespace {
            return Err(PlacementError::GrantMismatch);
        }
        let node = one_node(inv)?;
        // SEAM-11 INV-TOP-12: only this namespace's granted pools, and never a pool a moved slot is on now
        let mut candidates = inv
            .pools
            .iter()
            .filter(|p| {
                p.node == node.node
                    && p.state == PoolState::Active
                    && inv.namespace_grants.holds(&p.pool)
                    && !req.current.iter().any(|s| s.pool == p.pool)
            })
            .peekable();
        if candidates.peek().is_none() {
            return Err(PlacementError::NoEligiblePool);
        }
        // SEAM-11 INV-TOP-11 OD-TOP-11: a pool past its class limit after the move is no destination, never a fallback
        let pool = candidates
            .filter_map(|p| room(p, need, base.class).map(|r| (r, p.pool)))
            .min_by_key(|&(r, _)| std::cmp::Reverse(r))
            .map(|(_, pool)| pool)
            .ok_or(PlacementError::OverHighWater)?;
        Ok(on_pool(base, inv, node, pool))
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
