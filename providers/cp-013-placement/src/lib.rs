//! `nv-stx-cp-013-placement`: CP-013 provider (static); implements SEAM-11.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! So far: [`LocalDevPlacement`], the `local-dev` allocation slice of DEV-0 (SEAM-11 §3.20, §9; WP-D0-15 task 5). It
//! proposes; `nv-stx-kernel`'s placement guard decides.
#![forbid(unsafe_code)]

use nv_stx_topology::placement::{
    AllocationProposal, AllocationRequest, NodeLifecycle, POOL_HIGH_WATER_PCT, PlacementError,
    PlacementPolicy, PoolCapacityView, PoolState, ProposalRationale, ProtectionPolicyId,
    RelocationRequest, ScopedInventory, SlotTarget,
};

/// CP-013's `local-dev` planner: every slot on the one member, ready node's first granted, active pool that stays
/// below high-water after the request. It accepts `local-dev` only and never relocates (there is no second node).
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalDevPlacement;

/// Whether `need` more bytes keep `pool` at or below high-water. An unknown or inconsistent size never fits.
fn fits_below_high_water(pool: &PoolCapacityView, need: u64) -> bool {
    let Some(used) = pool.usable_bytes.checked_sub(pool.free_bytes) else {
        return false;
    };
    let after = u128::from(used) + u128::from(need);
    pool.usable_bytes > 0
        && after * 100 <= u128::from(pool.usable_bytes) * u128::from(POOL_HIGH_WATER_PCT)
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
        // SEAM-11 INV-TOP-11 OD-TOP-11: a pool past high-water after the request is no candidate, never a fallback
        let pool = candidates
            .find(|p| fits_below_high_water(p, need))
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

#[cfg(test)]
mod tests;
