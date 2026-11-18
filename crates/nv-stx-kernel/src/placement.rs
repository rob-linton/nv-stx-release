//! The placement guard (SEAM-11 §3.20): the kernel's validation of a CP-013 proposal before any slot is used.
//! "Implemented in crates/nv-stx-kernel; never by a provider." Every check must pass; a failure rejects, never
//! weakens. This is the `local-dev` subset (WP-D0-15 task 5):
//! 1. the proposal's cluster epoch and topology generation, the request's placement generation and every slot's node
//!    epoch are current (equal; INV-TOP-41's compatibility rule is not evaluated);
//! 2. every slot's node is `Member` with a ready storage instance, and its pool is on that node and `Active`;
//! 3. the request's policy is the namespace's and one the kernel validates (`local-dev` only): `1..=n` slots, indexed
//!    in order, all on one node;
//! 4. approved racks, residency, media tiers and execution class: no input under `local-dev`, recorded
//!    [`CheckOutcome::NotApplicable`];
//! 5. each target pool stays at or below high-water ([`POOL_HIGH_WATER_PCT`]) after all its slots; a write class that
//!    may use the repair reserve (repair, migration: `WriteClass::may_use_repair_reserve`) may fill the reserve above
//!    it up to the pool's usable bytes, and past them is refused [`PlacementReject::ReserveExhausted`];
//! 6. the request is the namespace's own and every slot's pool is in the namespace's grants.

use nv_stx_topology::placement::{
    AllocationProposal, AllocationRequest, CLUSTER_REPAIR_RESERVE_PCT, CheckOutcome,
    NamespacePlacement, NodeLifecycle, OpaquePoolRef, POOL_HIGH_WATER_PCT, PlacementGuard,
    PlacementReject, PoolState, ProtectionPolicyId, TopologySnapshot, ValidatedPlacement,
};

/// The kernel's [`PlacementGuard`].
#[derive(Clone, Copy, Debug, Default)]
pub struct KernelPlacementGuard;

impl PlacementGuard for KernelPlacementGuard {
    fn validate(
        &self,
        p: &AllocationProposal,
        req: &AllocationRequest,
        now: &TopologySnapshot,
        ns: &NamespacePlacement,
    ) -> Result<ValidatedPlacement, PlacementReject> {
        // SEAM-11 INV-TOP-12: providers only propose; nothing is placed until every check below passes
        current(p, req, now, ns)?;
        eligible(p, now)?;
        feasible(p, req, ns)?;
        below_high_water(p, req, now)?;
        own_grants(p, req, ns)?;
        Ok(ValidatedPlacement {
            slots: p.slots.clone(),
            policy: req.policy,
            label: req.policy.id.label(),
            topology_generation: now.generation,
            cluster_epoch: now.cluster_epoch,
            check_4: CheckOutcome::NotApplicable,
        })
    }
}

/// Check 1.
fn current(
    p: &AllocationProposal,
    req: &AllocationRequest,
    now: &TopologySnapshot,
    ns: &NamespacePlacement,
) -> Result<(), PlacementReject> {
    // SEAM-11 INV-TOP-15: one authoritative epoch for new allocations; a proposal under an old one is rejected
    if p.cluster_epoch != now.cluster_epoch {
        return Err(PlacementReject::StaleClusterEpoch);
    }
    if p.topology_generation != now.generation {
        return Err(PlacementReject::StaleTopologyGeneration);
    }
    if req.placement_generation != ns.generation {
        return Err(PlacementReject::StalePlacementGeneration);
    }
    for s in &p.slots {
        let node = now.node(&s.node).ok_or(PlacementReject::UnknownNode)?;
        // SEAM-11 INV-TOP-15: a fenced node's old placement epoch never receives a slot
        if s.node_epoch != node.placement_epoch {
            return Err(PlacementReject::StaleNodeEpoch);
        }
    }
    Ok(())
}

/// Check 2.
fn eligible(p: &AllocationProposal, now: &TopologySnapshot) -> Result<(), PlacementReject> {
    for s in &p.slots {
        let node = now.node(&s.node).ok_or(PlacementReject::UnknownNode)?;
        if node.lifecycle != NodeLifecycle::Member {
            return Err(PlacementReject::NodeNotMember);
        }
        if !node.instance_ready {
            return Err(PlacementReject::InstanceNotReady);
        }
        let pool = now
            .pool(&s.pool)
            .filter(|pool| pool.node == s.node)
            .ok_or(PlacementReject::UnknownPool)?;
        // SEAM-11 INV-TOP-12: a draining, read-only, degraded or failed pool takes no new slot
        if pool.state != PoolState::Active {
            return Err(PlacementReject::PoolNotActive);
        }
    }
    Ok(())
}

/// Check 3.
fn feasible(
    p: &AllocationProposal,
    req: &AllocationRequest,
    ns: &NamespacePlacement,
) -> Result<(), PlacementReject> {
    if req.policy != ns.default_policy {
        return Err(PlacementReject::PolicyMismatch);
    }
    let in_order = p
        .slots
        .iter()
        .enumerate()
        .all(|(i, s)| usize::from(s.index) == i);
    if req.slots == 0 || p.slots.len() != usize::from(req.slots) || !in_order {
        return Err(PlacementReject::SlotMismatch);
    }
    match req.policy.id {
        ProtectionPolicyId::LocalDev => {
            // SEAM-11 INV-TOP-11: local-dev is one node; slots on a second node are rejected, never re-labelled
            let first = p.slots.first().map(|s| s.node);
            if p.slots.iter().any(|s| Some(s.node) != first) {
                return Err(PlacementReject::NotOneNode);
            }
            Ok(())
        }
        // a policy this kernel cannot evaluate is never accepted
        _ => Err(PlacementReject::PolicyMismatch),
    }
}

/// Check 5.
fn below_high_water(
    p: &AllocationProposal,
    req: &AllocationRequest,
    now: &TopologySnapshot,
) -> Result<(), PlacementReject> {
    // SEAM-11 INV-TOP-11 OD-TOP-11: repair and relocation may fill the repair reserve up to usable; every other class
    // stops at high-water
    let (pct, reject) = if req.class.may_use_repair_reserve() {
        (
            POOL_HIGH_WATER_PCT + CLUSTER_REPAIR_RESERVE_PCT,
            PlacementReject::ReserveExhausted,
        )
    } else {
        (POOL_HIGH_WATER_PCT, PlacementReject::OverHighWater)
    };
    let mut seen: Vec<OpaquePoolRef> = Vec::with_capacity(1);
    for s in &p.slots {
        if seen.contains(&s.pool) {
            continue;
        }
        seen.push(s.pool);
        let pool = now.pool(&s.pool).ok_or(PlacementReject::UnknownPool)?;
        let slots = p.slots.iter().filter(|t| t.pool == s.pool).count();
        let need = u128::from(req.slot_bytes) * slots as u128;
        // free above usable is an inconsistent view: no capacity is assumed from it
        let used = pool
            .usable_bytes
            .checked_sub(pool.free_bytes)
            .ok_or(reject)?;
        let limit = u128::from(pool.usable_bytes) * u128::from(pct);
        // SEAM-11 INV-TOP-11 OD-TOP-11: a pool past its limit (80%, or usable for the reserve) takes no new slot
        if pool.usable_bytes == 0 || (u128::from(used) + need) * 100 > limit {
            return Err(reject);
        }
    }
    Ok(())
}

/// Check 6.
fn own_grants(
    p: &AllocationProposal,
    req: &AllocationRequest,
    ns: &NamespacePlacement,
) -> Result<(), PlacementReject> {
    if req.namespace != ns.namespace || ns.grants.namespace != ns.namespace {
        return Err(PlacementReject::NamespaceMismatch);
    }
    // SEAM-11 INV-TOP-12: a slot only on the namespace's own grants, never on another namespace's allocation
    if p.slots.iter().any(|s| !ns.grants.holds(&s.pool)) {
        return Err(PlacementReject::PoolNotGranted);
    }
    Ok(())
}
