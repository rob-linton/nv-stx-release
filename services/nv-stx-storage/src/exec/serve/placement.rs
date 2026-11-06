//! WP-D0-15 task 5 (SEAM-11 §3.20, §3.14): the data path writes into a namespace's allocation on the open pool only
//! once CP-013 has proposed it under `local-dev` and the kernel placement guard has validated the proposal. A refused
//! allocation takes no write (its namespace's PUTs find no store scope) and stays readable: at high-water new
//! allocation stops, the data does not vanish. A refusal of the pool itself (checks 1, 2 and 5) refuses every
//! allocation on it. The one-node status is `HaClaim::None`.
//!
//! The gate sits here, after `open` and the `ALLOC.desc` scan, because the request's namespace and its grant (check 6)
//! are known only from the pool's own descriptors, which are read only after `open`'s full verification (SEAM-04
//! INV-PF-10).
//!
//! PILOT, named: no TOP record source exists yet (SEAM-03 infrastructure families 0x07-0x09), so the bed's snapshot is
//! the single member at the first topology generation, cluster epoch, node epoch and placement generation, the pool
//! `Active` once opened, and its capacity is the pool root's `statvfs`. The proposal and the validation read the same
//! snapshot, so in this build checks 1, 2 and 6 hold by construction and check 5 (capacity) is the live one; the
//! tests below drive the others by changing the snapshot between proposal and validation.

use std::path::Path;

use nv_stx_cp_013_placement::LocalDevPlacement;
use nv_stx_kernel::placement::KernelPlacementGuard;
use nv_stx_object_io::pipeline::engine::EngineLimits;
use nv_stx_topology::placement::{
    AllocationRequest, NamespaceGrantView, NamespacePlacement, NodeLifecycle, NodeView,
    OpaqueNamespaceRef, OpaquePoolRef, PlacementError, PlacementGuard, PlacementPolicy,
    PlacementReject, PoolCapacityView, PoolState, ProtectionPolicyId, ProtectionPolicyRef,
    ScopedInventory, TopologySnapshot, WriteClass, ha_claim,
};
use nv_stx_types::generation::{
    ClusterEpoch, NodePlacementEpoch, PlacementGeneration, TopologyGeneration,
};
use nv_stx_types::id::NodeId;

use super::Allocation;

/// One slot asks for one whole record of the product PUT path: the least a namespace needs room for.
const SLOT_BYTES: u64 = EngineLimits::DEFAULT.record_size;

/// `local-dev`, catalogue v1 revision 1 (SEAM-11 §3.12).
const LOCAL_DEV: ProtectionPolicyRef = ProtectionPolicyRef {
    id: ProtectionPolicyId::LocalDev,
    revision: 1,
};

/// The one-node bed's topology: this node the single member, ready, and the opened pool `Active` with its capacity.
fn local_snapshot(
    node: NodeId,
    pool: OpaquePoolRef,
    usable_bytes: u64,
    free_bytes: u64,
) -> TopologySnapshot {
    // SEAM-11 INV-TOP-12 OD-TOP-09: DEV-0's single-member membership; the first generations until TOP records exist
    TopologySnapshot {
        generation: TopologyGeneration::FIRST,
        cluster_epoch: ClusterEpoch::FIRST,
        nodes: vec![NodeView {
            node,
            lifecycle: NodeLifecycle::Member,
            instance_ready: true,
            placement_epoch: NodePlacementEpoch::FIRST,
        }],
        pools: vec![PoolCapacityView {
            pool,
            node,
            state: PoolState::Active,
            usable_bytes,
            free_bytes,
        }],
    }
}

/// Why one allocation is not used.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// CP-013 made no proposal.
    Proposal(PlacementError),
    /// The kernel guard rejected CP-013's proposal.
    Guard(PlacementReject),
}

/// CP-013's proposal for one slot of `a`'s namespace on `pool`, made from `seen`, and the kernel's verdict on it
/// against `now`. The namespace's one grant is the pool its allocation lies on.
fn place_one(
    seen: &TopologySnapshot,
    now: &TopologySnapshot,
    pool: OpaquePoolRef,
    a: &Allocation,
) -> Result<(), Refusal> {
    let namespace = OpaqueNamespaceRef::new(a.namespace);
    let grants = NamespaceGrantView {
        namespace,
        pools: vec![pool],
    };
    let req = AllocationRequest {
        namespace,
        placement_generation: PlacementGeneration::FIRST,
        policy: LOCAL_DEV,
        slot_bytes: SLOT_BYTES,
        slots: 1,
        class: WriteClass::Segment,
    };
    let inv = ScopedInventory {
        snapshot: seen,
        pools: &seen.pools,
        namespace_grants: &grants,
        cluster_epoch: seen.cluster_epoch,
    };
    let proposal = LocalDevPlacement
        .propose_allocation(&req, &inv)
        .map_err(Refusal::Proposal)?;
    let ns = NamespacePlacement {
        namespace,
        generation: PlacementGeneration::FIRST,
        default_policy: LOCAL_DEV,
        grants,
    };
    // SEAM-11 INV-TOP-12: CP-013 only proposes; the kernel's verdict decides whether the data path uses the allocation
    KernelPlacementGuard
        .validate(&proposal, &req, now, &ns)
        .map(|_| ())
        .map_err(Refusal::Guard)
}

/// `allocations`, each `placed` exactly when the kernel validated its placement; each refused one is logged at `warn`.
fn placed(
    seen: &TopologySnapshot,
    now: &TopologySnapshot,
    pool: OpaquePoolRef,
    mut allocations: Vec<Allocation>,
) -> Vec<Allocation> {
    let mut refused = 0usize;
    for a in &mut allocations {
        a.placed = false;
        match place_one(seen, now, pool, a) {
            Ok(()) => a.placed = true,
            Err(r) => {
                refused = refused.saturating_add(1);
                let (by, reject, check) = match r {
                    Refusal::Proposal(e) => ("cp-013", e.as_str(), None),
                    Refusal::Guard(e) => ("kernel", e.as_str(), Some(e.check())),
                };
                tracing::warn!(
                    policy = LOCAL_DEV.id.as_str(),
                    by,
                    reject,
                    check = ?check,
                    "exec: an allocation's placement is refused (SEAM-11 §3.20); it takes no write, its data stays readable"
                );
            }
        }
    }
    // SEAM-11 INV-TOP-33: the one-node development profile reports no HA
    tracing::info!(
        policy = LOCAL_DEV.id.as_str(),
        placed = allocations.len().saturating_sub(refused),
        refused,
        ha_claim = ha_claim(now).as_str(),
        "exec: data path placed through CP-013 and the kernel placement guard"
    );
    allocations
}

/// The allocations of the pool rooted at `root` (the pool `pool` on this `node`), each `placed` when its write
/// placement is valid. A pool root whose capacity cannot be read places none: unknown capacity is never room.
pub(super) fn place_pool(
    root: &Path,
    node: NodeId,
    pool: OpaquePoolRef,
    allocations: Vec<Allocation>,
) -> Vec<Allocation> {
    let sizes = rustix::fs::statvfs(root).ok().and_then(|v| {
        nv_stx_cp_014_xfs_store::probe::sizes(v.f_blocks, v.f_bavail, v.f_frsize).ok()
    });
    let Some((usable, free)) = sizes else {
        tracing::warn!(
            allocations = allocations.len(),
            "exec: the pool's capacity cannot be read; none of its allocations takes a write"
        );
        let mut allocations = allocations;
        for a in &mut allocations {
            a.placed = false;
        }
        return allocations;
    };
    let snapshot = local_snapshot(node, pool, usable, free);
    placed(&snapshot, &snapshot, pool, allocations)
}

#[cfg(test)]
mod tests {
    use nv_stx_encoded_store::store::StoreOps;

    use super::*;

    const GIB: u64 = 1 << 30;
    const POOL: OpaquePoolRef = OpaquePoolRef::new([0x0b; 16]);

    fn node() -> NodeId {
        NodeId::from_bytes([1; 16]).unwrap()
    }

    /// An allocation whose flag says placed, so a gate that never clears it is caught.
    fn allocation(b: u8) -> Allocation {
        Allocation {
            tenant: [0x70; 16],
            namespace: [b; 16],
            id: [b.wrapping_add(0x40); 16],
            generation: 1,
            placed: true,
        }
    }

    /// The bed's one pool: 100 GiB, half free.
    fn bed() -> TopologySnapshot {
        local_snapshot(node(), POOL, 100 * GIB, 50 * GIB)
    }

    /// The IDs of the allocations that serve `ops`.
    fn serving(v: &[Allocation], ops: StoreOps) -> Vec<[u8; 16]> {
        v.iter().filter(|a| a.serves(ops)).map(|a| a.id).collect()
    }

    /// Every allocation is still there and readable and reclaimable, and none takes a write.
    fn refused_for_writes_only(v: &[Allocation], n: usize) {
        assert_eq!(v.len(), n);
        assert!(serving(v, StoreOps::WRITE).is_empty());
        assert_eq!(serving(v, StoreOps::READ).len(), n);
        assert_eq!(serving(v, StoreOps::RECLAIM).len(), n);
    }

    #[test]
    fn the_local_dev_pool_takes_writes_and_reports_no_ha() {
        let s = bed();
        let all = placed(&s, &s, POOL, vec![allocation(1), allocation(2)]);
        let want = vec![allocation(1).id, allocation(2).id];
        assert_eq!(serving(&all, StoreOps::WRITE), want);
        assert_eq!(serving(&all, StoreOps::READ), want);
        assert_eq!(place_one(&s, &s, POOL, &allocation(1)), Ok(()));
        assert_eq!(ha_claim(&s).as_str(), "none");
    }

    #[test]
    fn a_stale_epoch_keeps_writes_off_the_pool() {
        // the cluster epoch advanced between CP-013's proposal and the kernel's validation (check 1)
        let seen = bed();
        let mut now = bed();
        now.cluster_epoch = now.cluster_epoch.next().unwrap();
        assert_eq!(
            place_one(&seen, &now, POOL, &allocation(1)),
            Err(Refusal::Guard(PlacementReject::StaleClusterEpoch))
        );
        refused_for_writes_only(
            &placed(&seen, &now, POOL, vec![allocation(1), allocation(2)]),
            2,
        );
        // and a topology generation moved on is refused the same way
        let mut now = bed();
        now.generation = now.generation.next().unwrap();
        refused_for_writes_only(&placed(&seen, &now, POOL, vec![allocation(1)]), 1);
    }

    #[test]
    fn a_pool_no_longer_active_keeps_writes_off_it() {
        // the pool started draining between proposal and validation (check 2)
        let seen = bed();
        let mut now = bed();
        now.pools[0].state = PoolState::Draining;
        assert_eq!(
            place_one(&seen, &now, POOL, &allocation(1)),
            Err(Refusal::Guard(PlacementReject::PoolNotActive))
        );
        refused_for_writes_only(&placed(&seen, &now, POOL, vec![allocation(1)]), 1);
        // a pool already failed when CP-013 looks gets no proposal at all
        let mut failed = bed();
        failed.pools[0].state = PoolState::Failed;
        assert_eq!(
            place_one(&failed, &failed, POOL, &allocation(1)),
            Err(Refusal::Proposal(PlacementError::NoEligiblePool))
        );
    }

    #[test]
    fn a_pool_past_high_water_takes_no_write_and_stays_readable() {
        // 100 GiB, 20 GiB free: exactly at 80% used, so one more record passes high-water (check 5)
        let full = local_snapshot(node(), POOL, 100 * GIB, 20 * GIB);
        refused_for_writes_only(&placed(&full, &full, POOL, vec![allocation(1)]), 1);
        // CP-013 saw room, but the pool filled before the kernel validated
        let seen = bed();
        assert_eq!(
            place_one(&seen, &full, POOL, &allocation(1)),
            Err(Refusal::Guard(PlacementReject::OverHighWater))
        );
    }

    #[test]
    fn a_pool_root_without_readable_capacity_takes_no_write() {
        let missing = Path::new("/nonexistent/nv-stx-placement-test/nv-stx");
        refused_for_writes_only(&place_pool(missing, node(), POOL, vec![allocation(1)]), 1);
    }
}
