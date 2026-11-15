//! WP-D0-15 task 5 (SEAM-11 §3.20, §3.14): the data path writes into a namespace's allocation on the open pool only
//! once CP-013 has proposed it under `local-dev` and the kernel placement guard has validated the proposal. A refused
//! allocation takes no write and stays readable: at high-water new allocation stops, the data does not vanish. A
//! refusal of the pool itself (checks 1, 2 and 5) refuses every allocation on it. The one-node status is
//! `HaClaim::None`.
//!
//! The refusal is kept on the allocation ([`WriteGate`]) and logged, with who refused, why, the check and (for
//! capacity) the usable, free and needed bytes, on every write it refuses. A capacity refusal answers `PF_NO_CAPACITY`
//! (kind `insufficient_capacity`: S3 `ServiceUnavailable`, HTTP 503, retryable) and is re-evaluated, with a fresh
//! capacity read, CP-013's proposal and the kernel's validation, at most once per [`RECHECK_INTERVAL`] per
//! allocation, so freeing space clears it without a restart. Every other refusal is sticky for the process: in this
//! build none of them can change without a restart (they come from constants, see PILOT below).
//!
//! The gate sits here, after `open` and the `ALLOC.desc` scan, because the request's namespace and its grant (check 6)
//! are known only from the pool's own descriptors, which are read only after `open`'s full verification (SEAM-04
//! INV-PF-10).
//!
//! PILOT, named: no TOP record source exists yet (SEAM-03 infrastructure families 0x07-0x09), so the bed's snapshot is
//! the single member at the first topology generation, cluster epoch, node epoch and placement generation, the pool
//! `Active` once opened, and its capacity is the pool root's `statvfs`. The proposal and the validation read the same
//! snapshot, so in this build checks 1, 2 and 6 hold by construction and check 5 (capacity) is the live one; the
//! tests below drive the others by changing the snapshot between proposal and validation. An allocation once placed
//! is not re-checked as the pool fills; per-write placement is owed with the TOP records.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nv_stx_cp_013_placement::LocalDevPlacement;
use nv_stx_errors::{ErrorCode, err, pf};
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

/// The least time between two re-evaluations of one allocation's capacity refusal.
pub(super) const RECHECK_INTERVAL: Duration = Duration::from_secs(1);

/// `local-dev`, catalogue v1 revision 1 (SEAM-11 §3.12).
const LOCAL_DEV: ProtectionPolicyRef = ProtectionPolicyRef {
    id: ProtectionPolicyId::LocalDev,
    revision: 1,
};

/// Where a pool's capacity is read from.
pub(super) trait Capacity: Send + Sync {
    /// `(usable, free)` bytes now, or `None` when they cannot be read.
    fn sizes(&self) -> Option<(u64, u64)>;
}

/// The capacity of the filesystem holding a pool root, from `statvfs`.
pub(super) struct PoolRoot(pub(super) PathBuf);

impl Capacity for PoolRoot {
    fn sizes(&self) -> Option<(u64, u64)> {
        let v = rustix::fs::statvfs(&self.0).ok()?;
        nv_stx_cp_014_xfs_store::probe::sizes(v.f_blocks, v.f_bavail, v.f_frsize).ok()
    }
}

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

/// Who refused an allocation's placement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refuser {
    /// CP-013 made no proposal.
    Cp013(PlacementError),
    /// The kernel guard rejected CP-013's proposal.
    Kernel(PlacementReject),
    /// The pool's capacity could not be read: unknown capacity is never room.
    CapacityUnreadable,
    /// No placement ran for the allocation (the open pool has no registration row for this node).
    NotPlaced,
}

/// A refused placement, as kept on the allocation and logged on every write it refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Refused {
    /// Who refused, and why.
    pub(super) by: Refuser,
    /// The pool's usable bytes when it was refused (0 when unread).
    pub(super) usable_bytes: u64,
    /// Its free bytes then (0 when unread).
    pub(super) free_bytes: u64,
    /// The bytes the placement asked for.
    pub(super) needed_bytes: u64,
}

impl Refused {
    /// Whether freeing space can clear it.
    pub(super) fn is_capacity(&self) -> bool {
        matches!(
            self.by,
            Refuser::Cp013(PlacementError::OverHighWater)
                | Refuser::Kernel(PlacementReject::OverHighWater)
                | Refuser::CapacityUnreadable
        )
    }

    /// The code a refused write answers. Capacity is SEAM-04's `PF_NO_CAPACITY` (`insufficient_capacity`, retry
    /// `after_change`: S3 `ServiceUnavailable` 503); the others, which this build cannot clear, stay
    /// `ERR_NOT_AVAILABLE`.
    pub(super) fn code(&self) -> ErrorCode {
        if self.is_capacity() {
            pf::PF_NO_CAPACITY
        } else {
            err::ERR_NOT_AVAILABLE
        }
    }

    /// `(refuser, reason, check)` as log fields.
    fn fields(&self) -> (&'static str, &'static str, Option<u8>) {
        match self.by {
            Refuser::Cp013(e) => ("cp-013", e.as_str(), None),
            Refuser::Kernel(e) => ("kernel", e.as_str(), Some(e.check())),
            Refuser::CapacityUnreadable => ("storage", "capacity-unreadable", None),
            Refuser::NotPlaced => ("storage", "not-placed", None),
        }
    }
}

/// The open pool's placement inputs: this node, the pool and where its capacity is read.
pub(super) struct PoolPlacement {
    node: NodeId,
    pool: OpaquePoolRef,
    capacity: Box<dyn Capacity>,
}

impl PoolPlacement {
    pub(super) fn new(node: NodeId, pool: OpaquePoolRef, capacity: Box<dyn Capacity>) -> Self {
        Self {
            node,
            pool,
            capacity,
        }
    }

    /// A fresh placement of one slot for `namespace`: the capacity read now, CP-013's proposal and the kernel's
    /// verdict.
    fn place(&self, namespace: [u8; 16]) -> Result<(), Refused> {
        let Some((usable, free)) = self.capacity.sizes() else {
            return Err(Refused {
                by: Refuser::CapacityUnreadable,
                usable_bytes: 0,
                free_bytes: 0,
                needed_bytes: SLOT_BYTES,
            });
        };
        let s = local_snapshot(self.node, self.pool, usable, free);
        place_one(&s, &s, self.pool, namespace).map_err(|by| Refused {
            by,
            usable_bytes: usable,
            free_bytes: free,
            needed_bytes: SLOT_BYTES,
        })
    }
}

/// CP-013's proposal for one slot of `namespace` on `pool`, made from `seen`, and the kernel's verdict on it against
/// `now`. The namespace's one grant is the pool its allocation lies on.
fn place_one(
    seen: &TopologySnapshot,
    now: &TopologySnapshot,
    pool: OpaquePoolRef,
    namespace: [u8; 16],
) -> Result<(), Refuser> {
    let namespace = OpaqueNamespaceRef::new(namespace);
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
        .map_err(Refuser::Cp013)?;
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
        .map_err(Refuser::Kernel)
}

#[derive(Debug)]
struct GateState {
    verdict: Result<(), Refused>,
    checked_at: Instant,
}

/// One allocation's write verdict. A capacity refusal is re-evaluated at most once per [`RECHECK_INTERVAL`]; the lock
/// is held only to read or store the verdict, never across the capacity read or the placement.
#[derive(Debug)]
pub(super) struct WriteGate {
    state: Mutex<GateState>,
}

impl WriteGate {
    pub(super) fn new(verdict: Result<(), Refused>, at: Instant) -> Self {
        Self {
            state: Mutex::new(GateState {
                verdict,
                checked_at: at,
            }),
        }
    }

    /// A gate no placement ran for: it refuses every write, for good.
    pub(super) fn not_placed(at: Instant) -> Self {
        Self::new(
            Err(Refused {
                by: Refuser::NotPlaced,
                usable_bytes: 0,
                free_bytes: 0,
                needed_bytes: SLOT_BYTES,
            }),
            at,
        )
    }

    fn lock(&self) -> MutexGuard<'_, GateState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The stored verdict.
    pub(super) fn current(&self) -> Result<(), Refused> {
        self.lock().verdict
    }

    /// The verdict a write for `namespace` sees at `now`, re-evaluating a capacity refusal once it is
    /// [`RECHECK_INTERVAL`] old. A concurrent write meanwhile sees the stored refusal.
    fn verdict_at(
        &self,
        placement: &PoolPlacement,
        namespace: [u8; 16],
        now: Instant,
    ) -> Result<(), Refused> {
        {
            let mut s = self.lock();
            match s.verdict {
                Ok(()) => return Ok(()),
                // sticky: nothing in this build can clear it without a restart
                Err(r) if !r.is_capacity() => return Err(r),
                Err(r) if now.saturating_duration_since(s.checked_at) < RECHECK_INTERVAL => {
                    return Err(r);
                }
                // this write re-checks; the interval starts now, so others keep the stored verdict meanwhile
                Err(_) => s.checked_at = now,
            }
        }
        let fresh = placement.place(namespace);
        let mut s = self.lock();
        if fresh.is_ok() && s.verdict.is_err() {
            tracing::info!(
                policy = LOCAL_DEV.id.as_str(),
                ha_claim = "none",
                "exec: an allocation's capacity refusal cleared; it takes writes again"
            );
        }
        s.verdict = fresh;
        fresh
    }
}

/// Why a write found no store scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriteRefusal {
    /// The open pool holds no allocation of the namespace.
    NoAllocation,
    /// The namespace's allocation is refused for writes.
    Refused(Refused),
}

impl WriteRefusal {
    /// The code the write answers.
    pub(crate) fn code(&self) -> ErrorCode {
        match self {
            Self::NoAllocation => err::ERR_NOT_AVAILABLE,
            Self::Refused(r) => r.code(),
        }
    }
}

/// The allocation of `(tenant, namespace)` a write may use at `now`, or why none. Every refusal is logged at `warn`
/// with its stored reason.
pub(super) fn write_allocation<'a>(
    allocations: &'a [Allocation],
    placement: Option<&PoolPlacement>,
    tenant: [u8; 16],
    namespace: [u8; 16],
    now: Instant,
) -> Result<&'a Allocation, WriteRefusal> {
    let Some(a) = super::allocation_of(allocations, tenant, namespace) else {
        tracing::warn!(
            err.code = %err::ERR_NOT_AVAILABLE,
            "exec: no allocation for the namespace on the open pool; the write is refused"
        );
        return Err(WriteRefusal::NoAllocation);
    };
    // SEAM-11 INV-TOP-12: no write reaches a pool through a placement the kernel did not validate
    let verdict = match placement {
        Some(p) => a.gate.verdict_at(p, namespace, now),
        None => a.gate.current(),
    };
    match verdict {
        Ok(()) => Ok(a),
        Err(r) => {
            let (by, reject, check) = r.fields();
            tracing::warn!(
                err.code = %r.code(),
                policy = LOCAL_DEV.id.as_str(),
                by,
                reject,
                check = ?check,
                capacity = r.is_capacity(),
                usable_bytes = r.usable_bytes,
                free_bytes = r.free_bytes,
                needed_bytes = r.needed_bytes,
                "exec: a write is refused: the namespace's allocation has no valid placement (SEAM-11 §3.20)"
            );
            Err(WriteRefusal::Refused(r))
        }
    }
}

/// Places every allocation in `allocations` on `placement`'s pool at `now`, keeping each verdict on its allocation.
/// Each refusal is logged at `warn`, the summary at `info`.
pub(super) fn place_pool(
    placement: &PoolPlacement,
    mut allocations: Vec<Allocation>,
    now: Instant,
) -> Vec<Allocation> {
    let mut refused = 0usize;
    for a in &mut allocations {
        let verdict = placement.place(a.namespace);
        if let Err(r) = verdict {
            refused = refused.saturating_add(1);
            let (by, reject, check) = r.fields();
            tracing::warn!(
                policy = LOCAL_DEV.id.as_str(),
                by,
                reject,
                check = ?check,
                usable_bytes = r.usable_bytes,
                free_bytes = r.free_bytes,
                needed_bytes = r.needed_bytes,
                "exec: an allocation's placement is refused (SEAM-11 §3.20); it takes no write, its data stays readable"
            );
        }
        a.gate = std::sync::Arc::new(WriteGate::new(verdict, now));
    }
    // SEAM-11 INV-TOP-33: the one-node development profile reports no HA
    tracing::info!(
        policy = LOCAL_DEV.id.as_str(),
        placed = allocations.len().saturating_sub(refused),
        refused,
        ha_claim = ha_claim(&local_snapshot(placement.node, placement.pool, 0, 0)).as_str(),
        "exec: data path placed through CP-013 and the kernel placement guard"
    );
    allocations
}

// S4.12 D1: its `Disk` capacity fake also drives a pool past high-water under the EC tests (`drive_tests::ec_tests`)
#[cfg(test)]
pub(super) mod tests;
