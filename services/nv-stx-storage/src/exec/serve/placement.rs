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
//! is re-validated as the pool fills (S4.5 slice 2): when the capacity thread's fresh reading puts one more slot past
//! high-water, the next write, at most once per [`RECHECK_INTERVAL`] per allocation, runs the same capacity read,
//! proposal and validation, and a refusal it gives is then the capacity refusal above. A stale or missing reading
//! keeps the placement. Full per-write placement is owed with the TOP records.
//!
//! S4.5 slice 3 (repair reserve, SEAM-11 §3.20 check 5): the room above high-water is the cluster repair reserve. A
//! write (`Segment`) stops at high-water as before, but when it is refused for high-water the same placement is also
//! made for `Migration`, which may fill the reserve up to the pool's usable bytes, and its validation is kept on the
//! allocation ([`WriteGate::compacts`]). So an allocation already past high-water at its first placement still takes
//! the reclaimer's compaction and repair writes, and loses them only once not even one record fits in usable. A PUT
//! never sees the reserve: its WRITE scope still follows the `Segment` verdict.
//!
//! S4.5 slice 5 (S11:1160): the reserve is also kept across pools. A PUT is refused, with the same `PF_NO_CAPACITY`,
//! when one more record would take the open pools' summed free capacity below the reserve
//! ([`cluster_reserve_refusal`]), so a pool that filled its own reserve with repairs spends it for every pool. And
//! CP-013 proposes, and the kernel validates, the pool a past-high-water pool's data would relocate to
//! ([`relocation_target`]); the capacity thread logs it once a minute, and S4.4's rebalance moves the data.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use nv_stx_cp_013_placement::{HomeBasis, LocalDevPlacement, pick_home};
use nv_stx_errors::{ErrorCode, err, pf};
use nv_stx_kernel::placement::KernelPlacementGuard;
use nv_stx_object_io::pipeline::engine::EngineLimits;
use nv_stx_topology::placement::{
    AllocationRequest, CLUSTER_REPAIR_RESERVE_PCT, NamespaceGrantView, NamespacePlacement,
    NodeLifecycle, NodeView, OpaqueNamespaceRef, OpaquePoolRef, POOL_HIGH_WATER_PCT,
    PlacementError, PlacementGuard, PlacementPolicy, PlacementReject, PoolCapacityView, PoolState,
    ProtectionPolicyId, ProtectionPolicyRef, RelocationRequest, ScopedInventory, SlotTarget,
    TopologySnapshot, WriteClass, cluster_reserve_kept, ha_claim,
};
use nv_stx_types::generation::{ClusterEpoch, NodePlacementEpoch, PlacementGeneration};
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
        // SEAM-08 INV-RPC-24: the worker's one topology generation, the one its HELLO names and its Dispatch pins match
        generation: crate::exec::topology_generation(),
        cluster_epoch: ClusterEpoch::FIRST,
        nodes: vec![NodeView {
            node,
            lifecycle: NodeLifecycle::Member,
            instance_ready: true,
            placement_epoch: NodePlacementEpoch::FIRST,
            // local-dev never reads the server binding (one node, one failure domain)
            server: None,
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
    /// WP-D3-05 slice 5 (S11:1160): one more record would take the open pools' free capacity, summed, below the
    /// cluster repair reserve. Never kept on an allocation: a PUT's WRITE scopes are refused while it holds.
    ClusterReserve,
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
    /// Whether it is the high-water refusal of a write (by CP-013 or the kernel).
    fn is_over_high_water(&self) -> bool {
        matches!(
            self.by,
            Refuser::Cp013(PlacementError::OverHighWater)
                | Refuser::Kernel(PlacementReject::OverHighWater)
        )
    }

    /// Whether freeing space can clear it.
    pub(super) fn is_capacity(&self) -> bool {
        matches!(
            self.by,
            Refuser::Cp013(PlacementError::OverHighWater)
                | Refuser::Kernel(
                    PlacementReject::OverHighWater | PlacementReject::ReserveExhausted
                )
                | Refuser::CapacityUnreadable
                | Refuser::ClusterReserve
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
            Refuser::ClusterReserve => ("storage", "cluster-repair-reserve", None),
        }
    }
}

/// The open pool's placement inputs: this node, the pool, where its capacity is read and its last reading.
pub(super) struct PoolPlacement {
    node: NodeId,
    pool: OpaquePoolRef,
    capacity: Box<dyn Capacity>,
    /// WP-D3-05 slice 1: the last capacity read, for a PUT's home pick without a read on the PUT path.
    last: LastCapacity,
}

/// How often the capacity thread re-reads every open pool's capacity ([`spawn_capacity_refresh`]).
pub(super) const CAPACITY_REFRESH: Duration = Duration::from_secs(1);

/// The age past which a capacity reading is unknown (SEAM-11 §3.22: a stale report never makes a target look free).
pub(super) const CAPACITY_STALE: Duration = Duration::from_secs(5);

/// One pool's last capacity reading, kept in atomics so a PUT reads it without a lock. A reading torn between two
/// refreshes only skews a soft preference; the placement gate stays the authority.
struct LastCapacity {
    /// The instant `read_ms` counts from.
    base: Instant,
    usable: AtomicU64,
    free: AtomicU64,
    /// Milliseconds after `base` the reading was taken, plus one; 0 when there is none (never read, or unreadable).
    read_ms: AtomicU64,
}

impl LastCapacity {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            usable: AtomicU64::new(0),
            free: AtomicU64::new(0),
            read_ms: AtomicU64::new(0),
        }
    }

    fn store(&self, sizes: Option<(u64, u64)>, at: Instant) {
        let Some((usable, free)) = sizes else {
            self.read_ms.store(0, Ordering::Release);
            return;
        };
        self.usable.store(usable, Ordering::Relaxed);
        self.free.store(free, Ordering::Relaxed);
        let ms = u64::try_from(at.saturating_duration_since(self.base).as_millis())
            .unwrap_or(u64::MAX - 1);
        self.read_ms.store(ms.saturating_add(1), Ordering::Release);
    }

    /// `(usable, free)` when read at most [`CAPACITY_STALE`] before `now`.
    fn fresh(&self, now: Instant) -> Option<(u64, u64)> {
        let read = self.read_ms.load(Ordering::Acquire).checked_sub(1)?;
        let age = u64::try_from(now.saturating_duration_since(self.base).as_millis())
            .unwrap_or(u64::MAX)
            .saturating_sub(read);
        // SEAM-11 INV-TOP-27: a stale or missing reading is unknown, never room
        (u128::from(age) <= CAPACITY_STALE.as_millis()).then(|| {
            (
                self.usable.load(Ordering::Relaxed),
                self.free.load(Ordering::Relaxed),
            )
        })
    }
}

impl PoolPlacement {
    pub(super) fn new(node: NodeId, pool: OpaquePoolRef, capacity: Box<dyn Capacity>) -> Self {
        Self {
            node,
            pool,
            capacity,
            last: LastCapacity::new(),
        }
    }

    /// The capacity read now, kept as the last reading.
    fn read(&self) -> Option<(u64, u64)> {
        let sizes = self.capacity.sizes();
        self.last.store(sizes, Instant::now());
        sizes
    }

    /// Re-reads the capacity (the capacity thread's tick, never the PUT path).
    pub(super) fn refresh(&self) {
        let _ = self.read();
    }

    /// The pool as CP-013's home pick sees it at `now`: `Active` with its last reading, or `None` when that is stale or
    /// missing. Reads no capacity.
    pub(super) fn view(&self, now: Instant) -> Option<PoolCapacityView> {
        let (usable_bytes, free_bytes) = self.last.fresh(now)?;
        Some(PoolCapacityView {
            pool: self.pool,
            node: self.node,
            state: PoolState::Active,
            usable_bytes,
            free_bytes,
        })
    }

    /// Whether the last reading, fresh at `now`, puts one more slot past high-water: the kernel guard's check 5
    /// arithmetic. Atomic loads only: no capacity read, lock or allocation.
    fn over_high_water(&self, now: Instant) -> bool {
        // A stale or missing reading is not over: the guard validated this placement, and the home pick already
        // treats an unknown pool as having no room, so a placed allocation is never refused on missing data.
        let Some((usable, free)) = self.last.fresh(now) else {
            return false;
        };
        // free above usable is an inconsistent view: the kernel assumes no capacity from it
        let Some(used) = usable.checked_sub(free) else {
            return true;
        };
        usable == 0
            || (u128::from(used) + u128::from(SLOT_BYTES)) * 100
                > u128::from(usable) * u128::from(POOL_HIGH_WATER_PCT)
    }

    /// A fresh placement of one slot for `namespace`: the capacity read now, CP-013's proposal and the kernel's
    /// verdict for a write (`Segment`), and, when that is refused for high-water, for a relocation (`Migration`) into
    /// the repair reserve.
    fn place(&self, namespace: [u8; 16]) -> Placed {
        let Some((usable, free)) = self.read() else {
            return Placed {
                verdict: Err(Refused {
                    by: Refuser::CapacityUnreadable,
                    usable_bytes: 0,
                    free_bytes: 0,
                    needed_bytes: SLOT_BYTES,
                }),
                reserve: false,
            };
        };
        let s = local_snapshot(self.node, self.pool, usable, free);
        let verdict =
            place_one(&s, &s, self.pool, namespace, WriteClass::Segment).map_err(|by| Refused {
                by,
                usable_bytes: usable,
                free_bytes: free,
                needed_bytes: SLOT_BYTES,
            });
        // SEAM-11 INV-TOP-12: the reserve is used only through a placement the kernel validated for a reserve class
        let reserve = verdict.is_err_and(|r| r.is_over_high_water())
            && place_one(&s, &s, self.pool, namespace, WriteClass::Migration).is_ok();
        Placed { verdict, reserve }
    }
}

/// A fresh placement's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Placed {
    /// The verdict for a write (`Segment`): what a PUT's WRITE scope follows.
    pub(super) verdict: Result<(), Refused>,
    /// Whether the write was refused for high-water and the kernel validated a `Migration` placement in the repair
    /// reserve instead: the reclaimer may still compact and repair into the allocation.
    pub(super) reserve: bool,
}

/// CP-013's proposal for one slot of `class` for `namespace` on `pool`, made from `seen`, and the kernel's verdict on it
/// against `now`. The namespace's one grant is the pool its allocation lies on.
fn place_one(
    seen: &TopologySnapshot,
    now: &TopologySnapshot,
    pool: OpaquePoolRef,
    namespace: [u8; 16],
    class: WriteClass,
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
        class,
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
    /// S4.5 slice 3: whether the last placement refused the write for high-water and the kernel validated a placement
    /// of this allocation in the repair reserve ([`Placed::reserve`]).
    reserve: bool,
}

/// One allocation's write verdict. A capacity refusal, and a placement whose pool's fresh reading is past high-water,
/// is re-evaluated at most once per [`RECHECK_INTERVAL`]; the lock is held only to read or store the verdict, never
/// across the capacity read or the placement.
#[derive(Debug)]
pub(super) struct WriteGate {
    state: Mutex<GateState>,
}

impl WriteGate {
    pub(super) fn new(verdict: Result<(), Refused>, at: Instant) -> Self {
        Self::placed(
            Placed {
                verdict,
                reserve: false,
            },
            at,
        )
    }

    /// The gate of a placement made at `at`.
    pub(super) fn placed(p: Placed, at: Instant) -> Self {
        Self {
            state: Mutex::new(GateState {
                verdict: p.verdict,
                checked_at: at,
                reserve: p.reserve,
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

    /// Whether the reclaimer may compact and repair into the allocation (copy its live records, or rebuild a lost one,
    /// into the same allocation): while it takes writes, and while a write is refused for high-water but the kernel
    /// validated a placement in the repair reserve (S4.5 slice 3). Compaction nets space, and the reserve above the
    /// mark leaves it and repair room, so a pool kept past the mark by partly-live segments after deletes can still
    /// drop below it and clear the capacity 503 without an operator, and a lost member is rebuilt, also for an
    /// allocation already past the mark at its first placement. Any other refusal, an unreadable capacity, a pool
    /// without room for one more record in usable or an allocation never placed takes no compaction or repair write.
    pub(super) fn compacts(&self) -> bool {
        let s = self.lock();
        // SEAM-11 INV-TOP-12: only a placement the kernel validated, for a write or in the reserve
        s.verdict.is_ok() || s.reserve
    }

    /// The verdict a write for `namespace` sees at `now`, re-evaluating a capacity refusal once it is
    /// [`RECHECK_INTERVAL`] old, and a placement once its pool's fresh reading is past high-water and its last check
    /// that old. A concurrent write meanwhile sees the stored verdict.
    fn verdict_at(
        &self,
        placement: &PoolPlacement,
        namespace: [u8; 16],
        now: Instant,
    ) -> Result<(), Refused> {
        {
            let mut s = self.lock();
            match s.verdict {
                Ok(())
                    if !placement.over_high_water(now)
                        || now.saturating_duration_since(s.checked_at) < RECHECK_INTERVAL =>
                {
                    return Ok(());
                }
                // SEAM-11 INV-TOP-11: a pool past high-water takes no new slot, also for an allocation placed before
                Ok(()) => s.checked_at = now,
                // sticky: nothing in this build can clear it without a restart
                Err(r) if !r.is_capacity() => return Err(r),
                Err(r) if now.saturating_duration_since(s.checked_at) < RECHECK_INTERVAL => {
                    return Err(r);
                }
                // this write re-checks; the interval starts now, so others keep the stored verdict meanwhile
                Err(_) => s.checked_at = now,
            }
        }
        let Placed {
            verdict: fresh,
            reserve,
        } = placement.place(namespace);
        let mut s = self.lock();
        match (s.verdict, fresh) {
            (Err(_), Ok(())) => tracing::info!(
                policy = LOCAL_DEV.id.as_str(),
                ha_claim = "none",
                "exec: an allocation's capacity refusal cleared; it takes writes again"
            ),
            (Ok(()), Err(r)) => {
                let (by, reject, check) = r.fields();
                tracing::warn!(
                    err.code = %r.code(),
                    policy = LOCAL_DEV.id.as_str(),
                    by,
                    reject,
                    check = ?check,
                    capacity = r.is_capacity(),
                    reserve,
                    usable_bytes = r.usable_bytes,
                    free_bytes = r.free_bytes,
                    needed_bytes = r.needed_bytes,
                    "exec: a placed allocation is refused as its pool filled (SEAM-11 §3.20); it takes no write until \
                     space frees, its data stays readable"
                );
            }
            _ => {}
        }
        s.verdict = fresh;
        s.reserve = reserve;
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
        let placed = placement.place(a.namespace);
        if let Err(r) = placed.verdict {
            refused = refused.saturating_add(1);
            let (by, reject, check) = r.fields();
            tracing::warn!(
                policy = LOCAL_DEV.id.as_str(),
                by,
                reject,
                check = ?check,
                reserve = placed.reserve,
                usable_bytes = r.usable_bytes,
                free_bytes = r.free_bytes,
                needed_bytes = r.needed_bytes,
                "exec: an allocation's placement is refused (SEAM-11 §3.20); it takes no write, its data stays readable \
                 (reserve=true: compaction and repair still write into the repair reserve)"
            );
        }
        a.gate = std::sync::Arc::new(WriteGate::placed(placed, now));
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

/// WP-D3-05 slice 5: the multi-pool capacity snapshot, every open pool's view at `now` with its index into `pools`;
/// a pool with no placement, or whose reading is stale or missing, is absent (never room). Atomic loads only.
pub(super) fn pool_views(
    pools: &[super::PoolData],
    now: Instant,
) -> impl Iterator<Item = (usize, PoolCapacityView)> + '_ {
    pools
        .iter()
        .enumerate()
        .filter_map(move |(i, p)| Some((i, p.placement.as_ref()?.view(now)?)))
}

/// WP-D3-05 slice 5 (SEAM-11 §3.20 check 5, S11:1160 OD-TOP-11): the refusal of a new protected write when one more
/// record would take the open pools' free capacity, summed over [`pool_views`], below the cluster repair reserve; a
/// pool that filled its own reserve with repair or compaction spends the shared one. `None` while the reserve holds, or
/// while any open pool has no placement or no fresh reading: a partial sum is no evidence either way, so each
/// allocation's own verdict stays the authority, as with a stale reading. The refusal is logged at `warn`, with the
/// summed usable and free bytes. Atomic loads only on the PUT path; the sums are taken again only on a refusal.
pub(super) fn cluster_reserve_refusal(pools: &[super::PoolData], now: Instant) -> Option<Refused> {
    if pool_views(pools, now).count() != pools.len() {
        return None;
    }
    let views = || pool_views(pools, now).map(|(_, v)| v);
    // SEAM-11 INV-TOP-11 OD-TOP-11: the shared repair reserve is counted once, over every eligible pool
    if cluster_reserve_kept(views(), SLOT_BYTES) != Some(false) {
        return None;
    }
    let (usable, free) = views()
        .filter(|v| v.usable_bytes > 0 && v.free_bytes <= v.usable_bytes)
        .fold((0u64, 0u64), |(u, f), v| {
            (
                u.saturating_add(v.usable_bytes),
                f.saturating_add(v.free_bytes),
            )
        });
    let r = Refused {
        by: Refuser::ClusterReserve,
        usable_bytes: usable,
        free_bytes: free,
        needed_bytes: SLOT_BYTES,
    };
    tracing::warn!(
        refuser = "storage",
        reason = "cluster-repair-reserve",
        usable_bytes = usable,
        free_bytes = free,
        needed_bytes = SLOT_BYTES,
        reserve_pct = CLUSTER_REPAIR_RESERVE_PCT,
        "exec: a write is refused: one more record would take the pools' free capacity below the cluster repair reserve"
    );
    Some(r)
}

/// WP-D3-05 slice 5 (SEAM-11 §3.29; the destination S4.4's rebalance moves to): the index into `pools` of the pool that
/// `need` bytes of `(tenant, namespace)`'s data on pool `from` relocate to. CP-013 proposes, over the multi-pool
/// snapshot ([`pool_views`]), among the other pools holding an allocation of the namespace (its grants), and the
/// kernel guard validates the proposal against the same snapshot; why there is none otherwise. S4.4 task 5b (XO L2):
/// both judge it as an ordinary write (`WriteClass::Segment`), so the destination stays at or below its high-water
/// line after the move: a rebalance never fills another pool's repair reserve.
pub(super) fn relocation_target(
    pools: &[super::PoolData],
    from: usize,
    (tenant, namespace): ([u8; 16], [u8; 16]),
    need: u64,
    now: Instant,
) -> Result<usize, Refuser> {
    let source = pools
        .get(from)
        .and_then(|p| p.placement.as_ref())
        .ok_or(Refuser::NotPlaced)?;
    let mut snapshot = local_snapshot(source.node, source.pool, 0, 0);
    snapshot.pools = pool_views(pools, now).map(|(_, v)| v).collect();
    let ns = OpaqueNamespaceRef::new(namespace);
    // SEAM-11 INV-TOP-12: the namespace's grants are the pools its own allocations lie on (one pool each)
    let grants = NamespaceGrantView {
        namespace: ns,
        pools: pools
            .iter()
            .filter(|p| super::allocation_of(&p.allocations, tenant, namespace).is_some())
            .filter_map(|p| Some(p.placement.as_ref()?.pool))
            .collect(),
    };
    let base = AllocationRequest {
        namespace: ns,
        placement_generation: PlacementGeneration::FIRST,
        policy: LOCAL_DEV,
        slot_bytes: need,
        slots: 1,
        // SEAM-11 INV-TOP-11 OD-TOP-11: a rebalance is optional capacity use; only repair and compaction use the reserve
        class: WriteClass::Segment,
    };
    let req = RelocationRequest {
        base,
        current: vec![SlotTarget {
            index: 0,
            node: source.node,
            pool: source.pool,
            node_epoch: NodePlacementEpoch::FIRST,
        }],
    };
    let inv = ScopedInventory {
        snapshot: &snapshot,
        pools: &snapshot.pools,
        namespace_grants: &grants,
        cluster_epoch: snapshot.cluster_epoch,
    };
    let proposal = LocalDevPlacement
        .propose_relocation(&req, &inv)
        .map_err(Refuser::Cp013)?;
    let placement = NamespacePlacement {
        namespace: ns,
        generation: PlacementGeneration::FIRST,
        default_policy: LOCAL_DEV,
        grants,
    };
    // SEAM-11 INV-TOP-12: CP-013 only proposes; the kernel's verdict decides whether anything moves there
    KernelPlacementGuard
        .validate(&proposal, &base, &snapshot, &placement)
        .map_err(Refuser::Kernel)?;
    let to = proposal.slots.first().map(|t| t.pool);
    pools
        .iter()
        .position(|p| p.placement.as_ref().map(|q| q.pool) == to)
        .ok_or(Refuser::NotPlaced)
}

/// S4.4 task 5b: the ID of the pool holding `allocation`.
pub(super) fn pool_of(pools: &[super::PoolData], allocation: [u8; 16]) -> Option<[u8; 16]> {
    pools
        .iter()
        .find(|p| p.allocations.iter().any(|a| a.id == allocation))
        .map(|p| p.id)
}

/// S4.4 task 5b: whether the pool holding `allocation` is past high-water on its fresh reading (one more record would
/// pass it, the kernel's check 5 arithmetic) once `shed` bytes, moved off it and not yet reclaimed, are counted as
/// free: a rebalance source. A stale or missing reading is no source. Atomic loads only.
pub(super) fn rebalance_source(
    pools: &[super::PoolData],
    allocation: [u8; 16],
    shed: u64,
    now: Instant,
) -> bool {
    let Some(view) = pools
        .iter()
        .find(|p| p.allocations.iter().any(|a| a.id == allocation))
        .and_then(|p| p.placement.as_ref()?.view(now))
    else {
        return false;
    };
    let Some(used) = view.usable_bytes.checked_sub(view.free_bytes) else {
        return false;
    };
    view.usable_bytes > 0
        && (u128::from(used.saturating_sub(shed)) + u128::from(SLOT_BYTES)) * 100
            > u128::from(view.usable_bytes) * u128::from(POOL_HIGH_WATER_PCT)
}

/// S4.4 task 5b: the allocation of `ns`, and its pool's ID, that `need` bytes of `ns`'s data in `allocation` move to:
/// [`relocation_target`] from the pool holding `allocation` (at or below its high-water line after the move). `None`
/// when there is none (logged at `debug`).
pub(super) fn rebalance_destination(
    pools: &[super::PoolData],
    allocation: [u8; 16],
    ns: ([u8; 16], [u8; 16]),
    need: u64,
    now: Instant,
) -> Option<([u8; 16], [u8; 16])> {
    let from = pools
        .iter()
        .position(|p| p.allocations.iter().any(|a| a.id == allocation))?;
    let to = match relocation_target(pools, from, ns, need, now) {
        Ok(to) => to,
        Err(r) => {
            tracing::debug!(refuser = ?r, "exec: no rebalance destination");
            return None;
        }
    };
    let pool = pools.get(to)?;
    let a = super::allocation_of(&pool.allocations, ns.0, ns.1)?;
    Some((a.id, pool.id))
}

/// WP-D3-05 slice 5: once a minute, for each open pool whose fresh reading is past high-water, the destination
/// [`relocation_target`] gives its first allocation's data, logged at `info` (or why there is none). Nothing moves:
/// S4.4's rebalance acts on it.
fn log_relocation_targets(pools: &[super::PoolData], now: Instant) {
    for (from, p) in pools.iter().enumerate() {
        let (Some(placement), Some(a)) = (p.placement.as_ref(), p.allocations.first()) else {
            continue;
        };
        if placement.view(now).is_none() || !placement.over_high_water(now) {
            continue;
        }
        match relocation_target(pools, from, (a.tenant, a.namespace), SLOT_BYTES, now) {
            Ok(to) => tracing::info!(
                from,
                to,
                "exec: a pool is past high-water; CP-013's relocation destination, validated by the kernel (WP-D3-05)"
            ),
            Err(r) => {
                let (refuser, reason, _) = Refused {
                    by: r,
                    usable_bytes: 0,
                    free_bytes: 0,
                    needed_bytes: SLOT_BYTES,
                }
                .fields();
                tracing::info!(
                    from,
                    refuser,
                    reason,
                    "exec: a pool is past high-water and has no relocation destination (WP-D3-05)"
                );
            }
        }
    }
}

/// WP-D3-05 slice 1: the home index into `scopes` (the pools taking a PUT's writes, in `pools`' order) at `cursor`:
/// CP-013's headroom pick over those pools' last capacity readings, or the plain rotation when none is known with
/// room. It only orders pools the placement gate already admitted, never adds or drops one: the stripe and EC sets
/// stay the same. No capacity read, lock or allocation: O(pools) atomic loads per call.
pub(super) fn home_of<T>(
    pools: &[super::PoolData],
    scopes: &[(super::DriveId, T)],
    now: Instant,
    cursor: usize,
) -> nv_stx_cp_013_placement::HomePick {
    let view = |i: usize| {
        let (id, _) = scopes.get(i)?;
        pools
            .iter()
            .find(|p| p.id == *id)?
            .placement
            .as_ref()?
            .view(now)
    };
    pick_home(scopes.len(), view, SLOT_BYTES, cursor)
}

/// Whether a home pick fell back to the plain rotation.
pub(super) fn is_round_robin(pick: &nv_stx_cp_013_placement::HomePick) -> bool {
    pick.basis == HomeBasis::RoundRobin
}

/// How many [`CAPACITY_REFRESH`] ticks between two home-pick summaries.
const SUMMARY_TICKS: u32 = 60;

/// WP-D3-05 slice 1: the thread that re-reads every open pool's capacity each [`CAPACITY_REFRESH`], so a PUT's home
/// pick reads only the last readings, and logs once a minute (at `info`, when PUTs ran) how the homes were picked. It
/// ends once the data path is dropped. Without it the readings go stale after [`CAPACITY_STALE`] and every home is the
/// plain rotation, as before this slice.
pub(super) fn spawn_capacity_refresh(data: Weak<OnceLock<super::DataPath>>) {
    let spawned = std::thread::Builder::new()
        .name("nvstx-pool-cap".into())
        .spawn(move || {
            let (mut ticks, mut puts_seen, mut rr_seen) = (0u32, 0usize, 0u64);
            loop {
                std::thread::sleep(CAPACITY_REFRESH);
                let Some(data) = data.upgrade() else {
                    return;
                };
                let Some(d) = data.get() else {
                    continue;
                };
                for p in d.pools.iter().filter_map(|p| p.placement.as_ref()) {
                    p.refresh();
                }
                ticks = ticks.wrapping_add(1);
                if ticks % SUMMARY_TICKS != 0 {
                    continue;
                }
                log_relocation_targets(&d.pools, Instant::now());
                let puts_now = d.next_start.load(Ordering::Relaxed);
                let rr_now = d.homes_round_robin.load(Ordering::Relaxed);
                let (puts, round_robin) = (
                    puts_now.wrapping_sub(puts_seen),
                    rr_now.wrapping_sub(rr_seen),
                );
                (puts_seen, rr_seen) = (puts_now, rr_now);
                if puts == 0 {
                    continue;
                }
                let now = Instant::now();
                let known = d
                    .pools
                    .iter()
                    .filter_map(|p| p.placement.as_ref())
                    .filter(|p| p.view(now).is_some())
                    .count();
                tracing::info!(
                    puts,
                    round_robin,
                    pools = d.pools.len(),
                    pools_known = known,
                    "exec: PUT home pools picked by CP-013's headroom score this minute (WP-D3-05); round_robin counts the \
                     homes no known pool had room for"
                );
            }
        });
    if spawned.is_err() {
        tracing::warn!(
            "exec: no pool capacity thread; PUT home pools fall back to the plain rotation once the open-time readings \
             are stale"
        );
    }
}

// S4.12 D1: its `Disk` capacity fake also drives a pool past high-water under the EC tests (`drive_tests::ec_tests`)
#[cfg(test)]
pub(super) mod tests;
