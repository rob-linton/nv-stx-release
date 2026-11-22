//! `nv-stx-topology`: inventory, rack tags, membership, PlacementPolicy and MaintenancePlanner (SEAM-11).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-11-cluster-topology.md`.
//! Bodies arrive with the work packages that own this crate; so far the node inventory report prototype
//! (`report`, §3.5; WP-M0-14 task 5), the `DeploymentRole` codes and text forms (`roles`, §3.8; 0.5) and the
//! `local-dev` subset of the placement contract with `HaClaim` (`placement`, §3.20, §3.14; WP-D0-15 task 5) and a node's
//! rack-pool key and eligibility (`rack_pool`, §3.16; WP-D3-05), and the failure-domain feasibility evaluator with the
//! `replica3-server1` copies layout (`protection`, §3.11-§3.12; S4.32 slice S1), and the per-PUT layout evaluators
//! with their coverage and the target policy (`layout`; S4.32 slices S1b, S1e).
#![forbid(unsafe_code)]

pub mod layout;
/// OQ-D0-17 (B) slice 1: the quorum verdict on restarting one PD member or TiKV store (§3.15, one-member case).
pub mod meta_quorum;
pub mod meta_roll;
pub mod placement;
pub mod protection;
pub mod rack_pool;
pub mod report;
pub mod roles;

pub use layout::{
    BodyClass, Case, Coverage, DEFAULT_FORGET_AFTER_MS, DefaultLayout, EcLayout, Layout,
    MemberFacts, PieceTarget, PooledCopiesLayout, PutView, Refusal, Selected, TargetPolicy,
    degraded_layout, metadata_tolerated_servers, select_layout, target_policy,
};
pub use placement::{
    AllocationProposal, AllocationRequest, CLUSTER_REPAIR_RESERVE_PCT, CheckOutcome, HaClaim,
    NamespaceGrantView, NamespacePlacement, NodeLifecycle, NodeView, OpaqueNamespaceRef,
    OpaquePoolRef, POOL_HIGH_WATER_PCT, PlacementError, PlacementGuard, PlacementPolicy,
    PlacementReject, PolicyLabel, PoolCapacityView, PoolState, ProposalRationale,
    ProtectionPolicyId, ProtectionPolicyRef, RelocationRequest, ScopedInventory, SlotTarget,
    TopologySnapshot, ValidatedPlacement, WriteClass, ha_claim,
};
pub use protection::{
    CATALOGUE_V1_REVISION, CopiesLayout, CopyTarget, DataVerdict, DomainLevel, FeasibilityReport,
    Infeasibility, LayoutRefusal, MetadataVerdict, ProtectionPolicy, ProtectionScheme, check,
    select_copies,
};
pub use rack_pool::{NodeRackPool, RackKey, RackPoolState, node_rack_pool};
pub use roles::DeploymentRole;

pub use report::{
    Claimed, DpuClass, DpuFacts, ExecutionMode, HostFacts, InventoryClaimSource, InventoryError,
    NicFacts, NicKind, NodeCount, NodeInventoryReport, ObservedAt, ProbeFacts,
    build_generic_report, build_report, count_nodes,
};

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-11-cluster-topology.md`).
pub const SEAM_VERSION: &str = "1.0";
