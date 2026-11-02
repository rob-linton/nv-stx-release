//! `nv-stx-topology`: inventory, rack tags, membership, PlacementPolicy and MaintenancePlanner (SEAM-11).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-11-cluster-topology.md`.
//! Bodies arrive with the work packages that own this crate; so far the node inventory report prototype
//! (`report`, §3.5; WP-M0-14 task 5) and the `DeploymentRole` codes and text forms (`roles`, §3.8; 0.5).
#![forbid(unsafe_code)]

pub mod report;
pub mod roles;

pub use roles::DeploymentRole;

pub use report::{
    Claimed, DpuClass, DpuFacts, ExecutionMode, HostFacts, InventoryClaimSource, InventoryError,
    NicFacts, NicKind, NodeCount, NodeInventoryReport, ObservedAt, ProbeFacts,
    build_generic_report, build_report, count_nodes,
};

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-11-cluster-topology.md`).
pub const SEAM_VERSION: &str = "0.5";
