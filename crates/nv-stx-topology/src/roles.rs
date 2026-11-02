//! Deployment roles (SEAM-11 §3.8).
//!
//! `DeploymentRole` is declared in `nv-stx-types` (SEAM-02 §3.7, 0.21) because L2 `nv-stx-net` needs it and cannot
//! depend on this crate (the edge `nv-stx-topology -> nv-stx-net` exists). This seam owns its meaning, codes and text
//! forms (§3.8 table; INV-TOP-51, CT-TOP-56). `RoleAssignment` and the profile matrix arrive with their work package.

pub use nv_stx_types::DeploymentRole;
