//! `nv-stx-admission`: quotas, admission and backpressure (SEAM-21).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-21-admission-quotas.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-21-admission-quotas.md`).
pub const SEAM_VERSION: &str = "1.0";

pub mod bucket;
pub mod ceiling;
pub mod dims;
pub mod escrow;
pub mod limits;
pub mod scope;

pub use ceiling::{Ceiling, ChainScope, Constraint, effective_ceiling, remaining_admissible};
pub use dims::{DimensionCode, DimensionRegistry, DimensionRow};
pub use limits::{BurstPolicy, LimitTerms, LimitValue, LimitValueError};
