//! `nv-stx-runtime`: shared service main: runtime builder, panic policy, signals and readiness (SEAM-19).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-19-deployment-runtime.md`.
//! The panic policy of SEAM-01 §3.12 is implemented here from the first commit (CT-WS-22); the runtime builder,
//! signals, `sd_notify`, the supervisor socket and readiness arrive with the work packages that own them.
#![forbid(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-19-deployment-runtime.md`).
pub const SEAM_VERSION: &str = "1.0";

pub mod effective_file;
pub mod exit;
pub mod notify;
pub mod panic;
/// Quiet placement (SEAM-19 §3.10 table `placement`): the lb's and storage's feature, never the agent's.
#[cfg(feature = "placement")]
pub mod placement;
pub mod service;

pub use panic::{
    FailStopGuard, PanicPolicyError, Policy, RequestPanicked, contain_request, fail_stop_scope,
    install_panic_policy,
};
