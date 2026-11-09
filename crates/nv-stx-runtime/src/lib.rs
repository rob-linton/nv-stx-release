//! `nv-stx-runtime`: shared service main: runtime builder, panic policy, signals and readiness (SEAM-19).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-19-deployment-runtime.md`.
//! The panic policy of SEAM-01 §3.12 is implemented here from the first commit (CT-WS-22); the runtime builder,
//! signals, `sd_notify`, the supervisor socket and readiness arrive with the work packages that own them.
#![deny(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-19-deployment-runtime.md`).
pub const SEAM_VERSION: &str = "1.0";

pub mod exit;
// the allowlisted module (schemas/workspace/unsafe-allowlist.toml): one read-only adjtimex(2) call
#[allow(unsafe_code)]
pub mod kernel_clock;
pub mod notify;
pub mod panic;
pub mod service;

pub use panic::{
    FailStopGuard, PanicPolicyError, Policy, RequestPanicked, contain_request, fail_stop_scope,
    install_panic_policy,
};
