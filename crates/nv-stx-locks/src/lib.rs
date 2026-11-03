//! `nv-stx-locks`: writer locks, retention, fencing, TrustedTime and FreshnessProvider (SEAM-06).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-06-locking-fencing.md`.
//! Bodies arrive with the work packages that own this crate. So far: [`time`], the trusted-time value types of
//! §3.15.4 (SEAM-06 0.2), and [`protection`], the `version-protection.v1` bytes of §3.14.1 (SEAM-06 0.5).
#![forbid(unsafe_code)]

pub mod protection;
pub mod time;

pub use protection::VersionProtection;
pub use time::{
    BlockReason, InvertedInterval, MonotonicClock, QualifiedNow, TimeEvidenceId, TimeQuality,
    TimeState, TimeUnavailable, UnixMillis,
};

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-06-locking-fencing.md`).
pub const SEAM_VERSION: &str = "0.5";
