//! `nv-stx-locks`: writer locks, retention, fencing, TrustedTime and FreshnessProvider (SEAM-06).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-06-locking-fencing.md`.
//! Bodies arrive with the work packages that own this crate; so far [`time`], the trusted-time value types of
//! §3.15.4 (SEAM-06 0.2), and its reporting-mode [`time::Evaluator`] (§3.15.1-§3.15.3, §3.15.6).
#![forbid(unsafe_code)]

pub mod time;

pub use time::{
    BlockReason, Evaluator, InvertedInterval, MonotonicClock, QualifiedNow, SourceKind,
    SourceRefusal, TimeEvidenceId, TimeQuality, TimeSource, TimeState, TimeUnavailable, UnixMillis,
};

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-06-locking-fencing.md`).
pub const SEAM_VERSION: &str = "0.6";
