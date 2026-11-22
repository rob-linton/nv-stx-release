//! `nv-stx-locks`: writer locks, retention, fencing, TrustedTime and FreshnessProvider (SEAM-06).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-06-locking-fencing.md`.
//! Bodies arrive with the work packages that own this crate; so far [`time`], the trusted-time value types of
//! §3.15.4 (SEAM-06 0.2), and its reporting-mode [`time::Evaluator`] (§3.15.1-§3.15.3, §3.15.6); the lock identity
//! digest ([`identity`], §3.5); the lock token ([`token`], §3.8); and the writer-lock record with its acquire,
//! heartbeat, release, orphaning, reconcile and administrative-break transitions ([`writer`], §3.6-§3.7,
//! §3.11-§3.12); and the `lock.changed` payload, [`LockChangeEvent`] ([`change`], §3.18); and (S4.6 Object Lock slice
//! 2) the protection outbox payload, [`ProtectionChangeEvent`] ([`protection`], §3.18), so far for the bucket Object
//! Lock configuration only.
#![forbid(unsafe_code)]

pub mod change;
pub mod identity;
pub mod protection;
pub mod retention;
pub mod time;
pub mod token;
pub mod writer;

pub use change::{LockChangeEvent, LockTransition};
pub use identity::LockIdentity;
pub use protection::{ProtectionChangeEvent, ProtectionChangeKind};
pub use token::{
    CheckedLockToken, LockToken, LockTokenHeader, LockTokenInvalid, LockTokenPayload, applies_to,
    check_plaintext, decode_text, lock_token_fp, open, seal,
};
pub use writer::{
    AcquireRequest, ClientSessionLabel, IdempotencyEntry, LkRefusal, LockAction, LockKind,
    ReconcileRequest, Transition, WriterLockRecord, WriterLockState, acquire, break_lock,
    heartbeat, orphan, reconcile, release,
};

pub use time::{
    BlockReason, Evaluator, InvertedInterval, MonotonicClock, QualifiedNow, ReadTime,
    ReadTimeRefusal, SourceKind, SourceRefusal, TimeEvidenceId, TimeQuality, TimeSource, TimeState,
    TimeUnavailable, UnixMillis,
};

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-06-locking-fencing.md`).
pub const SEAM_VERSION: &str = "1.0";
