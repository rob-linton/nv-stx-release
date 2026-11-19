//! S4.3 slice C2: the publication guard of SEAM-03 ruling R-S43C1-c (nv-stx5 and nv-stx7, 16 November 2026). A key
//! version that stopped issuing can retire only once no record sealed under one of its DEK leases can still publish;
//! the KMS proves that by time, so storage must bound how late such a record publishes.
//!
//! - **What is guarded.** A single-request publication whose client answer has not been sent: a PUT, a CopyObject
//!   destination (it publishes through the PUT path), an UploadPart's own staging commit (UploadPartCopy commits
//!   through it). CompleteMultipartUpload is not guarded (its parts committed under their own guard). Only a
//!   publication that carries a [`LeaseGuard`] is guarded: a record with no lease deadline (a raw record, or a sealer
//!   without leases) is not.
//! - **Never an acknowledged write.** A publication with [`PublishRequest::answered`] set (a one-sync PUT, part or
//!   Complete published after its answer, its replay at a start, a retried background publication, a crash-recovered
//!   carrier) is never refused by the guard, whatever it carries ([`guard_of`]): its client already holds a success
//!   (SEAM-05 INV-IO-01), so the census blocks on it instead (storage's pending one-sync set).
//! - **The check.** Inside the publication transaction, just before its commit, `CLOCK_BOOTTIME` is read through the
//!   caller's [`MonotonicClock`] (the clock the lease's local deadline is kept on, never a wall clock or trusted
//!   time). When `now > oldest_deadline + G` the transaction is rolled back and the publication refused with the
//!   retryable `IO_ADMISSION_REJECTED` (kind `overloaded`, S3 `503 SlowDown`, effect none): nothing is published. The
//!   same check runs once before any transaction ([`precheck`]), so a chunked PUT or a part with leaf pages stages
//!   nothing either when it is already late.
//! - **The commit bound D.** The commit runs within `D - (now - checked)` of the check ([`guarded_commit`]): with no
//!   time left it is refused rather than committed, and a commit still running at D is dropped and reported
//!   `IO_COMMIT_AMBIGUOUS` under its `CommitId` (SEAM-05 INV-IO-21: reconciled through its marker, whose `Abandoned`
//!   withdrawal and `Committed` commit exclude each other, INV-IO-44). The store's commit has no deadline of its own
//!   (CP-019 `commit_many` takes none), so D is this bound.
//!
//! G and D are passed in by the caller (storage passes the KMS's `retire::PUBLISH_GRACE_MS` and
//! `retire::PUBLICATION_COMMIT_MAX_MS`); object-io depends on no key crate.

use core::future::Future;
use std::time::Duration;

use nv_stx_errors::{NvStxError, io};
use nv_stx_locks::time::MonotonicClock;
use nv_stx_metadata::authority::{CommitOutcome, GuardedTxn};
use nv_stx_types::id::CommitId;

use super::publication::{PublishRequest, commit_ambiguous};
use super::put::PutReady;

/// The static origin of the guard's refusals (operator audience only).
const ORIGIN: &str = "nv-stx-object-io/pipeline.lease_guard";

const NS_PER_MS: u64 = 1_000_000;

/// R-S43C1-c's two numbers, as the caller passes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicationTiming {
    /// `G`: how long after its DEK lease's local deadline a sealed record may still publish, in ms.
    pub grace_ms: u64,
    /// `D`: the longest a guarded publication's metadata commit may take after the guard's check, in ms.
    pub commit_max_ms: u64,
}

/// The guard one publication carries ([`PublishRequest::lease_guard`]): the oldest lease deadline over its sealed
/// records, the timing, and the node's `CLOCK_BOOTTIME`.
#[derive(Clone, Copy)]
pub struct LeaseGuard<'a> {
    oldest_deadline_ns: u64,
    timing: PublicationTiming,
    clock: &'a dyn MonotonicClock,
}

impl core::fmt::Debug for LeaseGuard<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LeaseGuard")
            .field("oldest_deadline_ns", &self.oldest_deadline_ns)
            .field("timing", &self.timing)
            .finish_non_exhaustive()
    }
}

impl<'a> LeaseGuard<'a> {
    /// The guard of records whose oldest DEK lease local deadline is `oldest_deadline_ns` (`CLOCK_BOOTTIME` ns), read
    /// against `clock`.
    #[must_use]
    pub fn new(
        oldest_deadline_ns: u64,
        timing: PublicationTiming,
        clock: &'a dyn MonotonicClock,
    ) -> Self {
        Self {
            oldest_deadline_ns,
            timing,
            clock,
        }
    }

    /// The guard of `ready`'s records ([`PutReady::oldest_lease_deadline_ns`]); `None` when none carries a lease
    /// deadline, which leaves the publication unguarded.
    #[must_use]
    pub fn for_ready(
        ready: &PutReady,
        timing: PublicationTiming,
        clock: &'a dyn MonotonicClock,
    ) -> Option<Self> {
        ready
            .oldest_lease_deadline_ns()
            .map(|d| Self::new(d, timing, clock))
    }

    /// The timing this guard enforces.
    #[must_use]
    pub fn timing(&self) -> PublicationTiming {
        self.timing
    }

    /// The oldest lease deadline it guards (`CLOCK_BOOTTIME` ns).
    #[must_use]
    pub fn oldest_deadline_ns(&self) -> u64 {
        self.oldest_deadline_ns
    }

    /// The check: `CLOCK_BOOTTIME` now, refused when it is past `oldest_deadline + G`. Returns the reading, from which
    /// the commit bound runs.
    fn check(&self) -> Result<u64, NvStxError> {
        let now = self.clock.boottime_ns();
        let limit = self
            .oldest_deadline_ns
            .saturating_add(self.timing.grace_ms.saturating_mul(NS_PER_MS));
        if now > limit {
            // counts only: the record's identity and key are never logged
            tracing::warn!(
                err.code = "IO_ADMISSION_REJECTED",
                overdue_ms = (now - limit) / NS_PER_MS,
                grace_ms = self.timing.grace_ms,
                "io.publish: a sealed record's DEK lease deadline + G has passed; the publication is refused (R-S43C1-c), nothing published"
            );
            return Err(late());
        }
        Ok(now)
    }

    /// What is left of D since `checked` (a reading of [`Self::check`]).
    fn commit_left(&self, checked: u64) -> Duration {
        let d = self.timing.commit_max_ms.saturating_mul(NS_PER_MS);
        let spent = self.clock.boottime_ns().saturating_sub(checked);
        Duration::from_nanos(d.saturating_sub(spent))
    }
}

/// The guard's refusal: retryable (a fresh PUT seals under a fresh lease), nothing published.
fn late() -> NvStxError {
    NvStxError::builder(io::IO_ADMISSION_REJECTED)
        .effect(nv_stx_errors::Effect::None)
        .origin(ORIGIN)
        .build()
}

/// The guard `req` is held to: its [`PublishRequest::lease_guard`], unless the publication is of an acknowledged write
/// ([`PublishRequest::answered`]), which is never refused for a lease (R-S43C1-c; SEAM-05 INV-IO-01).
pub(crate) fn guard_of<'a>(req: &PublishRequest<'a>) -> Option<LeaseGuard<'a>> {
    // SEAM-05 INV-IO-01: its client already holds a success, so a lease never refuses it (the census waits instead)
    if req.answered {
        return None;
    }
    req.lease_guard
}

/// The check before any transaction of `req`'s publication (a chunked PUT's chunk staging, a part's leaf pages), so a
/// publication already late writes nothing at all.
///
/// # Errors
/// `IO_ADMISSION_REJECTED` when `req` is guarded and its oldest lease deadline + G has passed.
pub(crate) fn precheck(req: &PublishRequest<'_>) -> Result<(), NvStxError> {
    guard_of(req).map_or(Ok(()), |g| g.check().map(|_| ()))
}

/// Commits `txn` through `commit` under `guard` (none: `commit` as is). The guard's check runs first, inside the
/// transaction (refused: `txn` rolled back, nothing committed); then the commit, within what is left of D since the
/// check: none left refuses (rolled back), and a commit still running at D is dropped and reported
/// `IO_COMMIT_AMBIGUOUS` under `commit_id`, to be reconciled through its marker.
///
/// # Errors
/// `IO_ADMISSION_REJECTED` (the check, or no time left of D); `IO_COMMIT_AMBIGUOUS` (D ran out during the commit);
/// `commit`'s own errors.
pub(crate) async fn guarded_commit<T, F, Fut>(
    guard: Option<LeaseGuard<'_>>,
    txn: T,
    commit_id: CommitId,
    commit: F,
) -> Result<CommitOutcome, NvStxError>
where
    T: GuardedTxn,
    F: FnOnce(T) -> Fut,
    Fut: Future<Output = Result<CommitOutcome, NvStxError>>,
{
    let Some(g) = guard else {
        return commit(txn).await;
    };
    let checked = match g.check() {
        Ok(t) => t,
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    let left = g.commit_left(checked);
    if left.is_zero() {
        let _ = txn.rollback().await;
        tracing::warn!(
            err.code = "IO_ADMISSION_REJECTED",
            commit_max_ms = g.timing.commit_max_ms,
            "io.publish: D passed between the publication guard's check and the commit; refused, nothing published"
        );
        return Err(late());
    }
    match tokio::time::timeout(left, commit(txn)).await {
        Ok(r) => r,
        Err(_) => {
            // SEAM-05 INV-IO-21: the commit may or may not have landed; reconciled by CommitId, never replayed
            tracing::warn!(
                err.code = "IO_COMMIT_AMBIGUOUS",
                commit_max_ms = g.timing.commit_max_ms,
                "io.publish: a guarded commit outran D; its outcome is reconciled through its marker"
            );
            Err(commit_ambiguous(commit_id))
        }
    }
}
