//! WP-D2-04 task 2, slice 1 (SEAM-16 §3.18.1-§3.18.2): the job coordinator's durable records. A job is a Job `0x82`
//! record and one JobQueueIndex `0x83` entry, written together in one CP-019 transaction; every step below is its own
//! transaction that locks the job row (`get_for_update`), checks it and writes it under its revision:
//! - [`Jobs::enqueue`]: a new `queued` job (a fresh `JobId`, fence 0), claimable now;
//! - [`Jobs::claim`]: the leaderless conditional claim (OD-EXT-13 default (a)): a `queued` job, a `retryable` one that
//!   is due, or a leased one whose lease ended more than [`SKEW_MS`] ago (takeover) becomes `leased` to this holder,
//!   with `fence + 1`, one more attempt and a lease of [`LEASE_MS`]. A live lease held by anyone refuses the claim;
//! - [`Jobs::heartbeat`] (the worker accepted the invocation: `leased` to `running`), [`Jobs::checkpoint`] (the
//!   holder's progress, at most 4 KiB) and [`Jobs::finish`] (`succeeded`, or `retryable` and due again) each act only
//!   under the lease they name: the same holder, the same fence, and a lease that has not expired. Anything else is a
//!   resumed job whose lease is gone, refused explicitly and with nothing written (SEAM-16 §3.18.1, MVP §6 L405).
//!
//! Each transition logs one `ext.job` line (job, state, fence, attempt): the job's state on the storage log.
//! Slice 3 retries on the SEAM-20 §3.12 `ext.job` backoff ([`Jobs::finish`]). Slice 4 ends a job that spent its 5
//! attempts, or that was refused for good, in `dead-letter` with its code as the recorded `outcome`, and adds the
//! durable [`Jobs::cancel`]. Residuals (SEAM-16 §3.18): no idempotency key (slice 5), binding, dependencies, outputs,
//! authorised replay or user-facing cancel route yet.
//! [`Jobs::unfinished`] (slice 2) pages the queue index so a restarted coordinator resumes the jobs it left. The lease refusal is coded `MD_LEASE_FENCED` (kind `fenced`) until SEAM-16 §6.1's
//! `EXT_LEASE_FENCED` is registered.
use nv_stx_errors::backoff::EXT_JOB;
use nv_stx_errors::{NvStxError, err, md};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{
    GuardedTxn, JobKey, JobQueueIndexKey, MAX_JOB_QUEUE_READ, MarkerPut, MetadataAuthority,
    MetadataScope, TxnOptions, commit_placed,
};
use nv_stx_metadata::records::job::{
    JOB_KIND_HOOK_DELIVERY, Job, JobQueueEntry, JobState, MAX_JOB_OUTCOME_LEN, MAX_JOB_PROGRESS_LEN,
};
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_types::id::{BucketId, CommitKind, IdEntropy, InternalGenerationKind, JobId, JobKind};

use super::entropy::OsEntropy;

/// SEAM-16 §3.18.2: a lease lasts 60 s.
pub(crate) const LEASE_MS: u64 = 60_000;
/// SEAM-16 §3.18.2: a lapsed lease is taken over only 5 s after it ended (clock skew allowance).
pub(crate) const SKEW_MS: u64 = 5_000;
/// The PublicationMarker key of a job step's commit.
const MARKER_KEY: &[u8] = b"ext-job";

/// What a HookDelivery job delivers: one outbox event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct JobInput {
    pub(crate) hook: &'static str,
    pub(crate) partition: u16,
    pub(crate) order: u64,
    pub(crate) commit_id: Option<[u8; 16]>,
}

/// A lease this holder was granted on `job`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Lease {
    pub(crate) job: JobId,
    pub(crate) fence: u64,
    pub(crate) attempt: u32,
}

/// How an attempt ends ([`Jobs::finish`]); each code is a registered SEAM-20 code name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Finish {
    /// Done: `succeeded`.
    Done,
    /// Not done, for the reason `code`: retried on the `ext.job` backoff, or dead-lettered once its attempts are spent.
    Retry(&'static str),
    /// Refused for good with `code`: dead-lettered at once, with `code` as its recorded outcome.
    Refused(&'static str),
}

/// The job coordinator of one storage process: its holder token and its clock (Unix ms).
pub(crate) struct Jobs {
    holder: [u8; 16],
    now_ms: fn() -> u64,
    /// Every job this coordinator enqueued, in order (tests read the records through them).
    #[cfg(test)]
    pub(crate) enqueued: std::sync::Mutex<Vec<JobId>>,
}

impl core::fmt::Debug for Jobs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Jobs").finish_non_exhaustive()
    }
}

/// The bed's wall clock in Unix ms.
pub(crate) fn bed_now_ms() -> u64 {
    crate::acceptor::bed_system_clock().0
}

impl Jobs {
    /// A coordinator with a fresh random holder token; `None` when the entropy source fails.
    pub(crate) fn new(now_ms: fn() -> u64) -> Option<Self> {
        let mut holder = [0u8; 16];
        OsEntropy::new().fill(&mut holder).ok()?;
        Some(Self::with_holder(holder, now_ms))
    }

    /// A coordinator holding leases as `holder` (never all zero: the record refuses an all-zero token).
    pub(crate) fn with_holder(holder: [u8; 16], now_ms: fn() -> u64) -> Self {
        Self {
            holder,
            now_ms,
            #[cfg(test)]
            enqueued: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// A new `queued` job for `input`, claimable now.
    pub(crate) async fn enqueue<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        input: JobInput,
    ) -> Result<JobId, NvStxError> {
        let job = ids::mint::<Storage, JobKind>(&mut OsEntropy::new())
            .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())?;
        let now = (self.now_ms)();
        let body = Job {
            job_id: job.as_bytes().to_vec(),
            kind: JOB_KIND_HOOK_DELIVERY,
            hook: input.hook.into(),
            state: u32::from(JobState::Queued.code()),
            fence: 0,
            lease_holder: Vec::new(),
            lease_expires_ms: 0,
            attempts: 0,
            next_due_ms: now,
            progress: Vec::new(),
            input_partition: u32::from(input.partition),
            input_order: input.order,
            input_commit_id: input.commit_id.map(|c| c.to_vec()).unwrap_or_default(),
            updated_ns: ns(now),
            outcome: String::new(),
        };
        let mut t = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let written = async {
            // a fresh ID: the row is written expected-absent
            t.put_if_revision(&JobKey { job }, &body, None)?;
            let (k, e) =
                index_of(job, &body).ok_or_else(|| internal("a queued job has no index entry"))?;
            t.put(&k, &e)?;
            Ok::<_, NvStxError>(())
        }
        .await;
        if let Err(e) = written {
            let _ = t.rollback().await;
            return Err(e);
        }
        commit(t, bucket).await?;
        log(job, JobState::Queued, 0, 0);
        #[cfg(test)]
        if let Ok(mut e) = self.enqueued.lock() {
            e.push(job);
        }
        Ok(job)
    }

    /// The conditional claim (module doc): the job becomes `leased` to this holder, or the claim is refused.
    pub(crate) async fn claim<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        job: JobId,
    ) -> Result<Lease, NvStxError> {
        let holder = self.holder;
        let j = self
            .step(md, scope, bucket, job, |b, now| {
                let state = b.job_state();
                let claimable = match state {
                    Some(JobState::Queued) => true,
                    Some(JobState::Retryable) => now >= b.next_due_ms,
                    // takeover of a lapsed lease, after the skew allowance
                    Some(JobState::Leased | JobState::Running) => {
                        now >= b.lease_expires_ms.saturating_add(SKEW_MS)
                    }
                    _ => false,
                };
                if !claimable {
                    return Err(fenced(
                        job,
                        "the job is not claimable: leased to another holder or not due",
                    ));
                }
                b.state = u32::from(JobState::Leased.code());
                b.fence = b
                    .fence
                    .checked_add(1)
                    .ok_or_else(|| internal("job fence exhausted"))?;
                b.attempts = b.attempts.saturating_add(1);
                b.lease_holder = holder.to_vec();
                b.lease_expires_ms = now.saturating_add(LEASE_MS);
                Ok(())
            })
            .await?;
        Ok(Lease {
            job,
            fence: j.fence,
            attempt: j.attempts,
        })
    }

    /// The holder is working under `lease`: the job is `running` and its lease runs [`LEASE_MS`] from now.
    pub(crate) async fn heartbeat<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        lease: &Lease,
    ) -> Result<(), NvStxError> {
        let holder = self.holder;
        self.step(md, scope, bucket, lease.job, |b, now| {
            held(b, &holder, lease, now)?;
            b.state = u32::from(JobState::Running.code());
            b.lease_expires_ms = now.saturating_add(LEASE_MS);
            Ok(())
        })
        .await
        .map(|_| ())
    }

    /// Records `progress` (at most 4 KiB) as the job's checkpoint, under `lease`.
    pub(crate) async fn checkpoint<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        lease: &Lease,
        progress: &[u8],
    ) -> Result<(), NvStxError> {
        if progress.len() > MAX_JOB_PROGRESS_LEN {
            return Err(internal("a checkpoint exceeds 4 KiB"));
        }
        let holder = self.holder;
        self.step(md, scope, bucket, lease.job, |b, now| {
            held(b, &holder, lease, now)?;
            if b.job_state() != Some(JobState::Running) {
                return Err(internal("a checkpoint before the job runs"));
            }
            b.progress = progress.to_vec();
            Ok(())
        })
        .await
        .map(|_| ())
    }

    /// Ends the attempt under `lease` with `how` (off the queue unless it is retried):
    /// - [`Finish::Done`] ends it `succeeded`;
    /// - [`Finish::Retry`] leaves it `retryable`, due after the SEAM-20 §3.12 `ext.job` delay for its attempt count
    ///   (1 s doubling to 5 min, ±20 %; the queue index entry moves to that due time, so no claimer takes the retry
    ///   before it), or ends it `dead-letter` once its [`EXT_JOB`] `max_attempts` (5) are spent (SEAM-16 §3.18.1);
    /// - [`Finish::Refused`] ends it `dead-letter` at once. A definitive refusal (under one-sync, a gate's refusal that
    ///   comes after the PUT's ack) is never retried, and the job keeps it as its recorded outcome until an authorised
    ///   replay.
    ///
    /// Retry and Refused record their code as the job's `outcome`; the refused or exhausted event is accounted for by
    /// its durable job, never lost.
    pub(crate) async fn finish<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        lease: &Lease,
        how: Finish,
    ) -> Result<JobState, NvStxError> {
        let holder = self.holder;
        let draw = match how {
            Finish::Retry(_) => jitter_draw(),
            Finish::Done | Finish::Refused(_) => 0,
        };
        let j = self
            .step(md, scope, bucket, lease.job, |b, now| {
                held(b, &holder, lease, now)?;
                let next = match how {
                    Finish::Done => JobState::Succeeded,
                    Finish::Retry(code) => {
                        b.outcome = outcome_code(code)?;
                        if b.attempts >= EXT_JOB.max_attempts {
                            JobState::DeadLetter
                        } else {
                            // the retry waits out its `ext.job` backoff (SEAM-20 §3.12)
                            let wait = u64::try_from(EXT_JOB.delay(b.attempts, draw).as_millis())
                                .unwrap_or(u64::MAX);
                            b.next_due_ms = now.saturating_add(wait);
                            JobState::Retryable
                        }
                    }
                    Finish::Refused(code) => {
                        b.outcome = outcome_code(code)?;
                        JobState::DeadLetter
                    }
                };
                b.state = u32::from(next.code());
                Ok(())
            })
            .await?;
        j.job_state()
            .ok_or_else(|| internal("a finished job has no state"))
    }

    /// Cancels `job` durably (SEAM-16 §3.18.1): a `queued` job becomes `cancelled`; a `leased`, `running` or `retryable`
    /// one becomes `cancelled` with `fence + 1`, so its holder's later checkpoint or finish is refused and nothing it
    /// does under the old lease counts. A job that already ended (succeeded, dead-letter, cancelled) is refused
    /// explicitly, with nothing written. The cancel needs no lease: it is the coordinator's, not a holder's, step.
    pub(crate) async fn cancel<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        job: JobId,
    ) -> Result<(), NvStxError> {
        self.step(md, scope, bucket, job, |b, _| {
            match b.job_state() {
                Some(JobState::Queued) => {}
                Some(JobState::Leased | JobState::Running | JobState::Retryable) => {
                    b.fence = b
                        .fence
                        .checked_add(1)
                        .ok_or_else(|| internal("job fence exhausted"))?;
                }
                _ => return Err(fenced(job, "the job already ended")),
            }
            b.state = u32::from(JobState::Cancelled.code());
            Ok(())
        })
        .await
        .map(|_| ())
    }

    /// (Slice 2) Every unfinished HookDelivery job of `scope`'s namespace (queued, leased, running or retryable), at
    /// most `cap`, from one read-only transaction that pages the JobQueueIndex state by state and reads each job: what
    /// a restarted coordinator resumes instead of enqueuing its events again. A job whose record no longer holds the
    /// indexed state (it moved on after the read timestamp) is skipped.
    pub(crate) async fn unfinished<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        cap: usize,
    ) -> Result<Vec<(JobId, Job)>, NvStxError> {
        let mut t = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let read = async {
            let mut out = Vec::new();
            for state in [
                JobState::Queued,
                JobState::Retryable,
                JobState::Leased,
                JobState::Running,
            ] {
                let mut after = None;
                loop {
                    let page = t
                        .job_queue_after(state.code(), after, MAX_JOB_QUEUE_READ)
                        .await?;
                    let full = page.len() >= MAX_JOB_QUEUE_READ as usize;
                    for (k, _) in &page {
                        if out.len() >= cap {
                            return Ok(out);
                        }
                        if let Some(j) = t.get::<Job>(&JobKey { job: k.job }).await?
                            && j.record.job_state() == Some(state)
                            && j.record.kind == JOB_KIND_HOOK_DELIVERY
                        {
                            out.push((k.job, j.record));
                        }
                    }
                    match page.last() {
                        Some((k, _)) if full => after = Some(*k),
                        _ => break,
                    }
                }
            }
            Ok::<_, NvStxError>(out)
        }
        .await;
        let _ = t.rollback().await;
        read
    }

    /// The job's record, from a read-only transaction; `None` if there is none.
    pub(crate) async fn read<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        job: JobId,
    ) -> Result<Option<Job>, NvStxError> {
        let mut t = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let got = t.get::<Job>(&JobKey { job }).await;
        let _ = t.rollback().await;
        Ok(got?.map(|v| v.record))
    }

    /// One locked read-check-write of `job`: `f` checks and changes the body at the transaction's `now`; the index entry
    /// follows the new state (removed for a job off the queue). Nothing is written when `f` refuses.
    async fn step<M, F>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        job: JobId,
        f: F,
    ) -> Result<Job, NvStxError>
    where
        M: MetadataAuthority,
        F: FnOnce(&mut Job, u64) -> Result<(), NvStxError>,
    {
        let now = (self.now_ms)();
        let mut t = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let written = async {
            let key = JobKey { job };
            let Some(cur) = t.get_for_update::<Job>(&key).await? else {
                return Err(internal("no such job"));
            };
            let mut b = cur.record.clone();
            f(&mut b, now)?;
            b.updated_ns = ns(now);
            t.put_if_revision(&key, &b, Some(cur.revision))?;
            let old = index_of(job, &cur.record);
            let new = index_of(job, &b);
            if let Some((k, _)) = old
                && new.map(|(n, _)| n) != Some(k)
            {
                t.delete::<JobQueueEntry>(&k)?;
            }
            if let Some((k, e)) = new {
                t.put(&k, &e)?;
            }
            Ok::<_, NvStxError>(b)
        }
        .await;
        let b = match written {
            Ok(b) => b,
            Err(e) => {
                let _ = t.rollback().await;
                return Err(e);
            }
        };
        commit(t, bucket).await?;
        if let Some(s) = b.job_state() {
            log(job, s, b.fence, b.attempts);
            if s == JobState::DeadLetter {
                // reported until an authorised replay, SEAM-16 §3.18.1 (`EXT_JOB_DEAD_LETTER` once registered)
                tracing::warn!(job = %job.to_text(), outcome = %b.outcome, attempt = b.attempts, "ext.job: dead-letter");
            }
        }
        Ok(b)
    }
}

/// The lease check of every step after the claim: the same holder, the same fence, a lease still running, a job still
/// leased or running. A resumed job whose lease expired or moved on is refused explicitly.
fn held(b: &Job, holder: &[u8; 16], lease: &Lease, now: u64) -> Result<(), NvStxError> {
    let state = b.job_state();
    if b.lease_holder.as_slice() != holder.as_slice() || b.fence != lease.fence {
        return Err(fenced(
            lease.job,
            "the job's lease moved to another holder or fence",
        ));
    }
    if now >= b.lease_expires_ms {
        return Err(fenced(lease.job, "the job's lease expired"));
    }
    if !matches!(state, Some(JobState::Leased | JobState::Running)) {
        return Err(fenced(lease.job, "the job is no longer leased"));
    }
    Ok(())
}

/// The queue index entry a job in its state holds: `(state, due)` for a claimable or leased job (due at its
/// `next_due_ms` or its lease end), none for a job off the queue.
fn index_of(job: JobId, b: &Job) -> Option<(JobQueueIndexKey, JobQueueEntry)> {
    let state = b.job_state()?;
    let due_ms = match state {
        JobState::Queued | JobState::Retryable => b.next_due_ms,
        JobState::Leased | JobState::Running => b.lease_expires_ms,
        _ => return None,
    };
    Some((
        JobQueueIndexKey {
            state: state.code(),
            due_ns: due_ms.saturating_mul(1_000_000),
            job,
        },
        JobQueueEntry { fence: b.fence },
    ))
}

/// The status line of one transition.
fn log(job: JobId, state: JobState, fence: u64, attempt: u32) {
    tracing::info!(
        job = %job.to_text(),
        state = state.name(),
        fence,
        attempt,
        "ext.job"
    );
}

/// A refused lease (SEAM-16 §6.1 `EXT_LEASE_FENCED`'s kind, `fenced`, under `MD_LEASE_FENCED` until it is
/// registered).
fn fenced(job: JobId, why: &'static str) -> NvStxError {
    tracing::warn!(job = %job.to_text(), why, "ext.job: refused");
    NvStxError::builder(md::MD_LEASE_FENCED).build()
}

fn internal(why: &'static str) -> NvStxError {
    tracing::warn!(why, "ext.job: a step was refused");
    NvStxError::builder(err::ERR_INTERNAL).build()
}

/// `code` as a job outcome: a registered code name fits the record's `[A-Z0-9_]{0,64}`; anything else is refused
/// before the step writes.
fn outcome_code(code: &str) -> Result<String, NvStxError> {
    let ok = code.len() <= MAX_JOB_OUTCOME_LEN
        && code
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_');
    if ok {
        Ok(code.to_owned())
    } else {
        Err(internal("a job outcome is not a code name"))
    }
}

/// One uniform draw for the backoff jitter, from the OS CSPRNG. If the source fails, the lowest draw (the delay's
/// lower bound, never zero for `ext.job`): only the spread is lost, never the wait.
fn jitter_draw() -> u64 {
    let mut b = [0u8; 16];
    if OsEntropy::new().fill(&mut b).is_err() {
        tracing::warn!("ext.job: no entropy for the backoff jitter; the lowest delay is used");
        return 0;
    }
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[..8]);
    u64::from_le_bytes(w)
}

fn ns(ms: u64) -> i64 {
    i64::try_from(ms.saturating_mul(1_000_000)).unwrap_or(i64::MAX)
}

/// Commits a job step with its reconcile identity (SEAM-20 INV-ERR-13), as the feed's cursor commit does: a fresh
/// commit and generation under the noting PUT's bucket and [`MARKER_KEY`].
async fn commit<T: GuardedTxn + Send>(t: T, bucket: BucketId) -> Result<(), NvStxError> {
    let marker = PublicationMarker {
        commit_id: fresh::<CommitKind>()?.to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: bucket.as_bytes().to_vec(),
        key: MARKER_KEY.to_vec(),
        generation: fresh::<InternalGenerationKind>()?.to_vec(),
        expires_after_ns: 0,
    };
    // D37 K1: a job step publishes no object; its marker stays at `0x16 commit_id`
    commit_placed(t, MarkerPut::standalone, marker).await?;
    Ok(())
}

/// A fresh storage-kernel ID of kind `K` (SEAM-02 INV-DM-24: random, never derived).
fn fresh<K: ids::IssuedBy<Storage>>() -> Result<[u8; 16], NvStxError> {
    ids::mint::<Storage, K>(&mut OsEntropy::new())
        .map(|id| *id.as_bytes())
        .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())
}

#[cfg(test)]
mod tests;
