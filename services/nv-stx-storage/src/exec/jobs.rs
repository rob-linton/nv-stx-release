//! WP-D2-04 task 2, slice 1 (SEAM-16 §3.18.1-§3.18.2): the job coordinator's durable records. A job is a Job `0x82`
//! record and one JobQueueIndex `0x83` entry, written together in one CP-019 transaction; every step below is its own
//! transaction that locks the job row (`get_for_update`), checks it and writes it under its revision:
//! - [`Jobs::enqueue`]: a new `queued` job (a fresh `JobId`, fence 0), claimable now;
//! - [`Jobs::claim`]: the leaderless conditional claim (OD-EXT-13 default (a)): a `queued` job, a `retryable` one that
//!   is due, or a leased one whose lease ended more than [`SKEW_MS`] ago (takeover) becomes `leased` to this holder,
//!   with `fence + 1`, one more attempt and a lease of [`LEASE_MS`]. A live lease held by anyone refuses the claim;
//! - [`Jobs::heartbeat`] (the worker accepted the invocation: `leased` to `running`; slice 5: a running job's lease is
//!   written at most once per [`RENEW_MIN_MS`], a sooner heartbeat is checked on a read only), [`Jobs::checkpoint`] (the
//!   holder's progress, at most 4 KiB) and [`Jobs::finish`] (`succeeded`, or `retryable` and due again) each act only
//!   under the lease they name: the same holder, the same fence, and a lease that has not expired. Anything else is a
//!   resumed job whose lease is gone, refused explicitly and with nothing written (SEAM-16 §3.18.1, MVP §6 L405).
//!
//! Each transition logs one `ext.job` line (job, state, fence, attempt): the job's state on the storage log.
//! Slice 3 retries on the SEAM-20 §3.12 `ext.job` backoff ([`Jobs::finish`]). Slice 4 ends a job that spent its 5
//! attempts, or that was refused for good, in `dead-letter` with its code as the recorded `outcome`, and adds the
//! durable [`Jobs::cancel`]. Residuals (SEAM-16 §3.18): no idempotency key (slice 5), binding, dependencies, outputs,
//! authorised replay or user-facing cancel route yet.
//! [`Jobs::unfinished`] (slice 2) pages the queue index so a restarted coordinator resumes the jobs it left. The lease refusal is coded `MD_LEASE_FENCED` (kind `fenced`): the
//! coordinator decides on the metadata record, so its refusal is SEAM-03's code, for good (owner nv-stx's ruling on
//! #2109, 12 November 2026). SEAM-16 §6.1's `EXT_LEASE_FENCED` is the plugin-facing code, mapped where a refusal leaves
//! storage for a worker or an extension publication (the committed feed's job port, the derived output's job check).
use nv_stx_errors::backoff::EXT_JOB;
use nv_stx_errors::{NvStxError, adm, err, md};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{
    GuardedTxn, JobIdempotencyKey, JobKey, JobQueueIndexKey, MAX_JOB_QUEUE_READ, MarkerPut,
    MetadataAuthority, MetadataScope, TxnOptions, commit_placed,
};
use nv_stx_metadata::records::job::{
    JOB_KIND_HOOK_DELIVERY, Job, JobIdempotencyEntry, JobQueueEntry, JobState, MAX_JOB_OUTCOME_LEN,
    MAX_JOB_PROGRESS_LEN,
};
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_types::id::{BucketId, CommitKind, IdEntropy, InternalGenerationKind, JobId, JobKind};

use super::entropy::OsEntropy;
use crate::stamp::StampClock;
pub(crate) use audit::AuditNode;
#[cfg(test)]
pub(crate) use audit::test_audit_node;

/// SEAM-16 §3.18.2: a lease lasts 60 s.
pub(crate) const LEASE_MS: u64 = 60_000;
/// SEAM-16 §3.18.2: a lapsed lease is taken over only 5 s after it ended (clock skew allowance).
pub(crate) const SKEW_MS: u64 = 5_000;
/// S3.4 slice 5 (XO Q3: a hostile heartbeat flood stays bounded): a running job's lease is written again at most once
/// per 5 s. A heartbeat sooner than that is checked on a read of the durable record and writes nothing; the worker's
/// 15 s cadence (`HEARTBEAT_INTERVAL`) always renews. [DESIGN] interim value, well inside [`LEASE_MS`].
pub(crate) const RENEW_MIN_MS: u64 = 5_000;
/// S3.4 slice 5b (the checkpoint bound, 5a's review M1): a lease's checkpoint is written at most once per second. A
/// sooner one is refused `ADM_RATE_LIMITED` (`overloaded`, retry `backoff`) with nothing written, never answered as
/// written. [DESIGN] interim value.
pub(crate) const CHECKPOINT_MIN_MS: u64 = 1_000;
/// The rate counter's size past which entries older than a lease are dropped (bounded memory under many jobs).
const CHECKPOINTED_PRUNE_AT: usize = 4_096;
/// The PublicationMarker key of a job step's commit.
const MARKER_KEY: &[u8] = b"ext-job";

/// What a HookDelivery job delivers: one outbox event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct JobInput {
    pub(crate) hook: &'static str,
    pub(crate) partition: u16,
    pub(crate) order: u64,
    pub(crate) commit_id: Option<[u8; 16]>,
    /// (Slice 5) SEAM-16 §3.18.3 `IdempotencyKey` ([`idempotency_key`]): an enqueue with a key some job already holds
    /// resolves to that job.
    pub(crate) idempotency: [u8; 32],
    /// (Slice 4, CT-EXT-34) The PluginBinding `(id, generation >= 1)` the job delivers for; `None` on a feed that has no
    /// PluginBinding record (the dev-gate and dev-worker feeds today).
    pub(crate) binding: Option<([u8; 16], u64)>,
}

/// (Slice 5) SEAM-16 §3.18.3 `IdempotencyKey`, as the seam encodes it:
/// `SHA-256("nvstx-ext-idem-v1" ‖ namespace_id[16] ‖ binding_id[16] ‖ binding_generation u64be ‖
/// source_generation_id[16] (zeros if none) ‖ processing_revision u64be ‖ action_len u16be ‖ action_utf8)`.
/// `binding` is `None` (zeros, generation 0) on the dev-gate feed, which has no PluginBinding record yet. The key never
/// holds an outbox event ID or commit order, so a crash replay that re-drives the same version under a new event
/// resolves to the first attempt's job (nv-stx5, one-sync). `None` for an action over 128 bytes (§3.18.3).
pub(crate) fn idempotency_key(
    namespace: &[u8; 16],
    binding: Option<(&[u8; 16], u64)>,
    source_generation: Option<&[u8; 16]>,
    processing_revision: u64,
    action: &str,
) -> Option<[u8; 32]> {
    let len = u16::try_from(action.len()).ok().filter(|l| *l <= 128)?;
    let (bid, bgen) = binding.map_or(([0u8; 16], 0), |(b, g)| (*b, g));
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    ctx.update(b"nvstx-ext-idem-v1");
    ctx.update(namespace);
    ctx.update(&bid);
    ctx.update(&bgen.to_be_bytes());
    ctx.update(source_generation.unwrap_or(&[0u8; 16]));
    ctx.update(&processing_revision.to_be_bytes());
    ctx.update(&len.to_be_bytes());
    ctx.update(action.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    Some(out)
}

/// A lease this holder was granted on `job`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Lease {
    pub(crate) job: JobId,
    pub(crate) fence: u64,
    pub(crate) attempt: u32,
    /// (Slice 4) The binding generation the job ran under when this lease was granted (0 without a binding): the host
    /// serves the lease only from a worker of that generation, and every step under it is refused once the job is
    /// rebound ([`Jobs::rebind`]).
    pub(crate) binding_generation: u64,
    /// (S3.9, CT-EXT-38) The bucket of the job's binding (its event's bucket), set by the feed that claimed the lease
    /// ([`Self::bound_in`]): with it, a checkpoint and [`Jobs::check_lease`] also refuse once the binding moved past
    /// the job's generation (a cancel committed). `None` from [`Jobs::claim`]: not checked.
    pub(crate) binding_bucket: Option<BucketId>,
}

impl Lease {
    /// (S3.9) This lease, with its job's binding in `bucket`.
    pub(crate) fn bound_in(self, bucket: BucketId) -> Self {
        Self {
            binding_bucket: Some(bucket),
            ..self
        }
    }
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
    now_ms: JobClock,
    /// Slice 5b (the checkpoint bound): `job -> (fence, ms)` of the last checkpoint this coordinator wrote for a lease.
    /// A rate counter only: every lease refusal still comes from the durable record.
    checkpointed: std::sync::Mutex<std::collections::HashMap<JobId, (u64, u64)>>,
    /// Every job this coordinator enqueued, in order (tests read the records through them).
    #[cfg(test)]
    pub(crate) enqueued: std::sync::Mutex<Vec<JobId>>,
}

impl core::fmt::Debug for Jobs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Jobs").finish_non_exhaustive()
    }
}

/// A coordinator's clock (P3b-2 S2): the host's [`StampClock`], or a test's own.
#[derive(Clone, Copy)]
enum JobClock {
    Stamp(StampClock),
    #[cfg(test)]
    Test(fn() -> u64),
}

impl Jobs {
    /// A coordinator with a fresh random holder token, timed by `clock`; `None` when the entropy source fails.
    pub(crate) fn new(clock: StampClock) -> Option<Self> {
        let mut holder = [0u8; 16];
        OsEntropy::new().fill(&mut holder).ok()?;
        Some(Self::holding(holder, JobClock::Stamp(clock)))
    }

    /// A coordinator holding leases as `holder` (never all zero: the record refuses an all-zero token), timed by the
    /// test's `now_ms`.
    #[cfg(test)]
    pub(crate) fn with_holder(holder: [u8; 16], now_ms: fn() -> u64) -> Self {
        Self::holding(holder, JobClock::Test(now_ms))
    }

    fn holding(holder: [u8; 16], now_ms: JobClock) -> Self {
        Self {
            holder,
            now_ms,
            checkpointed: std::sync::Mutex::new(std::collections::HashMap::new()),
            #[cfg(test)]
            enqueued: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// This coordinator's clock (Unix ms); `None` when the clock gives no reading (P3b-2 S2: the caller skips).
    pub(crate) fn clock(&self) -> Option<u64> {
        match self.now_ms {
            JobClock::Stamp(c) => c.unix_ms(),
            #[cfg(test)]
            JobClock::Test(f) => Some(f()),
        }
    }

    /// The clock for a write: no reading refuses it retryable (`AUZ_TIME_UNTRUSTED`) before anything is written.
    fn now(&self) -> Result<u64, NvStxError> {
        self.clock().ok_or_else(crate::stamp::time_untrusted)
    }

    /// A new `queued` job for `input`, claimable now; or (slice 5) the job that already holds `input`'s idempotency
    /// key, whatever its state, with nothing written. Two enqueuers racing on one key both write expected-absent, so
    /// one commit fails and its retry resolves to the other's job.
    pub(crate) async fn enqueue<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        input: JobInput,
    ) -> Result<JobId, NvStxError> {
        let job = ids::mint::<Storage, JobKind>(&mut OsEntropy::new())
            .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())?;
        self.enqueue_with(md, scope, bucket, input, job).await
    }

    /// (S3.9 slice 5b) As [`Self::enqueue`], the new job taking the ID `job` instead of a fresh one: a `job.requested`
    /// job is the request's own CommitId as a JobId (the ID the POST answered), so one request event backs one job.
    /// A row of that ID already present without the key refuses the write (expected absent).
    pub(crate) async fn enqueue_as<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        input: JobInput,
        job: JobId,
    ) -> Result<JobId, NvStxError> {
        self.enqueue_with(md, scope, bucket, input, job).await
    }

    async fn enqueue_with<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        input: JobInput,
        job: JobId,
    ) -> Result<JobId, NvStxError> {
        let now = self.now()?;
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
            idempotency_key: input.idempotency.to_vec(),
            exhausted: false,
            replays: 0,
            output_generation: Vec::new(),
            binding_id: input.binding.map(|(b, _)| b.to_vec()).unwrap_or_default(),
            binding_generation: input.binding.map_or(0, |(_, g)| g),
            delete_cursor: Vec::new(),
        };
        let idem = JobIdempotencyKey {
            key: input.idempotency,
        };
        let mut t = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let written = async {
            // slice 5: a key some job holds resolves to that job (§3.18.3: the second resolves to the first)
            if let Some(held) = t.get_for_update::<JobIdempotencyEntry>(&idem).await? {
                let first = <[u8; 16]>::try_from(held.record.job_id.as_slice())
                    .ok()
                    .and_then(|b| JobId::from_bytes(b).ok())
                    .ok_or_else(|| internal("an idempotency entry names no job"))?;
                return Ok(Some(first));
            }
            // a fresh ID: the rows are written expected-absent
            t.put_if_revision(&JobKey { job }, &body, None)?;
            t.put_if_revision(
                &idem,
                &JobIdempotencyEntry {
                    job_id: job.as_bytes().to_vec(),
                },
                None,
            )?;
            let (k, e) =
                index_of(job, &body).ok_or_else(|| internal("a queued job has no index entry"))?;
            t.put(&k, &e)?;
            Ok::<_, NvStxError>(None)
        }
        .await;
        match written {
            Ok(Some(first)) => {
                let _ = t.rollback().await;
                tracing::info!(job = %first.to_text(), "ext.job: the idempotency key resolves to its job");
                return Ok(first);
            }
            Ok(None) => {}
            Err(e) => {
                let _ = t.rollback().await;
                return Err(e);
            }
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
        self.claim_bound(md, scope, bucket, job, None).await
    }

    /// [`Self::claim`], and (S3.9, CT-EXT-38) a job whose record names no binding (Job field 20 empty: a requested job
    /// enqueued with none, or one recorded before S3.9) is bound to `binding` `(id, generation >= 1)` in the claim's own
    /// transaction, before the lease exists, so its publications, checkpoints and output calls recheck that binding's
    /// generation. A job that already names a binding keeps it (a later generation is [`Self::rebind`]'s).
    pub(crate) async fn claim_bound<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        job: JobId,
        binding: Option<([u8; 16], u64)>,
    ) -> Result<Lease, NvStxError> {
        let holder = self.holder;
        let j = self
            .step(md, scope, bucket, job, None, |b, now| {
                // SEAM-16 INV-EXT-33: (S3.9) the fence a cancel's generation bump moves past, recorded with the claim
                if let Some((id, g)) = binding
                    && b.binding_id.is_empty()
                    && g >= 1
                {
                    b.binding_id = id.to_vec();
                    b.binding_generation = g;
                }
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
            binding_generation: j.binding_generation,
            binding_bucket: None,
        })
    }

    /// The holder is working under `lease`: the job is `running` and its lease runs [`LEASE_MS`] from now.
    ///
    /// Slice 5 (XO Q3): a running job renewed less than [`RENEW_MIN_MS`] ago is not written again. The heartbeat is
    /// checked on a read of the durable record (holder, fence, expiry, state and binding generation, as on every
    /// step), so a fenced worker is still refused, and a worker heartbeating in a tight loop costs reads only: at most
    /// one write per job per [`RENEW_MIN_MS`].
    pub(crate) async fn heartbeat<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        lease: &Lease,
    ) -> Result<(), NvStxError> {
        let holder = self.holder;
        if let Some(b) = self.read(md, scope, lease.job).await? {
            let now = self.now()?;
            let renewed_recently =
                b.lease_expires_ms.saturating_sub(now) > LEASE_MS.saturating_sub(RENEW_MIN_MS);
            if b.job_state() == Some(JobState::Running) && renewed_recently {
                return held(&b, &holder, lease, now);
            }
        }
        self.step(md, scope, bucket, lease.job, None, |b, now| {
            held(b, &holder, lease, now)?;
            b.state = u32::from(JobState::Running.code());
            b.lease_expires_ms = now.saturating_add(LEASE_MS);
            Ok(())
        })
        .await
        .map(|_| ())
    }

    /// Records `progress` (at most 4 KiB) as the job's checkpoint, under `lease`: the coordinator's own write (the
    /// feed records the observer's answer here, once per settle). A worker's checkpoint goes through
    /// [`Self::worker_checkpoint`].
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
        // SEAM-16 INV-EXT-33: (S3.9, CT-EXT-38) a lease the feed bound to its binding also checks the binding's
        // generation, so a stale worker's (and the feed's) checkpoint after a cancel is refused
        self.step_in(
            md,
            scope,
            bucket,
            lease.job,
            None,
            lease.binding_bucket,
            |b, now| {
                held(b, &holder, lease, now)?;
                if b.job_state() != Some(JobState::Running) {
                    return Err(internal("a checkpoint before the job runs"));
                }
                b.progress = progress.to_vec();
                Ok(())
            },
        )
        .await
        .map(|_| ())
    }

    /// (S3.9, CT-EXT-38) Whether `lease` is still served, writing nothing: one read-only transaction checks the job's
    /// record as every step does (holder, fence, expiry, state and binding generation) and, for a lease bound to its
    /// binding ([`Lease::bound_in`]), the binding's generation against Job field 21. The output port asks it at a
    /// worker's `begin_output` and `finish_output`; the publication transaction rechecks both on its own locked rows.
    ///
    /// # Errors
    /// `MD_LEASE_FENCED` when the lease is no longer served; the store's failure otherwise.
    pub(crate) async fn check_lease<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        lease: &Lease,
    ) -> Result<(), NvStxError> {
        let now = self.now()?;
        let mut t = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let checked = async {
            let Some(b) = t.get::<Job>(&JobKey { job: lease.job }).await? else {
                return Err(fenced(lease.job, "the job's record is gone"));
            };
            held(&b.record, &self.holder, lease, now)?;
            if let Some(bucket) = lease.binding_bucket {
                let locked = false;
                if let Some(rows) = nv_stx_object_io::pipeline::publication::job_binding_rows(
                    &mut t, bucket, &b.record, locked,
                )
                .await?
                    && rows.admit().is_err()
                {
                    return Err(fenced(
                        lease.job,
                        "the job's binding moved past its generation (cancelled)",
                    ));
                }
            }
            Ok(())
        }
        .await;
        let _ = t.rollback().await;
        checked
    }

    /// A worker's checkpoint (host method 0x0008), slice 5b (a hostile checkpoint flood stays bounded): the lease is
    /// checked first on a read of the durable record (a fenced worker is refused as fenced, with no lock taken), then a
    /// lease's worker checkpoint is written at most once per [`CHECKPOINT_MIN_MS`]; a sooner one is refused
    /// `ADM_RATE_LIMITED` with nothing written. The coordinator's own [`Self::checkpoint`] is not counted.
    pub(crate) async fn worker_checkpoint<M: MetadataAuthority>(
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
        if let Some(b) = self.read(md, scope, lease.job).await? {
            held(&b, &holder, lease, self.now()?)?;
        }
        let now = self.now()?;
        let last = self
            .checkpointed
            .lock()
            .map_err(|_| internal("the checkpoint rate counter is poisoned"))?
            .get(&lease.job)
            .copied();
        if let Some((fence, at)) = last
            && fence == lease.fence
            && now.saturating_sub(at) < CHECKPOINT_MIN_MS
        {
            tracing::warn!(job = %lease.job.to_text(), fence, "ext.job: checkpoint refused, rate limited");
            return Err(NvStxError::builder(adm::ADM_RATE_LIMITED).build());
        }
        self.checkpoint(md, scope, bucket, lease, progress).await?;
        // written: never answer it as failed (a poisoned counter only skips the bookkeeping)
        if let Ok(mut m) = self.checkpointed.lock() {
            if m.len() >= CHECKPOINTED_PRUNE_AT {
                m.retain(|_, (_, at)| now.saturating_sub(*at) < LEASE_MS);
            }
            m.insert(lease.job, (lease.fence, now));
        }
        Ok(())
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
    /// its durable job, never lost. (S3.7 task 4a) A step that ends the job writes its `ext.job.finished` audit event,
    /// sourced at `audit`, in the same transaction.
    pub(crate) async fn finish<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        lease: &Lease,
        how: Finish,
        audit: AuditNode,
    ) -> Result<JobState, NvStxError> {
        let holder = self.holder;
        let draw = match how {
            Finish::Retry(_) => jitter_draw(),
            Finish::Done | Finish::Refused(_) => 0,
        };
        let j = self
            .step(md, scope, bucket, lease.job, Some(audit), |b, now| {
                held(b, &holder, lease, now)?;
                let next = match how {
                    Finish::Done => JobState::Succeeded,
                    Finish::Retry(code) => {
                        b.outcome = outcome_code(code)?;
                        if b.attempts >= EXT_JOB.max_attempts {
                            // slice 5: spent attempts (never a refusal) are what an automatic replay may revive
                            b.exhausted = true;
                            b.next_due_ms = now;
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
                        b.next_due_ms = now;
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
    /// (S3.7 task 4a) It writes the job's `ext.job.finished` audit event, sourced at `audit`, in the same transaction.
    pub(crate) async fn cancel<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        job: JobId,
        audit: AuditNode,
    ) -> Result<(), NvStxError> {
        self.step(md, scope, bucket, job, Some(audit), |b, _| {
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

    /// (Slice 4, CT-EXT-34) The binding `binding` moved to `generation` while the job was unfinished: the job now runs
    /// under that generation, queued and claimable at once by a fresh worker of it. A lease the old generation's
    /// worker holds is fenced (the fence moves), so its heartbeat, checkpoint and late `finish` are refused from this
    /// record, whatever the worker saw (owner constraint §1a). Refused (`MD_LEASE_FENCED`, nothing written) for a job
    /// of another binding or with no binding, a generation not later than the job's, or a job that already ended.
    pub(crate) async fn rebind<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        job: JobId,
        binding: &[u8; 16],
        generation: u64,
    ) -> Result<(), NvStxError> {
        self.step(md, scope, bucket, job, None, |b, now| {
            if b.binding_id.as_slice() != binding.as_slice() || generation <= b.binding_generation {
                return Err(fenced(
                    job,
                    "the job is not on this binding at an earlier generation",
                ));
            }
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
            b.binding_generation = generation;
            b.state = u32::from(JobState::Queued.code());
            b.next_due_ms = now;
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

    /// (Slice 5) The dead-letter HookDelivery jobs of `scope`'s namespace that an automatic replay may revive: their
    /// attempts were spent (`exhausted`), never a refusal, and their outcome is one of [`REPLAYABLE`]. At most `cap`,
    /// oldest first, from one read-only transaction over the JobQueueIndex state 8 range.
    pub(crate) async fn replayable<M: MetadataAuthority>(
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
            let mut after = None;
            loop {
                let page = t
                    .job_queue_after(JobState::DeadLetter.code(), after, MAX_JOB_QUEUE_READ)
                    .await?;
                let full = page.len() >= MAX_JOB_QUEUE_READ as usize;
                for (k, _) in &page {
                    if out.len() >= cap {
                        return Ok(out);
                    }
                    if let Some(j) = t.get::<Job>(&JobKey { job: k.job }).await?
                        && replayable(&j.record)
                    {
                        out.push((k.job, j.record));
                    }
                }
                match page.last() {
                    Some((k, _)) if full => after = Some(*k),
                    _ => break,
                }
            }
            Ok::<_, NvStxError>(out)
        }
        .await;
        let _ = t.rollback().await;
        read
    }

    /// (Slice 5) Replays a dead-letter job (SEAM-16 §3.18.1 `dead_letter --> queued`): only one [`Self::replayable`]
    /// would return, once [`revive_due_ms`] has passed. It is `queued` and due now, its attempts restart and `replays`
    /// counts it; its fence and last outcome stay. Anything else (a refusal, a job that is not dead-letter, or one not
    /// yet due) is refused explicitly, with nothing written. (S3.7, ruling R45) A committed replay writes the job's
    /// `ext.job.replayed` audit event, sourced at `audit`, in the same transaction; a refused one writes none.
    pub(crate) async fn replay<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        job: JobId,
        audit: AuditNode,
    ) -> Result<(), NvStxError> {
        self.step(md, scope, bucket, job, Some(audit), |b, now| {
            if !replayable(b) || now < revive_due_ms(b) {
                return Err(fenced(
                    job,
                    "the job is not a replayable dead-letter, or not yet due",
                ));
            }
            b.state = u32::from(JobState::Queued.code());
            b.exhausted = false;
            b.attempts = 0;
            b.replays = b.replays.saturating_add(1);
            b.next_due_ms = now;
            Ok(())
        })
        .await
        .map(|_| ())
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
    /// follows the new state (removed for a job off the queue). Nothing is written when `f` refuses. (S3.7 task 4a) A
    /// step that moves the job from a non-terminal state to a terminal one writes the job's `ext.job.finished` audit
    /// event (outbox partition 0) in the same transaction, sourced at `audit`; only `finish` and `cancel` can end a
    /// job, and an ending step without an `audit` is refused, writing nothing. (S3.7, ruling R45) Likewise a step that
    /// moves the job from dead-letter back to queued (only `replay` does) writes its `ext.job.replayed` event.
    async fn step<M, F>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        job: JobId,
        audit: Option<AuditNode>,
        f: F,
    ) -> Result<Job, NvStxError>
    where
        M: MetadataAuthority,
        F: FnOnce(&mut Job, u64) -> Result<(), NvStxError>,
    {
        self.step_in(md, scope, bucket, job, audit, None, f).await
    }

    /// [`Self::step`], and (S3.9, CT-EXT-38) with `binding` (the bucket of the job's binding) the job's binding
    /// generation rechecked on the binding's rows read locked in the same transaction, after `f` admitted the step
    /// (`nv_stx_object_io::pipeline::publication::admit_binding_rows`): a binding that moved past the job's generation
    /// (a cancel committed) refuses the step `MD_LEASE_FENCED`, writing nothing.
    #[allow(
        clippy::too_many_arguments,
        reason = "step's arguments plus the binding's bucket"
    )]
    async fn step_in<M, F>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        job: JobId,
        audit: Option<AuditNode>,
        binding: Option<BucketId>,
        f: F,
    ) -> Result<Job, NvStxError>
    where
        M: MetadataAuthority,
        F: FnOnce(&mut Job, u64) -> Result<(), NvStxError>,
    {
        let now = self.now()?;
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
            // SEAM-16 INV-EXT-33: (S3.9, CT-EXT-38) Job field 21 against the binding's live generation, locked
            if let Some(bb) = binding {
                binding_fence(&mut t, bb, job, &cur.record).await?;
            }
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
            // SEAM-18 INV-TEL-02: (S3.7 task 4a, A2) the job's end and its audit event commit together, exactly once
            let ended = cur.record.job_state().is_some_and(|s| !audit::terminal(s))
                && b.job_state().is_some_and(audit::terminal);
            if ended {
                let node =
                    audit.ok_or_else(|| internal("a job-ending step without its audit source"))?;
                t.emit(audit::draft(scope, bucket, node, &b, now)?).await?;
            }
            // (SEAM-18 ruling R45, A2; S3.7) a dead-letter replay and its audit event commit together, exactly once:
            // the job row's compare-and-set above makes a raced replay's commit fail, writing neither
            let replayed = cur.record.job_state() == Some(JobState::DeadLetter)
                && b.job_state() == Some(JobState::Queued);
            if replayed {
                let node = audit.ok_or_else(|| internal("a replay without its audit source"))?;
                t.emit(audit::replayed_draft(scope, bucket, node, &b, now)?)
                    .await?;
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
    // slice 4 (CT-EXT-34): a lease granted under another binding generation is never served
    if b.binding_generation != lease.binding_generation {
        return Err(fenced(
            lease.job,
            "the job was rebound to another binding generation",
        ));
    }
    Ok(())
}

/// (S3.9, CT-EXT-38) The job's binding generation check: `job`'s Job field 21 against its binding's rows in `bucket`,
/// read in `t` (locked) and judged by object-io's one rule (`admit_binding_rows`, the publication's too). A job naming
/// no binding is not checked. A binding that moved past the job's generation (a cancel, a re-enable, a removal; not a
/// drain) is `MD_LEASE_FENCED`, as a moved fence is.
async fn binding_fence<T: GuardedTxn + Send>(
    t: &mut T,
    bucket: BucketId,
    job: JobId,
    b: &Job,
) -> Result<(), NvStxError> {
    let locked = true;
    match nv_stx_object_io::pipeline::publication::job_binding_rows(t, bucket, b, locked).await? {
        Some(rows) if rows.admit().is_err() => Err(fenced(
            job,
            "the job's binding moved past its generation (cancelled)",
        )),
        _ => Ok(()),
    }
}

/// The queue index entry a job in its state holds: `(state, due)` for a claimable or leased job (due at its
/// `next_due_ms` or its lease end), none for a job off the queue.
fn index_of(job: JobId, b: &Job) -> Option<(JobQueueIndexKey, JobQueueEntry)> {
    let state = b.job_state()?;
    let due_ms = match state {
        JobState::Queued | JobState::Retryable => b.next_due_ms,
        JobState::Leased | JobState::Running => b.lease_expires_ms,
        // slice 5: kept for inspection and replay, at the time it was dead-lettered; claiming never reads state 8
        JobState::DeadLetter => b.next_due_ms,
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

/// A refused lease: SEAM-03's `MD_LEASE_FENCED` (kind `fenced`), the coordinator's own code; the plugin-facing
/// `EXT_LEASE_FENCED` is mapped at the boundary (module docs).
fn fenced(job: JobId, why: &'static str) -> NvStxError {
    tracing::warn!(job = %job.to_text(), why, "ext.job: refused");
    NvStxError::builder(md::MD_LEASE_FENCED).build()
}

fn internal(why: &'static str) -> NvStxError {
    tracing::warn!(why, "ext.job: a step was refused");
    NvStxError::builder(err::ERR_INTERNAL).build()
}

/// (Slice 5) The outcomes an automatic replay revives: the delivery could not reach the provider (SEAM-16 §6.1
/// availability codes, `put_admit::gate_failure`'s). A refusal or any other code is never replayed automatically, and
/// that includes (S4.23 piece C) an undelivered webhook's `committed_feed::EGRESS_UNDELIVERED`: a dead-lettered webhook
/// event is never sent again. Keep that code out of this list.
pub(crate) const REPLAYABLE: [&str; 4] = [
    "EXT_PROVIDER_UNAVAILABLE",
    "EXT_PROVIDER_MISSING",
    "EXT_HOOK_TIMEOUT",
    "EXT_WORKER_CRASHED",
];

/// (Slice 5) An automatic replay waits this long after a job was dead-lettered, doubling with each replay (at most
/// 64 times this, about an hour).
pub(crate) const REVIVE_BASE_MS: u64 = 60_000;
/// (Slice 5) A job is replayed automatically at most this many times (about a day of a dead provider at the hourly
/// cap); after that it stays dead-letter until an operator replays it.
pub(crate) const MAX_AUTO_REPLAYS: u32 = 24;

/// Whether `b` is a dead-letter HookDelivery job an automatic replay may revive ([`REPLAYABLE`], fewer than
/// [`MAX_AUTO_REPLAYS`] replays so far).
fn replayable(b: &Job) -> bool {
    b.job_state() == Some(JobState::DeadLetter)
        && b.exhausted
        && b.kind == JOB_KIND_HOOK_DELIVERY
        // a job without a key would be enqueued again when its event is read again (review M2)
        && b.idempotency_key.len() == 32
        && b.replays < MAX_AUTO_REPLAYS
        && REPLAYABLE.contains(&b.outcome.as_str())
}

/// (Slice 5) When a replayable dead-letter job may next be replayed (Unix ms).
pub(crate) fn revive_due_ms(b: &Job) -> u64 {
    b.next_due_ms
        .saturating_add(REVIVE_BASE_MS.saturating_mul(1 << b.replays.min(6)))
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

mod audit;

#[cfg(test)]
mod tests;
