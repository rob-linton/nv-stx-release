//! (S4.25 task 2; SEAM-16 §3.15 `MutationProposal::Delete`, INV-EXT-26/33) A job's proposed version delete, rechecked
//! and applied by the derived sink through the ordinary SEAM-05 version delete (object-io `delete_job_version`), or
//! refused or deferred with nothing deleted. HARD RULE (XO, 23 November 2026): nothing is ever deleted early or on a
//! stale version, and any recheck that cannot be evaluated defers. In order, before the delete's transaction:
//! - **Trusted time.** The sink's qualified time (the folder clock: the storage time sampler's bounds); none defers
//!   (`LK_TIME_UNQUALIFIED`). The grant's expiry is judged at its upper bound (an expiry that may have passed has).
//! - **Grant and identity.** The job's DestinationGrant pointer (its binding's, as an output's) must be named; the job
//!   principal is the binding's (`job_extension_of`). CP-019's `read_job_delete_facts` decides, in one snapshot, the
//!   invoking principal's own `s3:DeleteObjectVersion` on the key (the namespace's evaluator, the bucket's owner and
//!   policy, Active membership); a deny or no invoker refuses `EXT_CAPABILITY_DENIED`. A bucket that has folders
//!   defers: no folder delete decision exists yet, so it cannot be evaluated.
//! - **Context.** `mint_job_delete_context`: the source event's tenant, namespace and epoch, the fresh read, the job
//!   principal, operation DeleteObject with the key and the version the snapshot resolved (a moved epoch mints nothing
//!   and defers).
//!
//! In the delete's own transaction (object-io): the namespace epoch and the writer lock (the fenced BucketRecord read;
//! `LK_*` defers), the job row at its fence and the grant row covering the bucket and release (locked; refused or
//! fenced), the bucket policy the decision bound (moved: deferred), the version still the key's current one
//! (`IO_PRECONDITION_FAILED`, refused), and its legal hold and retention judged at the sink's retention time
//! ([`DerivedSink::retention_time`]: unqualified in every product build, OD-LK-25, so a version with a retention defers).
use nv_stx_extension_api::publication::{
    MutationOutcome, MutationProposal, MutationRequest, OutputGrant, PublishFailure,
};
use nv_stx_metadata::authority::{DestinationGrantKey, JobKey};
use nv_stx_metadata::records::destination_grant::DestinationGrant;
use nv_stx_metadata::records::job::{Job, JobState};
use nv_stx_metadata::records::policy_state::BucketRecord;
use nv_stx_object_io::pipeline::delete::{DeleteJob, DeleteRequest, JobDelete, delete_job_version};
use nv_stx_object_io::pipeline::publication::admit_grant_row;
use nv_stx_types::PublicVersionSelector;
use nv_stx_types::id::{CommitKind, DestinationGrantId, JobId, OutboxEventKind};
use nv_stx_types::version::VersionToken;

use super::*;

/// What a delete attempt's job and grant rows were seen as, so the sink tells a fenced job from a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    Fenced,
    Denied,
    PolicyMoved,
}

/// The job a proposed delete runs under ([`DeleteJob`]): its row at the lease's fence, its grant covering the bucket and
/// release at the qualified time's upper bound, and the bucket policy generation the rights decision bound.
#[derive(Debug)]
struct DeleteJobRow {
    job: JobId,
    fence: u64,
    bucket: BucketId,
    grant: DestinationGrantId,
    release_digest: [u8; 32],
    now_ms: u64,
    bucket_policy: u64,
    seen: Mutex<Option<Seen>>,
}

impl DeleteJobRow {
    fn refuse(&self, why: Seen) -> NvStxError {
        if let Ok(mut s) = self.seen.lock() {
            *s = Some(why);
        }
        NvStxError::builder(match why {
            Seen::Fenced => nv_stx_errors::md::MD_LEASE_FENCED,
            Seen::Denied => ext::EXT_CAPABILITY_DENIED,
            Seen::PolicyMoved => nv_stx_errors::io::IO_PUBLISH_CONFLICT,
        })
        .build()
    }

    fn seen(&self) -> Option<Seen> {
        self.seen.lock().ok().and_then(|s| *s)
    }
}

impl DeleteJob for DeleteJobRow {
    fn key(&self) -> JobKey {
        JobKey { job: self.job }
    }

    fn grant(&self) -> DestinationGrantKey {
        DestinationGrantKey { grant: self.grant }
    }

    fn admit(&self, row: Option<&Job>, grant: Option<&DestinationGrant>) -> Result<(), NvStxError> {
        // SEAM-16 INV-EXT-33: only the lease this proposal runs under deletes; a cancelled or taken-over job deletes
        // nothing
        let held = row.is_some_and(|r| {
            r.fence == self.fence
                && matches!(r.job_state(), Some(JobState::Leased | JobState::Running))
        });
        if !held {
            return Err(self.refuse(Seen::Fenced));
        }
        // SEAM-14 INV-AUZ-36: the revocation point, as an output's (the grant row read locked in this transaction)
        if let Err(r) = admit_grant_row(grant, self.bucket, &self.release_digest, self.now_ms) {
            tracing::warn!(
                reason = ?r,
                "exec: a job's delete proposal is refused: its destination grant does not cover it (EXT_CAPABILITY_DENIED)"
            );
            return Err(self.refuse(Seen::Denied));
        }
        Ok(())
    }

    fn admit_bucket(&self, bucket: &BucketRecord) -> Result<(), NvStxError> {
        // SEAM-05 G2: the bucket policy the invoker's rights were decided on is still the bucket's
        if bucket.bucket_policy_generation != self.bucket_policy {
            return Err(self.refuse(Seen::PolicyMoved));
        }
        Ok(())
    }
}

/// A delete's in-transaction refusal, as the sink answers it: a recheck that cannot be evaluated now (time, a moved
/// epoch, a writer lock, a moved policy, the store) defers; a protected or stale version, or no grant, is refused.
fn delete_failure(e: &NvStxError, job: &DeleteJobRow) -> PublishFailure {
    use nv_stx_errors::{io, lk};
    match job.seen() {
        Some(Seen::Fenced) => return PublishFailure::Fenced,
        Some(Seen::Denied) => return refused(ext::EXT_CAPABILITY_DENIED),
        Some(Seen::PolicyMoved) => return PublishFailure::Retry(io::IO_PUBLISH_CONFLICT),
        None => {}
    }
    let c = e.code();
    if c == io::IO_PRECONDITION_FAILED
        || c == lk::LK_LEGAL_HOLD_ACTIVE
        || c == lk::LK_RETENTION_ACTIVE
        || c == lk::LK_COMPLIANCE_IMMUTABLE
        || c == err::ERR_CONCEALED_NOT_FOUND
        || c == err::ERR_FEATURE_NOT_INSTALLED
    {
        refused(c)
    } else {
        // LK_TIME_UNQUALIFIED, LK_NAMESPACE_EPOCH_STALE, LK_LOCK_*, IO_PUBLISH_CONFLICT, ERR_PROVIDER_UNAVAILABLE, an
        // undetermined commit, the store: nothing deleted, decided later
        PublishFailure::Retry(c)
    }
}

impl<G: GuardStandIns + Send + Sync + 'static> DerivedSink<G> {
    /// The [`nv_stx_extension_api::publication::PublicationSink::apply_mutation`] of this sink (module docs).
    pub(super) async fn apply_delete(
        &self,
        source: &RequestContext,
        m: &MutationRequest,
    ) -> Result<MutationOutcome, PublishFailure> {
        let MutationProposal::Delete {
            bucket,
            key,
            generation,
            null_version,
        } = &m.proposal;
        let (bucket, generation) = (*bucket, *generation);
        let scope = *source.scope();
        // SEAM-16 INV-EXT-14: a bound job proposes only under its binding's own grant, as an output publishes
        let grant = match m.grant {
            OutputGrant::Binding { grant, .. } => grant,
            OutputGrant::Host => self.grant,
        };
        let Some(grant) = grant else {
            tracing::warn!(
                "exec: a job's delete proposal is refused: no destination grant is named (EXT_CAPABILITY_DENIED)"
            );
            return Err(refused(ext::EXT_CAPABILITY_DENIED));
        };
        let ext = job_extension_of(&self.ext, m.grant)?;
        let Ok(object) = ObjectKey::from_wire_bytes(key) else {
            return Err(refused(err::ERR_CONCEALED_NOT_FOUND));
        };
        // SEAM-06: qualified time first; without it nothing is decided (deferred)
        let Some(window) = (self.time)() else {
            tracing::warn!(
                "exec: a job's delete proposal is deferred: trusted time is not qualified"
            );
            return Err(PublishFailure::Retry(
                nv_stx_errors::lk::LK_TIME_UNQUALIFIED,
            ));
        };
        // per SEAM-14 §3.16: the invoking principal's own s3:DeleteObjectVersion, in one snapshot with the job's facts
        let (facts, folders, product) = self
            .reads
            .job_delete_facts(self.authz.as_ref(), &scope, bucket, (key, m.invoker))
            .await
            .map_err(|_| PublishFailure::Retry(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE))?;
        let fresh = authority_read(&scope, bucket, facts)?;
        let (policy, bucket_policy) = product_decision(&product)?;
        if policy != fresh.policy_generation.get() {
            return Err(PublishFailure::Retry(
                nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE,
            ));
        }
        if folders {
            tracing::warn!(
                "exec: a job's delete proposal in a bucket with folders is deferred: no folder delete decision exists"
            );
            return Err(PublishFailure::Retry(ext::EXT_CAPABILITY_DENIED));
        }
        let mut entropy = OsEntropy::new();
        let mint = |e: DomainError| PublishFailure::Retry(NvStxError::from(e).code());
        let request_id =
            ids::mint::<Storage, nv_stx_types::id::RequestKind>(&mut entropy).map_err(mint)?;
        let principal = job_principal(&scope, &ext).ok_or(refused(err::ERR_INTERNAL))?;
        let generation_id =
            InternalGenerationId::from_bytes(generation).map_err(|_| refused(err::ERR_INTERNAL))?;
        let selector = if *null_version {
            PublicVersionSelector::Null
        } else {
            PublicVersionSelector::Id(VersionToken::of(generation_id))
        };
        let ctx = nv_stx_kernel::authority::mint_job_delete_context(
            &self.service,
            source,
            nv_stx_kernel::authority::ExtensionJobPrincipal { principal },
            fresh,
            request_id,
            Deadline::after(Instant::now(), PUBLISH_DEADLINE),
            (object.clone(), selector),
        )
        .map_err(|e| match e {
            // a revocation or rotation since the source event: decided again later, under a fresh event
            DomainError::StaleGeneration => {
                PublishFailure::Retry(nv_stx_errors::lk::LK_NAMESPACE_EPOCH_STALE)
            }
            e => mint_refused(e),
        })?;
        // SEAM-05 INV-IO-45: a key writer, fenced as this host's DELETE is
        let _fence = super::super::bench_ack::fence_key_writer(
            self.bench.as_ref(),
            bucket,
            object.as_bytes(),
            ctx.deadline(),
        )
        .map_err(|e| PublishFailure::Retry(e.code()))?;
        let commit_id = ids::mint::<Storage, CommitKind>(&mut entropy).map_err(mint)?;
        let handoff_event_id = ids::mint::<Storage, OutboxEventKind>(&mut entropy).map_err(mint)?;
        let removed_event_id = match self.index.as_deref().map(IndexFeed::event_id) {
            None => None,
            Some(Some(id)) => Some(id),
            Some(None) => return Err(PublishFailure::Retry(err::ERR_INTERNAL)),
        };
        let job_id = JobId::from_bytes(m.job.job).map_err(|_| refused(err::ERR_INTERNAL))?;
        let row = DeleteJobRow {
            job: job_id,
            fence: m.job.fence,
            bucket,
            grant,
            release_digest: ext.release_digest,
            // an expiry that may have passed has: the window's upper bound
            now_ms: window.upper_ms,
            bucket_policy,
            seen: Mutex::new(None),
        };
        let req = DeleteRequest {
            ctx: &ctx,
            bucket,
            key: &object,
            generation: generation_id,
            commit_id,
            handoff_event_id,
            removed_event_id,
            // informational (SEAM-06 INV-LK-31)
            now_ns: i64::try_from(window.lower_ms.saturating_mul(1_000_000)).unwrap_or(i64::MAX),
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            versioning: super::super::versioning::object_policy(),
            marker_generation: None,
            // a job never bypasses GOVERNANCE
            bypass_governance: false,
            metered: self.metered,
        };
        let done = delete_job_version(
            self.meta.authority(),
            &req,
            JobDelete {
                job: &row,
                retention_now: (self.retention_time)(),
            },
        )
        .await;
        match done {
            Ok(_) => {
                tracing::info!("exec: a job's delete proposal committed");
                // WP-D0-13 task 6: the removed version's handoff committed with the delete; CP-017's consumer reads it
                self.reclaim.note(&ctx, m.job.job);
                // S6.20 E3b-3: the delete's outbox events (its gc.handoff, and the index's object.version-deleted)
                let partition =
                    nv_stx_object_io::pipeline::committed_event::partition_of(bucket, &object);
                for _ in 0..1 + usize::from(removed_event_id.is_some()) {
                    self.sealer.committed(&ctx, bucket, partition);
                }
                if let Some(index) = self.index.as_deref() {
                    index.committed(&ctx, bucket, partition);
                }
                Ok(MutationOutcome::Applied)
            }
            // the version is gone (an applied proposal's replay, or another delete): nothing to do
            Err(e) if e.code() == nv_stx_errors::io::IO_NOT_FOUND && row.seen().is_none() => {
                Ok(MutationOutcome::Absent)
            }
            Err(e) => {
                if e.effect() == nv_stx_errors::Effect::Unknown {
                    // the delete may have committed its gc.handoff: the namespace's T1 reserve is Unknown until
                    // reloaded; the proposal is decided again on redelivery (gone: absent)
                    self.sealer.committed_somewhere(&ctx, bucket);
                }
                let f = delete_failure(&e, &row);
                tracing::info!(code = %e.code(), "exec: a job's delete proposal was not applied");
                Err(f)
            }
        }
    }
}
