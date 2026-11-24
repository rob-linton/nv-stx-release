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
//! fenced; the grant must name `nvstx:mutation.delete`), (S4.25 sweep) the key strictly above the job's delete cursor
//! (Job field 22: else absent, nothing deleted; the row with this key as its cursor is written with the delete), the bucket policy the decision bound (moved, or a first folder
//! since: deferred), a bucket that never kept versions (else `EXT_UNSUPPORTED`, refused: the feed proposes the event's
//! own version, and a versioned bucket's expiry is a delete marker, a later kind), the version still the key's current one
//! (`IO_PRECONDITION_FAILED`, refused), and its legal hold and retention judged at the sink's retention time
//! ([`DerivedSink::retention_time`]: unqualified in every product build, OD-LK-25, so a version with a retention defers).
use nv_stx_extension_api::publication::{
    MutationOutcome, MutationProposal, MutationRequest, OutputGrant, PublishFailure,
};
use nv_stx_metadata::authority::{DestinationGrantKey, JobKey};
use nv_stx_metadata::records::destination_grant::{
    ACTION_MUTATION_DELETE, DestinationGrant, GrantDenied,
};
use nv_stx_metadata::records::job::Job;
use nv_stx_metadata::records::policy_state::{BucketRecord, Versioning};
use nv_stx_object_io::pipeline::delete::{
    DeleteJob, DeleteJobRowRefusal, DeleteRequest, JobDelete, admit_delete_job_row,
    delete_job_version,
};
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
    Versioned,
    /// (S4.25 sweep) The key is at or below the job's delete cursor: already handled, answered absent.
    Behind,
}

/// Why the grant row does not cover a delete.
#[derive(Debug)]
enum GrantDenial {
    Absent,
    // read by the refusal's warn line
    #[allow(dead_code)]
    Denied(GrantDenied),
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
    /// (S4.25 sweep) The proposal's object key: the job's next delete cursor.
    key: Vec<u8>,
    seen: Mutex<Option<Seen>>,
    /// (S3.9, CT-EXT-38) The bucket of the job's binding (the job's own bucket), whose generation the delete rechecks.
    binding_bucket: Option<BucketId>,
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
            Seen::Versioned => ext::EXT_UNSUPPORTED,
            Seen::Behind => nv_stx_errors::io::IO_NOT_FOUND,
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

    fn admit(
        &self,
        row: Option<&Job>,
        grant: Option<&DestinationGrant>,
    ) -> Result<Option<Job>, NvStxError> {
        // SEAM-16 INV-EXT-33: only the lease this proposal runs under deletes; a cancelled or taken-over job deletes
        // nothing. (S4.25 sweep) The same rule gives the row to write, with this key as the job's delete cursor
        let next = admit_delete_job_row(row, self.fence, &self.key);
        if matches!(next, Err(DeleteJobRowRefusal::Fenced)) {
            return Err(self.refuse(Seen::Fenced));
        }
        // SEAM-14 INV-AUZ-36: the revocation point, as an output's (the grant row read locked in this transaction); the
        // grant must name the delete action, so a grant to write outputs never lets the release delete
        let covered = grant.ok_or(GrantDenial::Absent).and_then(|g| {
            g.covers_action(
                self.bucket.as_bytes(),
                &self.release_digest,
                self.now_ms,
                ACTION_MUTATION_DELETE,
            )
            .map_err(GrantDenial::Denied)
        });
        if let Err(r) = covered {
            tracing::warn!(
                reason = ?r,
                "exec: a job's delete proposal is refused: its destination grant does not cover it (EXT_CAPABILITY_DENIED)"
            );
            return Err(self.refuse(Seen::Denied));
        }
        // (S4.25 sweep) strictly ascending on the locked row: a key at or below the cursor was already handled (a
        // redelivery's re-scan, even of a client's later write), so nothing is deleted and the proposal is absent
        match next {
            Ok(next) => Ok(Some(next)),
            Err(_) => Err(self.refuse(Seen::Behind)),
        }
    }

    // SEAM-16 INV-EXT-33: (S3.9, CT-EXT-38) the job's binding generation is rechecked in the delete's transaction
    fn binding_bucket(&self) -> Option<BucketId> {
        self.binding_bucket
    }

    // a job whose binding moved past its generation (cancelled) is a fenced job, as a moved fence is
    fn binding_fenced(&self) -> NvStxError {
        self.refuse(Seen::Fenced)
    }

    fn admit_bucket(&self, bucket: &BucketRecord) -> Result<(), NvStxError> {
        // Guard G2 (SEAM-05): the bucket policy the invoker's rights were decided on is still the bucket's
        if bucket.bucket_policy_generation != self.bucket_policy {
            return Err(self.refuse(Seen::PolicyMoved));
        }
        // HARD RULE (nv-stx's read of 23 Nov 2026): only a bucket that never kept versions. The proposal names a key that
        // the sink resolves afresh at each delivery's snapshot; where versions are kept, a redelivery after a committed
        // delete (a lost ack, a deferred sibling) would resolve the next version and delete it too. An unversioned key has
        // one version: a redelivery finds it gone (absent) or a client's later write, which the worker judges afresh.
        // Refused for good, nothing deleted (a versioned bucket's lifecycle expiry is a delete marker: a later kind)
        if bucket.versioning != Versioning::Unversioned as i32 {
            return Err(self.refuse(Seen::Versioned));
        }
        // A first folder committed since the rights read: its folder policy was never decided here, so defer (the
        // facts read defers a folders_ever bucket the same way)
        if bucket.folders_ever {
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
        Some(Seen::Versioned) => return refused(ext::EXT_UNSUPPORTED),
        // answered absent by `apply_delete` ([`absent`]) before this; never a retry into a delete
        Some(Seen::Behind) => return refused(io::IO_NOT_FOUND),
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

/// Whether a delete's refusal `e` is the proposal's absent answer, nothing deleted: the version is gone (an applied
/// proposal's replay, or another delete), or (S4.25 sweep) the key is at or below the job's delete cursor.
fn absent(e: &NvStxError, job: &DeleteJobRow) -> bool {
    e.code() == nv_stx_errors::io::IO_NOT_FOUND && matches!(job.seen(), None | Some(Seen::Behind))
}

/// SEAM-06: the qualified time a proposal is decided at; none defers it (`LK_TIME_UNQUALIFIED`), before any read.
fn qualified(window: Option<TimeWindow>) -> Result<TimeWindow, PublishFailure> {
    window.ok_or_else(|| {
        tracing::warn!("exec: a job's delete proposal is deferred: trusted time is not qualified");
        PublishFailure::Retry(nv_stx_errors::lk::LK_TIME_UNQUALIFIED)
    })
}

/// Per SEAM-14 §3.16, the invoking principal's own rights to the delete, from the fresh read: its product decision
/// (a deny, or no invoker, refuses `EXT_CAPABILITY_DENIED`), decided in the snapshot that read the namespace's policy
/// generation `ns_policy` (a disagreement is a broken read, deferred); a bucket that has folders defers, since no
/// folder delete decision exists to evaluate. The bucket policy generation the decision bound, which the delete's
/// transaction rechecks.
fn rights(product: &JobProduct, folders: bool, ns_policy: u64) -> Result<u64, PublishFailure> {
    let (policy, bucket_policy) = product_decision(product)?;
    if policy != ns_policy {
        return Err(PublishFailure::Retry(
            nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE,
        ));
    }
    if folders {
        tracing::warn!(
            "exec: a job's delete proposal in a bucket with folders is deferred: no folder delete decision exists"
        );
        return Err(PublishFailure::Retry(err::ERR_UNSUPPORTED));
    }
    Ok(bucket_policy)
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
        // Trusted time (SEAM-06) first: without a qualified window nothing is decided (deferred)
        let window = qualified((self.time)())?;
        // per SEAM-14 §3.16: the invoking principal's own s3:DeleteObjectVersion, in one snapshot with the job's facts
        let (facts, folders, product) = self
            .reads
            .job_delete_facts(self.authz.as_ref(), &scope, bucket, (key, m.invoker))
            .await
            .map_err(|_| PublishFailure::Retry(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE))?;
        let fresh = authority_read(&scope, bucket, facts)?;
        let bucket_policy = rights(&product, folders, fresh.policy_generation.get())?;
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
            key: object.as_bytes().to_vec(),
            seen: Mutex::new(None),
            binding_bucket: Some(bucket),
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
            // S4.20 (SEAM-25 §3.8): a metered job delete commits its evidence event too, its ID kernel-drawn here
            metering_event_id: if self.metered {
                Some(ids::mint::<Storage, OutboxEventKind>(&mut entropy).map_err(mint)?)
            } else {
                None
            },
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
            // the version is gone (an applied proposal's replay, or another delete), or the key is at or below the
            // job's delete cursor: nothing to do
            Err(e) if absent(&e, &row) => Ok(MutationOutcome::Absent),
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // unit tests; SEAM-01 §3.11

    use super::*;
    use nv_stx_metadata::records::destination_grant::GrantState;
    use nv_stx_metadata::records::job::JobState;

    const BUCKET: [u8; 16] = [0x14; 16];
    const RELEASE: [u8; 32] = [0xD1; 32];
    const NOW: u64 = 5_000;

    fn row() -> DeleteJobRow {
        row_for(b"k/5")
    }

    /// (S4.25 sweep) [`row`] for a proposal of `key`.
    fn row_for(key: &[u8]) -> DeleteJobRow {
        DeleteJobRow {
            job: JobId::from_bytes([0x6A; 16]).unwrap(),
            fence: 7,
            bucket: BucketId::from_bytes(BUCKET).unwrap(),
            grant: DestinationGrantId::from_bytes([0x44; 16]).unwrap(),
            release_digest: RELEASE,
            now_ms: NOW,
            bucket_policy: 3,
            key: key.to_vec(),
            seen: Mutex::new(None),
            binding_bucket: None,
        }
    }

    fn job(state: JobState, fence: u64) -> Job {
        Job {
            job_id: vec![0x6A; 16],
            state: u32::from(state.code()),
            fence,
            ..Job::default()
        }
    }

    fn grant() -> DestinationGrant {
        DestinationGrant {
            grant_id: vec![0x44; 16],
            bucket: BUCKET.to_vec(),
            release_digest: RELEASE.to_vec(),
            binding_id: Vec::new(),
            binding_generation: 0,
            actions: vec![
                nv_stx_metadata::records::destination_grant::ACTION_DERIVED_CREATE.into(),
                ACTION_MUTATION_DELETE.into(),
            ],
            granted_by: vec![0x08; 16],
            created_ms: 1_000,
            expires_at_ms: 0,
            generation: 1,
            state: u32::from(GrantState::Active.code()),
            revoked_ms: 0,
            source_bucket: Vec::new(),
            grantee: Vec::new(),
        }
    }

    /// S4.25 task 2, the job fence recheck (SEAM-16 INV-EXT-33). DENY: no row, another fence, or a job that is no
    /// longer leased or running is fenced (the sink answers `EXT_LEASE_FENCED`, nothing deleted). ALLOW: the lease's own
    /// fence on a leased or running job.
    #[test]
    fn s425_a_delete_runs_only_under_the_jobs_own_lease() {
        for (r, why) in [
            (None, "no row"),
            (Some(job(JobState::Running, 8)), "another fence"),
            (Some(job(JobState::Succeeded, 7)), "ended"),
        ] {
            let j = row();
            let e = j.admit(r.as_ref(), Some(&grant())).unwrap_err();
            assert_eq!(delete_failure(&e, &j), PublishFailure::Fenced, "{why}");
        }
        for s in [JobState::Leased, JobState::Running] {
            row().admit(Some(&job(s, 7)), Some(&grant())).unwrap();
        }
    }

    /// S4.25 task 2, the grant recheck (SEAM-14 INV-AUZ-36), at the qualified window's upper bound. DENY: no grant, a
    /// revoked one, one expired by the upper bound, another bucket or another release refuses `EXT_CAPABILITY_DENIED`.
    /// ALLOW: an active grant for the bucket and release.
    #[test]
    fn s425_a_delete_needs_a_grant_covering_the_bucket_and_release() {
        let mut revoked = grant();
        revoked.state = u32::from(GrantState::Revoked.code());
        revoked.revoked_ms = 2_000;
        let mut expired = grant();
        expired.expires_at_ms = NOW;
        let mut other_bucket = grant();
        other_bucket.bucket = vec![0x15; 16];
        let mut other_release = grant();
        other_release.release_digest = vec![0xD2; 32];
        // a grant to write outputs only: it never lets the release delete
        let mut create_only = grant();
        create_only.actions =
            vec![nv_stx_metadata::records::destination_grant::ACTION_DERIVED_CREATE.into()];
        for (g, why) in [
            (Some(create_only), "no nvstx:mutation.delete"),
            (None, "absent"),
            (Some(revoked), "revoked"),
            (Some(expired), "expired"),
            (Some(other_bucket), "another bucket"),
            (Some(other_release), "another release"),
        ] {
            let j = row();
            let e = j
                .admit(Some(&job(JobState::Running, 7)), g.as_ref())
                .unwrap_err();
            assert_eq!(
                delete_failure(&e, &j),
                PublishFailure::Refused(ext::EXT_CAPABILITY_DENIED),
                "{why}"
            );
        }
        row()
            .admit(Some(&job(JobState::Running, 7)), Some(&grant()))
            .unwrap();
    }

    /// S4.25 task 2, the bucket policy recheck (SEAM-05 G2). DENY: a bucket policy generation other than the one the
    /// rights decision bound defers the delete (decided again). ALLOW: the same generation.
    #[test]
    fn s425_a_moved_bucket_policy_defers_the_delete() {
        let mut b = BucketRecord {
            bucket_policy_generation: 4,
            versioning: Versioning::Unversioned as i32,
            ..BucketRecord::default()
        };
        let j = row();
        let e = j.admit_bucket(&b).unwrap_err();
        assert_eq!(
            delete_failure(&e, &j),
            PublishFailure::Retry(nv_stx_errors::io::IO_PUBLISH_CONFLICT)
        );
        b.bucket_policy_generation = 3;
        row().admit_bucket(&b).unwrap();
        // a first folder since the rights read (folder policy never decided) defers too
        b.folders_ever = true;
        let j = row();
        let e = j.admit_bucket(&b).unwrap_err();
        assert_eq!(
            delete_failure(&e, &j),
            PublishFailure::Retry(nv_stx_errors::io::IO_PUBLISH_CONFLICT)
        );
    }

    /// S4.25 task 2, HARD RULE (nv-stx's read: a redelivery after a committed delete must never reach the next
    /// version). DENY: a bucket that keeps versions (Enabled, Suspended) or names none is refused for good
    /// (`EXT_UNSUPPORTED`), in the transaction before any row is touched. ALLOW: an unversioned bucket.
    #[test]
    fn s425_a_delete_runs_only_in_a_bucket_that_never_kept_versions() {
        for v in [
            Versioning::Enabled,
            Versioning::Suspended,
            Versioning::Unspecified,
        ] {
            let b = BucketRecord {
                bucket_policy_generation: 3,
                versioning: v as i32,
                ..BucketRecord::default()
            };
            let j = row();
            let e = j.admit_bucket(&b).unwrap_err();
            assert_eq!(
                delete_failure(&e, &j),
                PublishFailure::Refused(ext::EXT_UNSUPPORTED),
                "{v:?}"
            );
        }
        let b = BucketRecord {
            bucket_policy_generation: 3,
            versioning: Versioning::Unversioned as i32,
            ..BucketRecord::default()
        };
        row().admit_bucket(&b).unwrap();
    }

    /// S4.25 task 2, HARD RULE: what cannot be evaluated now defers, what is protected or stale is refused. DENY
    /// (refused, never retried into a delete): a stale version, a legal hold, GOVERNANCE and COMPLIANCE retention.
    /// DEFER: unqualified time, a moved epoch, a writer lock, a conflict, the store.
    #[test]
    fn s425_protected_is_refused_and_unevaluable_is_deferred() {
        use nv_stx_errors::{io, lk, md};
        let e = |c| NvStxError::builder(c).build();
        for c in [
            io::IO_PRECONDITION_FAILED,
            lk::LK_LEGAL_HOLD_ACTIVE,
            lk::LK_RETENTION_ACTIVE,
            lk::LK_COMPLIANCE_IMMUTABLE,
        ] {
            assert_eq!(delete_failure(&e(c), &row()), PublishFailure::Refused(c));
        }
        for c in [
            lk::LK_TIME_UNQUALIFIED,
            lk::LK_NAMESPACE_EPOCH_STALE,
            lk::LK_LOCK_HELD,
            io::IO_PUBLISH_CONFLICT,
            md::MD_QUORUM_UNAVAILABLE,
        ] {
            assert_eq!(delete_failure(&e(c), &row()), PublishFailure::Retry(c));
        }
    }

    /// S4.25 task 2, the trusted-time recheck (SEAM-06). DENY: no qualified time defers before any read
    /// (`LK_TIME_UNQUALIFIED`). ALLOW: a qualified window is used.
    #[test]
    fn s425_unqualified_time_defers_a_delete() {
        assert_eq!(
            qualified(None).unwrap_err(),
            PublishFailure::Retry(nv_stx_errors::lk::LK_TIME_UNQUALIFIED)
        );
        let w = TimeWindow {
            lower_ms: 10,
            upper_ms: 20,
        };
        assert_eq!(qualified(Some(w)).unwrap().upper_ms, 20);
    }

    /// S4.25 task 2, the identity recheck (SEAM-14 §3.16). DENY: the invoking principal's denied (or undecided)
    /// `s3:DeleteObjectVersion` refuses `EXT_CAPABILITY_DENIED`; a bucket with folders defers (no folder delete
    /// decision); a decision from another namespace policy generation defers. ALLOW: an allowed decision answers the
    /// bucket policy generation it bound.
    #[test]
    fn s425_a_delete_needs_the_invokers_own_rights() {
        let allowed = JobProduct::Allowed {
            policy_generation: 9,
            bucket_policy_generation: 3,
        };
        for p in [
            JobProduct::Denied("product_put_denied"),
            JobProduct::NotAsked,
        ] {
            assert_eq!(
                rights(&p, false, 9).unwrap_err(),
                PublishFailure::Refused(ext::EXT_CAPABILITY_DENIED)
            );
        }
        assert!(matches!(
            rights(&allowed, true, 9),
            Err(PublishFailure::Retry(_))
        ));
        assert!(matches!(
            rights(&allowed, false, 10),
            Err(PublishFailure::Retry(_))
        ));
        assert_eq!(rights(&allowed, false, 9).unwrap(), 3);
    }

    /// (S4.25 sweep) Job field 22 on the locked row. DENY: a key equal to or below the job's delete cursor (raw byte
    /// order: a redelivery's re-scan) is answered absent with no row to write, never deferred into a later delete.
    /// ALLOW: the next key above the cursor is admitted, and the row to write carries it as the cursor, every other
    /// field kept.
    #[test]
    fn s425_sweep_a_key_at_or_below_the_cursor_is_absent_and_the_next_one_moves_it() {
        let mut held = job(JobState::Running, 7);
        held.delete_cursor = b"k/5".to_vec();
        held.output_generation = vec![0x6E; 16];
        for k in [&b"k/5"[..], &b"k/4"[..], &b"a"[..]] {
            let j = row_for(k);
            let e = j.admit(Some(&held), Some(&grant())).unwrap_err();
            assert!(absent(&e, &j), "{k:?}: absent");
            assert_eq!(
                delete_failure(&e, &j),
                PublishFailure::Refused(nv_stx_errors::io::IO_NOT_FOUND),
                "{k:?}: never retried"
            );
        }
        let next = row_for(b"k/6")
            .admit(Some(&held), Some(&grant()))
            .unwrap()
            .expect("the row to write");
        assert_eq!(next.delete_cursor, b"k/6".to_vec());
        assert_eq!(
            Job {
                delete_cursor: held.delete_cursor.clone(),
                ..next
            },
            held,
            "only the cursor moves"
        );
    }

    /// (S4.25 sweep) The cursor is written only under the lease's own fence (SEAM-16 INV-EXT-33), after the grant
    /// recheck. DENY: a holder at a stale fence (a takeover since) is fenced and gets no row to write, even for a key
    /// above the cursor; a revoked grant still refuses `EXT_CAPABILITY_DENIED` before the cursor is judged. ALLOW: the
    /// current fence's holder writes it.
    #[test]
    fn s425_sweep_a_stale_fence_holder_never_writes_the_cursor() {
        let mut taken = job(JobState::Leased, 8);
        taken.delete_cursor = b"a".to_vec();
        let j = row_for(b"z");
        let e = j.admit(Some(&taken), Some(&grant())).unwrap_err();
        assert_eq!(delete_failure(&e, &j), PublishFailure::Fenced);
        assert!(!absent(&e, &j));
        let mut revoked = grant();
        revoked.state = u32::from(GrantState::Revoked.code());
        revoked.revoked_ms = 2_000;
        let mut held = job(JobState::Running, 7);
        held.delete_cursor = b"z".to_vec();
        let j = row_for(b"a");
        let e = j.admit(Some(&held), Some(&revoked)).unwrap_err();
        assert_eq!(
            delete_failure(&e, &j),
            PublishFailure::Refused(ext::EXT_CAPABILITY_DENIED)
        );
        taken.fence = 7;
        let next = row_for(b"z").admit(Some(&taken), Some(&grant())).unwrap();
        assert_eq!(next.map(|r| r.delete_cursor), Some(b"z".to_vec()));
    }
}
