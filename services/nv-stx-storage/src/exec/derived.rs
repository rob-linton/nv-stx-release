//! WP-D2-05 slice 1: the bed's derived-output `PublicationSink` (SEAM-16 §3.15, INV-EXT-26; SEAM-05
//! `PublishDerivedOutput`), and WP-D2-04 task 4's job fence in the publication transaction (INV-EXT-33).
//!
//! An `object.committed` job whose provider answered one inline output publishes it here, as a new object in the source
//! object's bucket under `.nvstx-derived/`, through the ordinary SEAM-05 publication: the same final gates as a PUT. A
//! derived write skips nv-stx-lb, so storage holds the gates itself (XO ruling, 9 November 2026):
//! - **Authority (WP-D2-05 slice D).** The job's authority is the DestinationGrant `0x44` record (SEAM-14 §3.16) that
//!   `[dev_gate] output_grant` names (a pointer only; the product's pointer is the PluginBinding's, not built yet). No
//!   grant named refuses before any work. Otherwise every publication attempt reads the grant row with
//!   `get_for_update` in its own transaction, under the output's namespace scope, beside the locked job row, and
//!   [`StorageJob`] admits it only if it exists and `covers` the output's bucket and release now: absent (or another
//!   tenant's, which the scoped read conceals), revoked, expired, another bucket or release, or no
//!   `nvstx:derived.create` refuses with `EXT_CAPABILITY_DENIED` and the job dead-letters, never `Done`. A revoke
//!   committed before the read refuses; one racing it conflicts (the revocation point; SEAM-14, nv-stx7).
//! - **Context.** `kernel::authority::mint_job_context`: the source event's tenant, namespace and epoch only, this
//!   publication's fresh namespace and bucket read, the extension job's own principal ([`job_principal`]), a fresh
//!   deadline. A moved epoch mints nothing.
//! - **Gates.** Encryption: the key admit (`ERR_FEATURE_NOT_INSTALLED`, as a PUT's route) and the engine's transform
//!   refusal (`ERR_UNSUPPORTED`); nothing is written in plaintext. Capacity: the same placement `write_scope` a PUT
//!   takes. Quota (SEAM-21 INV-ADM-02, XO ruling of 11 November 2026): a PUT's bucket-limits decision
//!   (`quota::derived`, read before any write, failing closed), counted and checked at E8 in the publication: over the
//!   destination bucket's limit is `ADM_QUOTA_EXCEEDED`, refused. Versioning: the publication's own BucketRecord read.
//!   G4 writer locks, G1's epoch and G3 are the publication's.
//! - **Fence and idempotence.** The job row is locked with the publication, its fence must be the lease's, and the
//!   output's generation is recorded on it in the same transaction (Job field 19), so a cancelled or taken-over job
//!   publishes nothing and a redelivered event publishes no second version (MKT §10 L499).
//! - **Bounds.** Slice 1 publishes inline only: an output above the engine's inline bound (B4, 128 KiB by default) is
//!   refused `ERR_UNSUPPORTED`, so no record is written and a failed publication leaves nothing to reclaim.
//! - **Lineage (S3.5 slice 3b-ii, SEAM-16 §3.17).** Only with `[dev_gate] lineage = true`: the output's [`StorageJob`]
//!   names a DerivedArtifact (a fresh `DerivedArtifactId`, the source version from the committed event, the gate's
//!   binding, generation and configuration digest, the release, hop 1, `Dependent`), which the publication writes as
//!   ObjectVersion field 24 and the `0x17` row in its own transaction. Before any write, a source outside the output's
//!   namespace (or in a bucket this publication did not read as that namespace's own), or more than
//!   [`MAX_LINEAGE_SOURCE_BUCKETS`] distinct source buckets, refuses the output `EXT_LINEAGE_DENIED`. Off (absent): no
//!   lineage, and the publication is exactly the one before.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nv_stx_errors::{Deadline, ErrorCode, NvStxError, err, ext};
use nv_stx_extension_api::publication::{
    DerivedOutputProposal, PublicationSink, PublishFailure, PublishFuture, PublishedVersion,
};
use nv_stx_kernel::authority::{
    ExtensionJobPrincipal, JobAuthorityRead, LocalService, OwnedBucket, mint_job_context,
};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_kernel::resources::admission::QuotaCommit;
use nv_stx_kms_client::KeyProviderHandle;
use nv_stx_metadata::authority::{DestinationGrantKey, JobKey};
use nv_stx_metadata::records::derived_artifact::{
    DependencyPolicy, DerivedArtifact, MAX_LINEAGE_SOURCE_BUCKETS, MAX_SOURCES, SourceDependency,
};
use nv_stx_metadata::records::destination_grant::DestinationGrant;
use nv_stx_metadata::records::job::Job;
use nv_stx_object_io::pipeline::engine::{EngineLimits, PutCondition, PutMetadata, PutRequest};
use nv_stx_object_io::pipeline::publication::{
    GrantRefusal, JobRowRefusal, PublishJob, PublishRequest, admit_grant_row, admit_job_row,
};
use nv_stx_types::DomainError;
use nv_stx_types::context::{RequestContext, StorageFormatVersion};
use nv_stx_types::id::{
    AuditEventKind, BucketId, CommitKind, DerivedArtifactKind, DestinationGrantId, IdEntropy,
    InternalGenerationId, InternalGenerationKind, JobId, ManifestKind, OutboxEventKind,
    PrincipalId, RequestKind, StagingLeaseKind,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::profile::NamespaceProfileRef;
use nv_stx_types::scope::{BucketScope, NamespaceScope};

use super::audit_sealer::AuditSealer;
use super::bed_authority::ExecReads;
use super::entropy::OsEntropy;
use super::index_feed::IndexFeed;
use super::put::Publish as _;
use super::reclaim::Reclaimer;
use super::route_put::{MdPublisher, committed_at_ns, ingest_derived, ordered_at_ns};
use super::serve::DataPath;
use crate::meta_serve::SharedAuthority;
use nv_stx_cp_019_tikv_metadata::bed_source::SharedBedSource;

/// How long one derived publication may take, from its fresh read to its commit.
const PUBLISH_DEADLINE: Duration = Duration::from_secs(10);

/// The extension a derived output comes from, as its job principal is keyed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExtensionRef {
    /// The release digest its `HELLO` pins.
    pub(crate) release_digest: [u8; 32],
    /// The account it runs as.
    pub(crate) provider_uid: u32,
    /// Its binding; zeros on the dev-gate bed, which has no PluginBinding record yet.
    pub(crate) binding: [u8; 16],
}

/// The interim job principal (SEAM-02 `PrincipalKind::ExtensionJob`; SEAM-14, nv-stx7, 9 November 2026): the first 16
/// bytes of SHA-256("nvstx-ext-job-principal-v1" ‖ tenant ‖ namespace ‖ release digest ‖ uid u32be ‖ binding), every
/// field fixed-width, so the same release in two tenants or namespaces is two principals. `None` for an all-zero result.
pub(crate) fn job_principal(scope: &NamespaceScope, ext: &ExtensionRef) -> Option<PrincipalId> {
    let mut c = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    c.update(b"nvstx-ext-job-principal-v1");
    c.update(scope.tenant.as_bytes());
    c.update(scope.namespace.as_bytes());
    c.update(&ext.release_digest);
    c.update(&ext.provider_uid.to_be_bytes());
    c.update(&ext.binding);
    let d = c.finish();
    let mut id = [0u8; 16];
    id.copy_from_slice(d.as_ref().get(..16)?);
    PrincipalId::from_bytes(id).ok()
}

/// Why [`StorageJob::admit`] refused an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JobSeen {
    /// The job row is gone, not leased, or at another fence: cancelled or taken over.
    Fenced,
    /// The job already recorded this generation as its output: nothing is published again.
    Published([u8; 16]),
    /// The destination grant does not cover the output (absent, revoked, expired, another bucket or release).
    Denied(GrantRefusal),
}

/// The publication's job check (SEAM-05 `PublishJob`): run on the locked job row and the locked DestinationGrant row in
/// every attempt.
#[derive(Debug)]
pub(crate) struct StorageJob {
    job: JobId,
    fence: u64,
    bucket: BucketId,
    /// The DestinationGrant `0x44` row that authorises the output (`[dev_gate] output_grant`).
    grant: DestinationGrantId,
    /// The release the output comes from, which the grant must name.
    release_digest: [u8; 32],
    /// The grant check's clock, Unix ms (the grant writer's own clock: the bed's).
    now_ms: fn() -> u64,
    seen: Mutex<Option<JobSeen>>,
    /// (S3.5 slice 3b-ii) The output's lineage record, built by [`lineage_of`] only while `[dev_gate] lineage` is on;
    /// `None` publishes an ordinary version.
    lineage: Option<DerivedArtifact>,
}

impl StorageJob {
    fn new(
        job: JobId,
        fence: u64,
        bucket: BucketId,
        grant: DestinationGrantId,
        release_digest: [u8; 32],
        now_ms: fn() -> u64,
        lineage: Option<DerivedArtifact>,
    ) -> Self {
        Self {
            job,
            fence,
            bucket,
            grant,
            release_digest,
            now_ms,
            seen: Mutex::new(None),
            lineage,
        }
    }

    fn refuse(&self, why: JobSeen) -> NvStxError {
        if let Ok(mut s) = self.seen.lock() {
            *s = Some(why);
        }
        let code = match why {
            JobSeen::Denied(_) => ext::EXT_CAPABILITY_DENIED,
            // S3.4 slice 2 (EXT_* interim cleanup): a publication under a lease the job no longer holds is SEAM-16 §6.1's
            // EXT_LEASE_FENCED (registered in slice 1), no longer the interim ERR_INTERNAL; nothing is published
            JobSeen::Fenced => ext::EXT_LEASE_FENCED,
            // the recorded output is answered instead (a replay, not a failure); the transaction just ends
            JobSeen::Published(_) => err::ERR_INTERNAL,
        };
        NvStxError::builder(code).build()
    }

    fn seen(&self) -> Option<JobSeen> {
        self.seen.lock().ok().and_then(|s| *s)
    }
}

impl PublishJob for StorageJob {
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
        generation: InternalGenerationId,
    ) -> Result<Job, NvStxError> {
        // SEAM-16 INV-EXT-33: only the lease this publication runs under publishes, and a job that recorded its output
        // never publishes again (object-io's shared rule; MKT §10 L499)
        let next = admit_job_row(row, self.fence, generation).map_err(|r| {
            self.refuse(match r {
                JobRowRefusal::Fenced => JobSeen::Fenced,
                JobRowRefusal::Published(g) => JobSeen::Published(g),
            })
        })?;
        // SEAM-14 INV-AUZ-36: the revocation point. The grant row this attempt read locked, under the output's own
        // namespace scope, must cover the output now (object-io's shared rule over `DestinationGrant::covers`)
        if let Err(r) = admit_grant_row(grant, self.bucket, &self.release_digest, (self.now_ms)()) {
            tracing::warn!(
                reason = ?r,
                "exec: a derived output is refused: its destination grant does not cover it (EXT_CAPABILITY_DENIED)"
            );
            return Err(self.refuse(JobSeen::Denied(r)));
        }
        Ok(next)
    }

    // SEAM-16 INV-EXT-27: (S3.5 slice 3b-ii) the one product lineage writer: `Some` only when the sink's
    // `[dev_gate] lineage` key built the record ([`lineage_of`]); the publication writes it in its own transaction
    fn lineage(&self) -> Option<DerivedArtifact> {
        self.lineage.clone()
    }
}

/// (S3.5 slice 3b-ii) The binding facts a lineage record names, which the sink holds only while `[dev_gate] lineage` is
/// on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LineageBinding {
    /// The BindingId bytes (SEAM-02 0x0043), non-zero.
    pub(crate) binding: [u8; 16],
    /// The binding generation, at least 1.
    pub(crate) binding_generation: u64,
    /// SHA-256 of the binding's configuration.
    pub(crate) config_digest: [u8; 32],
}

impl LineageBinding {
    /// The bed's: the dev gate's binding for the release `package` under `generation`, the very identity its receipts
    /// name (`receipts::dev_gate_binding`).
    pub(crate) fn dev_gate(package: [u8; 32], generation: u64) -> Self {
        let (binding, config_digest) = super::receipts::dev_gate_binding(&package, generation);
        Self {
            binding,
            binding_generation: generation,
            config_digest,
        }
    }
}

/// One source version of a derived output: its bucket, key and generation.
pub(crate) type LineageSourceRef<'a> = (BucketId, &'a [u8], [u8; 16]);

/// (S3.5 slice 3b-ii; SEAM-16 §3.17) The lineage record of an output published in `output_ns`, or `None` when `on` is
/// `None` (`[dev_gate] lineage` off: nothing is minted or checked). `owned` are the buckets this publication read as
/// `output_ns`'s own; `source_ns` is the source context's namespace.
///
/// # Errors
/// `EXT_LINEAGE_DENIED`, before anything is written: more than [`MAX_LINEAGE_SOURCE_BUCKETS`] distinct source buckets
/// or more than [`MAX_SOURCES`] sources; a source namespace other than the output's, or a source bucket not in `owned`.
/// `ERR_INTERNAL` for a record the codec would refuse; a mint failure's code, retried.
pub(crate) fn lineage_of(
    on: Option<&LineageBinding>,
    output_ns: &NamespaceScope,
    owned: &[BucketId],
    source_ns: &NamespaceScope,
    sources: &[LineageSourceRef<'_>],
    release_digest: [u8; 32],
    entropy: &mut impl IdEntropy,
) -> Result<Option<DerivedArtifact>, PublishFailure> {
    let Some(b) = on else {
        return Ok(None);
    };
    let mut buckets: Vec<BucketId> = Vec::with_capacity(MAX_LINEAGE_SOURCE_BUCKETS);
    for (bucket, _, _) in sources {
        if !buckets.contains(bucket) {
            buckets.push(*bucket);
        }
    }
    // SEAM-16 INV-EXT-35: (the M1 bound) never a row a reader would refuse for its spread of source buckets
    if buckets.len() > MAX_LINEAGE_SOURCE_BUCKETS || sources.len() > MAX_SOURCES {
        tracing::warn!(
            buckets = buckets.len(),
            sources = sources.len(),
            "exec: a derived output's lineage is over its bounds; refused (EXT_LINEAGE_DENIED)"
        );
        return Err(refused(ext::EXT_LINEAGE_DENIED));
    }
    // SEAM-16 INV-EXT-28: every source is of the output's own namespace, in a bucket read as that namespace's own
    if source_ns != output_ns || buckets.iter().any(|s| !owned.contains(s)) {
        tracing::warn!(
            "exec: a derived output names a source outside its namespace; refused (EXT_LINEAGE_DENIED)"
        );
        return Err(refused(ext::EXT_LINEAGE_DENIED));
    }
    let artifact = ids::mint::<Storage, DerivedArtifactKind>(entropy)
        .map_err(|e| PublishFailure::Retry(NvStxError::from(e).code()))?;
    let mut deps: Vec<SourceDependency> = sources
        .iter()
        .map(|(bucket, key, generation)| SourceDependency {
            bucket_id: bucket.as_bytes().to_vec(),
            key: key.to_vec(),
            generation: generation.to_vec(),
        })
        .collect();
    // the row's sources are strictly ascending (sorted and unique)
    deps.sort_by(|a, b| {
        (&a.bucket_id, &a.key, &a.generation).cmp(&(&b.bucket_id, &b.key, &b.generation))
    });
    deps.dedup();
    let row = DerivedArtifact {
        artifact_id: artifact.as_bytes().to_vec(),
        sources: deps,
        binding_id: b.binding.to_vec(),
        binding_generation: b.binding_generation,
        release_digest: release_digest.to_vec(),
        config_digest: b.config_digest.to_vec(),
        hop_count: 1,
        policy: DependencyPolicy::Dependent.code(),
    };
    nv_stx_metadata::records::publication::Body::check(&row).map_err(|_| {
        tracing::error!("exec: a derived output's lineage record is malformed; refused");
        refused(err::ERR_INTERNAL)
    })?;
    Ok(Some(row))
}

/// A refusal for good with `code`.
fn refused(code: ErrorCode) -> PublishFailure {
    PublishFailure::Refused(code)
}

/// The grant check's clock: the bed's system clock in Unix ms (the grant writer's own clock).
pub(crate) fn bed_now_ms() -> u64 {
    crate::acceptor::bed_system_clock().0
}

/// The bed's derived-output sink: the handles a PUT's publication uses, held for the feed's thread.
pub(crate) struct DerivedSink {
    pub(crate) meta: SharedAuthority,
    pub(crate) reads: Arc<ExecReads<SharedAuthority, SharedBedSource>>,
    pub(crate) data: Arc<OnceLock<DataPath>>,
    pub(crate) service: LocalService,
    pub(crate) keys: KeyProviderHandle,
    pub(crate) limits: EngineLimits,
    pub(crate) sealer: Arc<AuditSealer>,
    pub(crate) index: Option<Arc<IndexFeed>>,
    pub(crate) reclaim: Arc<Reclaimer>,
    /// `[dev_gate] output_grant`: the DestinationGrant every output is published under (`None`: every output is
    /// refused). A pointer only: the authority is the record, read in each publication attempt.
    pub(crate) grant: Option<DestinationGrantId>,
    /// The grant check's clock, Unix ms.
    pub(crate) now_ms: fn() -> u64,
    /// The host's stamp clock (P3b-2 S2): the commit time's informational stamp with option (A) off.
    pub(crate) stamp: crate::stamp::StampClock,
    pub(crate) ext: ExtensionRef,
    /// S6.22 slice A: the bench gate whose option (A) flag says commit times come from PD's TSO (read at each publish,
    /// as a PUT's; `None`: never configured, the commit clock's wall time).
    pub(crate) bench: Option<Arc<super::bench_ack::BenchAck>>,
    /// (S3.5 slice 3b-ii) `[dev_gate] lineage`: the binding every output's lineage record names; `None` (the key absent
    /// or `false`) writes no lineage.
    pub(crate) lineage: Option<LineageBinding>,
}

impl core::fmt::Debug for DerivedSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DerivedSink").finish_non_exhaustive()
    }
}

/// A derived output's commit time under option (A): the TSO `ts` read for it ([`ordered_at_ns`]). A failed or empty read
/// refuses the publication retryable (`MD_AUTHORITY_UNAVAILABLE`, as a PUT's), never a wall-clock stamp.
pub(super) fn ordered_commit_time<E>(ts: Result<Option<u64>, E>) -> Result<i64, PublishFailure> {
    match ts {
        Ok(Some(ts)) => Ok(ordered_at_ns(ts)),
        Ok(None) | Err(_) => {
            tracing::warn!(
                "OPTION (A): no TSO for a derived output's commit time; the output is retried"
            );
            Err(PublishFailure::Retry(
                nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE,
            ))
        }
    }
}

/// The checks a derived output passes before any read or write: a grant is named (its record is checked in the
/// publication's own transaction, [`StorageJob`]), the bounds the provider side checked, and slice 1's inline bound.
fn precheck(
    grant: Option<DestinationGrantId>,
    limits: &EngineLimits,
    p: &DerivedOutputProposal,
) -> Result<DestinationGrantId, PublishFailure> {
    let Some(grant) = grant else {
        return Err(refused(ext::EXT_CAPABILITY_DENIED));
    };
    if p.output.check(&p.source_key).is_err() {
        return Err(refused(ext::EXT_PROVIDER_UNAVAILABLE));
    }
    if u64::try_from(p.output.body.len()).map_or(true, |n| n > limits.inline_max) {
        return Err(refused(err::ERR_UNSUPPORTED));
    }
    Ok(grant)
}

/// The job context's fresh read, as the kernel takes it.
fn authority_read(
    scope: &NamespaceScope,
    bucket: BucketId,
    facts: nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::ExecFacts,
) -> Result<JobAuthorityRead, PublishFailure> {
    let (Some(ns), Some(context)) = (facts.namespace, facts.bucket) else {
        // no namespace view, or the bucket is gone, not this namespace's or not Active
        return Err(refused(err::ERR_CONCEALED_NOT_FOUND));
    };
    Ok(JobAuthorityRead {
        profile: NamespaceProfileRef {
            profile_id: ns.profile_id,
            profile_version: ns.profile_version,
            trust_class: ns.trust_class,
        },
        policy_generation: ns.policy_generation,
        storage_format: StorageFormatVersion(ns.storage_format_version.get()),
        namespace_epoch: ns.namespace_epoch,
        bucket: OwnedBucket {
            scope: BucketScope { ns: *scope, bucket },
            context,
        },
    })
}

/// A context the kernel refused to mint, as a publication failure.
fn mint_refused(e: DomainError) -> PublishFailure {
    match e {
        DomainError::StaleGeneration => refused(nv_stx_errors::lk::LK_NAMESPACE_EPOCH_STALE),
        _ => refused(ext::EXT_CAPABILITY_DENIED),
    }
}

/// Everything before the first write (no pool, record or metadata write happens before it answers): the job context,
/// kernel-minted from the source's tenant, namespace and epoch and the `fresh` read under the extension's own
/// principal, then the key admit. A refusal here has written nothing.
fn admit_job(
    service: &LocalService,
    source: &RequestContext,
    ext: &ExtensionRef,
    keys: &KeyProviderHandle,
    fresh: JobAuthorityRead,
    request_id: nv_stx_types::id::RequestId,
) -> Result<Arc<RequestContext>, PublishFailure> {
    let scope = *source.scope();
    let principal = job_principal(&scope, ext).ok_or(refused(err::ERR_INTERNAL))?;
    let ctx = mint_job_context(
        service,
        source,
        ExtensionJobPrincipal { principal },
        fresh,
        request_id,
        Deadline::after(Instant::now(), PUBLISH_DEADLINE),
    )
    .map_err(mint_refused)?;
    // SEAM-15 INV-KEY-01: a selected encryption with no key consumer refuses, as a PUT's route does; never plaintext
    let encrypted = ctx.bucket().is_some_and(|b| {
        !matches!(
            b.encryption.mode,
            nv_stx_types::context::EncryptionSummary::None
        )
    });
    if keys.admit(encrypted).is_err() {
        return Err(refused(err::ERR_FEATURE_NOT_INSTALLED));
    }
    Ok(ctx)
}

/// SEAM-21 INV-ADM-02: a derived output's limits read fails closed. A retryable failure is retried and any other refuses
/// the output; neither publishes it uncounted (`Ok(None)` is only an unlimited bucket's answer).
fn quota_decision(
    read: Result<Option<QuotaCommit>, NvStxError>,
) -> Result<Option<QuotaCommit>, PublishFailure> {
    read.map_err(|e| {
        if matches!(e.retry(), nv_stx_errors::RetryClass::Backoff) {
            PublishFailure::Retry(e.code())
        } else {
            refused(e.code())
        }
    })
}

/// The failure a publication error is, given what the job check saw.
fn failure_of(e: &NvStxError, seen: Option<JobSeen>) -> Result<Option<[u8; 16]>, PublishFailure> {
    match seen {
        Some(JobSeen::Fenced) => Err(PublishFailure::Fenced),
        Some(JobSeen::Published(g)) => Ok(Some(g)),
        Some(JobSeen::Denied(_)) => Err(refused(ext::EXT_CAPABILITY_DENIED)),
        None => {
            let code = e.code();
            // an undecided or retryable outcome is retried: the job row carries the output if the commit happened
            let retry = matches!(e.retry(), nv_stx_errors::RetryClass::Backoff)
                || code == nv_stx_errors::io::IO_COMMIT_AMBIGUOUS;
            Err(if retry {
                PublishFailure::Retry(code)
            } else {
                refused(code)
            })
        }
    }
}

impl DerivedSink {
    async fn publish(
        &self,
        source: &RequestContext,
        p: &DerivedOutputProposal,
    ) -> Result<PublishedVersion, PublishFailure> {
        let scope = *source.scope();
        let grant = precheck(self.grant, &self.limits, p)?;
        let facts = self
            .reads
            .job_facts(&scope, p.bucket)
            .await
            .map_err(|_| PublishFailure::Retry(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE))?;
        let fresh = authority_read(&scope, p.bucket, facts)?;
        let mut entropy = OsEntropy::new();
        let mint = |e: DomainError| PublishFailure::Retry(NvStxError::from(e).code());
        let request_id = ids::mint::<Storage, RequestKind>(&mut entropy).map_err(mint)?;
        let ctx = admit_job(
            &self.service,
            source,
            &self.ext,
            &self.keys,
            fresh,
            request_id,
        )?;
        // SEAM-21 INV-ADM-02: the output takes a PUT's bucket-limits decision before anything is written; E8 counts
        // it against the destination bucket and refuses it over the limit (`ADM_QUOTA_EXCEEDED`, dead-lettered), and a
        // limits read that fails fails closed (XO ruling, 11 November 2026)
        let quota = quota_decision(
            nv_stx_object_io::pipeline::quota::derived(self.meta.authority(), &ctx, p.bucket).await,
        )?;
        // S3.5 slice 3b-ii: the lineage record (only with `[dev_gate] lineage`), decided before any write: the source is
        // the committed version the job was enqueued for, and the one bucket read as this namespace's own is the
        // output's, which the kernel minted into the job context
        let owned: Vec<BucketId> = ctx.bucket().map(|b| b.bucket).into_iter().collect();
        let lineage = lineage_of(
            self.lineage.as_ref(),
            ctx.scope(),
            &owned,
            source.scope(),
            &[(p.bucket, p.source_key.as_slice(), p.source_generation)],
            self.ext.release_digest,
            &mut entropy,
        )?;
        // nothing above wrote anything: the pool is first touched here
        let Some(data) = self.data.get() else {
            return Err(PublishFailure::Retry(err::ERR_DEPENDENCY_UNAVAILABLE));
        };
        // the job's own identity is the capability the store scope is bound to (no lb token exists)
        let cap = p.job.job;
        let store_scope = data
            .write_scope(&ctx, cap)
            .map_err(|r| PublishFailure::Retry(r.code()))?;
        let generation =
            ids::mint::<Storage, InternalGenerationKind>(&mut entropy).map_err(mint)?;
        let commit_id = ids::mint::<Storage, CommitKind>(&mut entropy).map_err(mint)?;
        let manifest_id = ids::mint::<Storage, ManifestKind>(&mut entropy).map_err(mint)?;
        let lease = ids::mint::<Storage, StagingLeaseKind>(&mut entropy).map_err(mint)?;
        let key = ObjectKey::from_wire_bytes(&p.output.key)
            .map_err(|_| refused(ext::EXT_PROVIDER_UNAVAILABLE))?;
        let len = u64::try_from(p.output.body.len()).map_err(|_| refused(err::ERR_UNSUPPORTED))?;
        let put = PutRequest {
            bucket: p.bucket,
            key,
            len,
            // nv-stx6's review (slice 1): a derived output is written only where no current version exists, so a broken
            // provider can never replace a client's object under the prefix (on an unversioned bucket, a lost object).
            // A re-derivation onto an existing output key is refused (`IO_PRECONDITION_FAILED`, dead-lettered); the job's
            // own replay is decided first, on the job row, so a redelivered output is still answered as published
            conditional: PutCondition::IfNoneMatchAny,
            generation,
            metadata: PutMetadata {
                content_type: p.output.content_type.clone(),
                user_metadata: Vec::new(),
                tags: Vec::new(),
            },
        };
        let ready = ingest_derived(
            &ctx,
            &*data.drives,
            store_scope,
            &put,
            &self.limits,
            lease,
            &p.output.body,
            &mut entropy,
        )
        .await
        .map_err(|e| refused(e.code()))?;
        let (Some(inline), Some(etag)) = (ready.inline(), ready.inline_etag()) else {
            return Err(refused(err::ERR_UNSUPPORTED));
        };
        let verdict = ready.kernel_verdict(commit_id);
        let job_id = JobId::from_bytes(p.job.job).map_err(|_| refused(err::ERR_INTERNAL))?;
        let job = StorageJob::new(
            job_id,
            p.job.fence,
            p.bucket,
            grant,
            self.ext.release_digest,
            self.now_ms,
            lineage,
        );
        let ids4 = (
            ids::mint::<Storage, AuditEventKind>(&mut entropy),
            ids::mint::<Storage, OutboxEventKind>(&mut entropy),
            ids::mint::<Storage, OutboxEventKind>(&mut entropy),
            ids::mint::<Storage, OutboxEventKind>(&mut entropy),
        );
        let (Ok(audit_event_id), Ok(outbox_event_id), Ok(handoff_event_id), Ok(committed)) = ids4
        else {
            return Err(PublishFailure::Retry(err::ERR_INTERNAL));
        };
        // S6.22 slice A (SEAM-06 INV-LK-31): with option (A) configured, the output's commit time is a TSO taken now,
        // after its write registered, as a PUT's; no TSO, no publication (retried), never the wall clock
        let ordered = self.bench.as_ref().is_some_and(|b| b.object_meta());
        let committed_at_ns = if ordered {
            ordered_commit_time(self.reads.fresh_ts(&scope).await)?
        } else {
            // P3b-2 S2 (main): the informational stamp from the host's `StampClock` only; no reading, no publication
            // (retried), never stamped from another clock
            match self.stamp.unix_ns() {
                Some(wall) => committed_at_ns(wall),
                None => {
                    return Err(PublishFailure::Retry(
                        nv_stx_errors::auz::AUZ_TIME_UNTRUSTED,
                    ));
                }
            }
        };
        let req = PublishRequest {
            ctx: &ctx,
            put: &put,
            // S4.6 OL2 2d, the publication's G11: a derived output is judged in its transaction like a PUT, with no
            // qualified time, so a bucket default retention rule refuses it (fail closed), never publishing it unprotected
            retention: nv_stx_object_io::pipeline::publication::RetentionJudgement::InTransaction(
                None,
            ),
            verdict: &verdict,
            commit_id,
            manifest_id,
            receipts: &[],
            inline: Some(inline),
            etag: etag.clone(),
            committed_at_ns,
            tso_ordered: ordered,
            // the bed's one local placement (serve/placement.rs): an inline output writes no record or directory entry
            placement_generation: nv_stx_types::generation::PlacementGeneration::FIRST.get(),
            chunks: &[],
            audit_event_id,
            outbox_event_id,
            handoff_event_id,
            staged_event_id: None,
            answered: false,
            // the output's own event is written derived (v2): the feed never dispatches it, every other consumer reads it
            committed_event_id: Some(committed),
            // SEAM-21 INV-ADM-02: the decision read above (`None`: an unlimited bucket, nothing counted)
            quota,
            gate: None,
            job: Some(&job),
            // S4.6 (merge of main): no version-lifecycle provider, so a derived output publishes only into an
            // Unversioned bucket and a versioned one fails closed (501), never as an unasked-for version
            versioning: None,
            // S4.6 slice 3: a derived output presents no writer-lock token, so it publishes under NoWriterLock and a
            // client's held lock on the destination key refuses it
            writer: None,
            ec: None,
            // S6.25 item 1(b): the metering of a derived output is not wired (the metered transitions are the PUT's
            // only, as `metering_at_start` says), so it writes no metering.evidence event, as before the switch
            metering_event_id: None,
            release: None,
        };
        let publisher = MdPublisher(
            self.meta.authority(),
            Some((&*self.reclaim, cap)),
            None,
            Some(&*self.sealer),
            None,
            self.index.as_deref(),
            nv_stx_kernel::resources::metering::Metering::Disabled,
        );
        match publisher.publish(&req).await {
            Ok(out) if out.generation == generation => Ok(PublishedVersion {
                generation: *generation.as_bytes(),
                length: len,
                etag: String::from_utf8_lossy(&etag).into_owned(),
                replayed: false,
            }),
            Ok(_) => Err(PublishFailure::Retry(err::ERR_INTERNAL)),
            Err(e) => match failure_of(&e, job.seen())? {
                Some(done) => Ok(PublishedVersion {
                    generation: done,
                    length: len,
                    etag: String::from_utf8_lossy(&etag).into_owned(),
                    replayed: true,
                }),
                None => Err(PublishFailure::Retry(e.code())),
            },
        }
    }
}

impl PublicationSink for DerivedSink {
    fn publish_derived<'a>(
        &'a self,
        ctx: &'a RequestContext,
        p: &'a DerivedOutputProposal,
    ) -> PublishFuture<'a> {
        Box::pin(self.publish(ctx, p))
    }
}

#[cfg(test)]
mod tests;
