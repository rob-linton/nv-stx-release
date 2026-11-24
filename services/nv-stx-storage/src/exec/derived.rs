//! WP-D2-05 slice 1: the derived-output `PublicationSink` (SEAM-16 §3.15, INV-EXT-26; SEAM-05
//! `PublishDerivedOutput`), and WP-D2-04 task 4's job fence in the publication transaction (INV-EXT-33). S3.5 part (c):
//! compiled in every `data-path` build (the product's `default` and `generic` too); only the bed's configuration of it
//! (`[dev_gate]`, `[dev_worker]`) stays in bed builds. A shipped build still constructs no sink: no product worker port
//! delivers a job yet (S4.23 task 5).
//!
//! An `object.committed` job whose provider answered one inline output publishes it here, as a new object under
//! `.nvstx-derived/` in the source object's bucket or (CT-AUZ-34) a second bucket of its namespace, through the
//! ordinary SEAM-05 publication: the same final gates as a PUT. A derived write skips nv-stx-lb, so storage holds the
//! gates itself (XO ruling, 9 November 2026):
//! - **Second bucket (CT-AUZ-34, operator Q11; SEAM-16 owner nv-stx6's ruling).** The grant's record names the bucket
//!   ([`DerivedSink::destination`], one unlocked read under the source context's namespace scope, so a cross-namespace
//!   grant is never found): the source's own bucket as before, or another bucket of the namespace when that bucket's
//!   grant names exactly the job's binding ([`output_bucket`]); another bucket's grant not bound to it refuses
//!   `EXT_CAPABILITY_DENIED` before any work, and a failed read defers (`ERR_DEPENDENCY_UNAVAILABLE`). Every gate below
//!   is then the output bucket's (rights, folders, quota, writer lock, retention, and its versioning). Inside the publication transaction, on the LOCKED grant row, [`StorageJob`] rechecks that the grant still
//!   covers that bucket and release and still names the binding; revoked, expired or not covering publishes nothing,
//!   and an expiry that cannot be judged (no synchronised grant clock, [`CLOCK_UNKNOWN_MS`]) defers
//!   (`ERR_DEPENDENCY_UNAVAILABLE`, the delivery stays undelivered), never publishing. With lineage on, the source's
//!   bucket is read fresh as the namespace's own before the record names it, and the output carries the source bucket,
//!   key and version (nv-stx-lb's `LineageGuard` decides each source in its own bucket). The output's committed event
//!   is written derived whichever bucket it is in, so no binding of either bucket fires on it (INV-EXT-35).
//! - **Authority (WP-D2-05 slice D; S3.5 part (c)).** The job's authority is the DestinationGrant `0x44` record
//!   (SEAM-14 §3.16) a pointer names ([`DerivedOutputProposal::grant`]): for a job under a PluginBinding, that
//!   binding's field 17 `output.destination_grant` as the feed read it with the event; for a job under no binding
//!   record, the sink's own pointer (`[dev_gate]`/`[dev_worker] output_grant`, bed builds only; a product sink names
//!   none). No grant named (a binding without an output included) refuses before any work. Otherwise every publication
//!   attempt reads the grant row with
//!   `get_for_update` in its own transaction, under the output's namespace scope, beside the locked job row, and
//!   [`StorageJob`] admits it only if it exists and `covers` the output's bucket and release now: absent (or another
//!   tenant's, which the scoped read conceals), revoked, expired, another bucket or release, or no
//!   `nvstx:derived.create` refuses with `EXT_CAPABILITY_DENIED` and the job dead-letters, never `Done`. A revoke
//!   committed before the read refuses; one racing it conflicts (the revocation point; SEAM-14, nv-stx7).
//! - **Folders (S4.7, SEAM-14 §3.16).** `rights(invocation) = … ∩ principal_rights ∩ current_object_acl ∩
//!   destination_grants ∩ …`, the principal being the invoking one: the source version's `owner_principal`
//!   ([`DerivedOutputProposal::invoker`], read by the feed with the event; no binding names a delegated service principal
//!   yet). In a bucket whose BucketRecord says `folders_ever`, the output takes the decision a PUT of a new key takes at
//!   nv-stx-lb: CP-018's `windows_decide` of `AddFile` (`FILE_ADD_FILE` on the output key's parent container) for that
//!   principal, over CP-019's own `ReadPolicyState` folder read (the key's FolderSecurity chain, the nearest descriptor
//!   at its generation, the principal's IdentityMapping and SidLookup rows) in the fresh read's one snapshot, at SEAM-06
//!   qualified time. A deny, any refusal, a missing mapping or no invoker refuses `EXT_CAPABILITY_DENIED` before any
//!   write (the job dead-letters); unqualified time is retried. A bucket that never had a folder decides no folder, and
//!   its publication checks, on the BucketRecord every attempt already reads, that it still has none: a first folder
//!   created since refuses the attempt retryably, so the output is decided with the folder read.
//! - **Product rights (SEAM-14 §3.16, every bucket).** The invoking principal's own `s3:PutObject` on the output key,
//!   decided in the same snapshot as a PutObject of that key by that principal is (CP-019 `read_job_facts`: the
//!   namespace's selected evaluator, admitted here through `authz`, over the bucket's owner and policy and the
//!   principal's Active membership) and composed with the folder layer as nv-stx-lb composes a PUT's. No invoker, no
//!   membership, no admitted evaluator or a deny refuses `EXT_CAPABILITY_DENIED` before any write (the job
//!   dead-letters). The publication then rechecks, on each attempt's own NsPolicy stripe 0 and BucketRecord, the stripe
//!   0 and bucket policy generations the decision bound (every folder change advances stripe 0), so a change committed
//!   before the attempt refuses it retryably (`IO_PUBLISH_CONFLICT`) and one after it waits in CP-019's writer drain. A
//!   membership change advances neither: it is not pinned between the fresh read and the commit.
//! - **Context.** `kernel::authority::mint_job_context`: the source event's tenant, namespace and epoch only, this
//!   publication's fresh namespace and bucket read, the extension job's own principal ([`job_principal`]), a fresh
//!   deadline. A moved epoch mints nothing.
//! - **Gates.** Encryption: the key admit (`ERR_FEATURE_NOT_INSTALLED`, as a PUT's route) and the engine's transform
//!   refusal (`ERR_UNSUPPORTED`); nothing is written in plaintext. Capacity: the same placement `write_scope` a PUT
//!   takes. Quota (SEAM-21 INV-ADM-02, XO ruling of 11 November 2026): a PUT's bucket-limits decision
//!   (`quota::derived`, read before any write, failing closed), counted and checked at E8 in the publication: over the
//!   destination bucket's limit is `ADM_QUOTA_EXCEEDED`, refused. G4 writer locks, G1's epoch and G3 are the
//!   publication's.
//! - **Versioning (S3.9 P5, SEAM-16 owner nv-stx6's ruling).** The output publishes per the target bucket's own
//!   versioning, as the publication transaction reads its BucketRecord, under the node's version-lifecycle provider as
//!   a client PUT does ([`output_versioning`]): Enabled is a new version with a new versionId, never an unversioned
//!   overwrite. One output key per (source key, source version) (CP-008's `…/v<seq>…`), written only where the key has
//!   no current version (`IfNoneMatchAny`), and a redelivery converges on the job row (below), so no output key ever
//!   gets a second version. The output's metadata ([`output_metadata`]) names its source version's public `versionId`
//!   and kind as the host read them with the delivery; a delivery whose version row was gone (the source deleted before
//!   the job) is refused `IO_NOT_FOUND`, nothing published and no other version substituted.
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
//! - **Owner read and bounds (S3.5 slice 4; XO pre-key item 5, SEAM-16 §3.18.5).** The key names the binding's owner
//!   principal (`[dev_gate] owner_principal`, required with it), and a lineage record exists only if that owner may read
//!   every source it records, decided before any write by the namespace's own evaluator ([`owner_may_read`]: the
//!   persisted authorization selection resolved as the broker's search resolves it, over a policy snapshot CP-019
//!   reads for the owner in one snapshot), `s3:GetObject` for a current source and `s3:GetObjectVersion` for any other.
//!   More than [`MAX_LINEAGE_POLICY_READS`] distinct (bucket, folder chain) evaluations, any deny, a source in a bucket
//!   that ever held a folder (its folder ACL layer is not evaluated here: fail closed) or no snapshot refuses
//!   `EXT_LINEAGE_DENIED`; an output whose hop count (1 + its sources' greatest) would pass [`MAX_HOP_COUNT`] refuses
//!   `EXT_FANOUT_EXCEEDED`. A transient read or evaluator failure retries and publishes nothing.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nv_stx_auth::decision::DecisionEffect;
use nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::{JobFolders, JobProduct};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{AuthzProviders, GuardStandIns, PolicyStateStore};
use nv_stx_errors::{Deadline, ErrorCode, NvStxError, err, ext};
use nv_stx_extension_api::publication::{
    DerivedOutputProposal, OutputGrant, PublicationSink, PublishFailure, PublishFuture,
    PublishedVersion,
};
use nv_stx_kernel::authority::{
    ExtensionJobPrincipal, JobAuthorityRead, LocalService, OwnedBucket, mint_job_context,
};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_kernel::resources::admission::QuotaCommit;
use nv_stx_kms_client::KeyProviderHandle;
use nv_stx_metadata::authority::{DestinationGrantKey, JobKey, PrincipalMirrorKey};
use nv_stx_metadata::records::derived_artifact::{
    DependencyPolicy, DerivedArtifact, MAX_LINEAGE_SOURCE_BUCKETS, MAX_SOURCES, SourceDependency,
};
use nv_stx_metadata::records::destination_grant::DestinationGrant;
use nv_stx_metadata::records::job::Job;
use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
use nv_stx_object_io::pipeline::engine::{EngineLimits, PutCondition, PutMetadata, PutRequest};
use nv_stx_object_io::pipeline::publication::{
    GateFacts, GrantRefusal, JobRowRefusal, PublishGate, PublishJob, PublishRequest,
    admit_grant_row, admit_job_row,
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
use nv_stx_auth::decision::{AuthzRequest, AuthzTarget, choose_evaluator, resolve_evaluator};
use nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::{OwnerReadFacts, OwnerSource};
use nv_stx_types::Cbe as _;
use nv_stx_types::{PolicyGuardKey, PolicyGuardSet};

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
    /// (CT-AUZ-34) A second bucket's grant that does not name the job's binding.
    NotThisBinding,
    /// (CT-AUZ-34) A second bucket's grant recheck that cannot be evaluated now (the grant has an expiry and the grant
    /// clock is not synchronised): deferred, never published.
    Unevaluable,
    /// (S3.9 1a on 1b, nv-stx7's NOD 1) A second bucket's grantee is no longer an active member of the namespace.
    GranteeInactive,
}

/// (S3.9 1a) The binding generation a claim at bind records in the grant (field 5): the claim is made by the binding's
/// create, at its generation 1, and never rewritten.
pub(crate) const CLAIM_BINDING_GENERATION: u64 = 1;

/// (CT-AUZ-34; S3.9 1a on 1b) A derived output into a second bucket of the namespace: the binding the grant's claim
/// records, the source bucket the output is read from (which the grant must name, field 14) and the grantee the grant
/// names (field 15, the claimant), whose namespace membership the publication re-reads locked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SecondBucket {
    pub(crate) binding: [u8; 16],
    pub(crate) source: BucketId,
    pub(crate) grantee: PrincipalId,
}

/// (S3.5 part (c)) What a grant clock answers while it is not synchronised ([`synced_now_ms`]): no grant with an expiry
/// is ever judged live at it.
pub(crate) const CLOCK_UNKNOWN_MS: u64 = u64::MAX;

/// (CT-AUZ-34, operator Q11; SEAM-16 owner nv-stx6's ruling) The bucket a derived output under `grant` goes to, for an
/// output of a source in `source` by a job under `binding` (`None`: no binding record): `source` when the grant is that
/// bucket's (S3.5 (b)'s rule, unchanged); the grant's own bucket when it is another bucket's and names exactly that
/// non-zero binding (S3.9 1a on 1b: and names `source` as its source bucket, field 14, and a grantee, field 15). The
/// grant was read under the job's own namespace scope, so its bucket is of that namespace (a cross-namespace grant is
/// never read). `None` for anything else (another bucket's grant naming no binding or another binding, no source or
/// another source, or no grantee, or a job under no binding record): nothing may be written there.
pub(crate) fn output_bucket(
    grant: &DestinationGrant,
    source: BucketId,
    binding: Option<[u8; 16]>,
) -> Option<BucketId> {
    if grant.bucket.as_slice() == source.as_bytes() {
        return Some(source);
    }
    // SEAM-14 INV-AUZ-36: writing another bucket needs that bucket's grant, bound to this one binding
    let binding = binding.filter(|b| *b != [0u8; 16])?;
    if grant.binding_id.as_slice() != binding {
        return None;
    }
    // SEAM-14 INV-AUZ-36: (S3.9 1a on 1b) issued for outputs read from this source bucket, by ID, to a grantee
    if grant.source_bucket_id() != Some(source) || grant.grantee_id().is_none() {
        return None;
    }
    let bytes: [u8; 16] = grant.bucket.as_slice().try_into().ok()?;
    BucketId::from_bytes(bytes).ok()
}

/// The publication's job check (SEAM-05 `PublishJob`): run on the locked job row and the locked DestinationGrant row in
/// every attempt.
#[derive(Debug)]
pub(crate) struct StorageJob {
    job: JobId,
    fence: u64,
    bucket: BucketId,
    /// The DestinationGrant `0x44` row that authorises the output (the pointer [`precheck`] chose: the job's binding's
    /// `output.destination_grant`, or with no binding record the bed's `[dev_gate]`/`[dev_worker] output_grant`).
    grant: DestinationGrantId,
    /// The release the output comes from, which the grant must name.
    release_digest: [u8; 32],
    /// The grant check's clock, Unix ms (the grant writer's own clock: [`grant_clock`]).
    now_ms: fn() -> u64,
    seen: Mutex<Option<JobSeen>>,
    /// (S3.5 slice 3b-ii) The output's lineage record, built by [`lineage_of`] only while `[dev_gate] lineage` is on;
    /// `None` publishes an ordinary version.
    lineage: Option<DerivedArtifact>,
    /// (S3.5 key-on item 7) The owner-read guards the lineage decision was made on ([`owner_guards`]), re-checked in
    /// the publication transaction; `None` with the key off.
    guards: Option<(PolicyGuardSet, [u8; 16])>,
    /// (CT-AUZ-34) `Some` when `bucket` is a second bucket of the namespace (not the source's): the locked grant row
    /// must also record this binding's claim, (S3.9 1a on 1b) name this source bucket and grantee, and the grantee must
    /// still be an active member; a recheck that cannot be evaluated defers. `None`: the source's own bucket, checked as
    /// before (a named source must be that bucket).
    second_bucket: Option<SecondBucket>,
    /// (S3.9, CT-EXT-38) The bucket of the PluginBinding the job runs under (the source event's), whose generation the
    /// publication rechecks against the locked job row's field 21; `None`: not rechecked.
    binding_bucket: Option<BucketId>,
}

impl StorageJob {
    /// (S3.5 key-on item 7) With the owner-read guards the publication re-checks.
    fn with_guards(mut self, guards: Option<(PolicyGuardSet, [u8; 16])>) -> Self {
        self.guards = guards;
        self
    }

    /// (CT-AUZ-34) Publishing into a second bucket of the namespace under its grant's claim (`None`: the source's own).
    pub(super) fn with_second_bucket(mut self, second: Option<SecondBucket>) -> Self {
        self.second_bucket = second;
        self
    }

    /// (S3.9, CT-EXT-38) With the bucket of the job's binding, so the publication rechecks its generation.
    pub(crate) fn with_binding_bucket(mut self, bucket: BucketId) -> Self {
        self.binding_bucket = Some(bucket);
        self
    }

    pub(super) fn new(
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
            guards: None,
            second_bucket: None,
            binding_bucket: None,
        }
    }

    fn refuse(&self, why: JobSeen) -> NvStxError {
        if let Ok(mut s) = self.seen.lock() {
            *s = Some(why);
        }
        let code = match why {
            JobSeen::Denied(_) | JobSeen::NotThisBinding | JobSeen::GranteeInactive => {
                ext::EXT_CAPABILITY_DENIED
            }
            // CT-AUZ-34: deferred, nothing published; the delivery stays undelivered
            JobSeen::Unevaluable => err::ERR_DEPENDENCY_UNAVAILABLE,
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
        let now_ms = (self.now_ms)();
        // SEAM-14 INV-AUZ-36: (CT-AUZ-34) a second bucket's grant, on the row this attempt read locked: it must still
        // name this binding, and a liveness that cannot be judged (an expiry, no synchronised clock) defers, never
        // publishes. A revoked grant is revoked whatever the clock says, so `covers` below refuses it
        if let (Some(second), Some(g)) = (self.second_bucket, grant) {
            let active = g.grant_state()
                == Some(nv_stx_metadata::records::destination_grant::GrantState::Active);
            if active && g.expires_at_ms != 0 && now_ms == CLOCK_UNKNOWN_MS {
                tracing::warn!(
                    "exec: a derived output into a second bucket is deferred: its grant's expiry cannot be judged \
                     without a synchronised clock (ERR_DEPENDENCY_UNAVAILABLE)"
                );
                return Err(self.refuse(JobSeen::Unevaluable));
            }
            // (S3.9 1a, nv-stx7's NOD 2) the claimant the claim recorded (fields 4/5, as written at claim), never one
            // re-derived from the binding read later; and (nv-stx7 (b)) the grantee the claim was made for
            if g.binding_id.as_slice() != second.binding
                || g.binding_generation != CLAIM_BINDING_GENERATION
                || g.grantee_id() != Some(second.grantee)
            {
                tracing::warn!(
                    "exec: a derived output into a second bucket is refused: its grant does not record the job's \
                     binding's claim (EXT_CAPABILITY_DENIED)"
                );
                return Err(self.refuse(JobSeen::NotThisBinding));
            }
            // SEAM-14 INV-AUZ-36: (S3.9 1a on 1b) a second bucket's grant names the job's source bucket, by ID: one
            // naming none never publishes across buckets
            if g.source_bucket_id() != Some(second.source) {
                tracing::warn!(
                    "exec: a derived output into a second bucket is refused: its grant does not name the job's source \
                     bucket (EXT_CAPABILITY_DENIED)"
                );
                return Err(self.refuse(JobSeen::Denied(GrantRefusal::Denied(
                    nv_stx_metadata::records::destination_grant::GrantDenied::SourceBucket,
                ))));
            }
        }
        // SEAM-14 INV-AUZ-36: (S3.9 1a on 1b) a grant naming a source bucket covers only outputs read from it (by ID):
        // the second bucket's job's source, or the output's own bucket
        let source = self.second_bucket.map_or(self.bucket, |s| s.source);
        if let Some(Err(why)) = grant.map(|g| g.covers_source(source.as_bytes())) {
            tracing::warn!(
                "exec: a derived output is refused: its grant names another source bucket (EXT_CAPABILITY_DENIED)"
            );
            return Err(self.refuse(JobSeen::Denied(GrantRefusal::Denied(why))));
        }
        // SEAM-14 INV-AUZ-36: the revocation point. The grant row this attempt read locked, under the output's own
        // namespace scope, must cover the output now (object-io's shared rule over `DestinationGrant::covers`)
        if let Err(r) = admit_grant_row(grant, self.bucket, &self.release_digest, now_ms) {
            tracing::warn!(
                reason = ?r,
                "exec: a derived output is refused: its destination grant does not cover it (EXT_CAPABILITY_DENIED)"
            );
            return Err(self.refuse(JobSeen::Denied(r)));
        }
        Ok(next)
    }

    // SEAM-14 INV-AUZ-30: (S3.9 1a on 1b, nv-stx7's NOD 1) a second bucket's grantee is re-read in the publication
    // transaction: its principal mirror, locked
    fn grantee(&self) -> Option<PrincipalMirrorKey> {
        self.second_bucket.map(|s| PrincipalMirrorKey {
            principal: s.grantee,
        })
    }

    fn admit_grantee(&self, mirror: Option<&PrincipalMirror>) -> Result<(), NvStxError> {
        let Some(second) = self.second_bucket else {
            return Ok(());
        };
        let member = mirror.is_some_and(|m| {
            m.principal_id.as_slice() == second.grantee.as_bytes().as_slice()
                && matches!(m.membership_active(), Ok(true))
        });
        if member {
            return Ok(());
        }
        tracing::warn!(
            "exec: a derived output into a second bucket is refused: its grantee is no longer an active member of the \
             namespace (EXT_CAPABILITY_DENIED)"
        );
        Err(self.refuse(JobSeen::GranteeInactive))
    }

    // SEAM-16 INV-EXT-27: (S3.5 slice 3b-ii) the one product lineage writer: `Some` only when the sink's
    // `[dev_gate] lineage` key built the record ([`lineage_of`]); the publication writes it in its own transaction
    fn lineage(&self) -> Option<DerivedArtifact> {
        self.lineage.clone()
    }

    // SEAM-14 INV-AUZ-28: (S3.5 key-on item 7) the owner read's guards, so a revoke between that read and the commit
    // refuses the publication in its own transaction; `None` with the key off (nothing declared, as before)
    fn policy_guards(&self) -> Option<(PolicyGuardSet, [u8; 16])> {
        self.guards.clone()
    }

    // SEAM-16 INV-EXT-33: (S3.9, CT-EXT-38) the job's binding generation is rechecked in the publication transaction
    fn binding_bucket(&self) -> Option<BucketId> {
        self.binding_bucket
    }

    // a job whose binding moved past its generation (cancelled) is a fenced job: EXT_LEASE_FENCED, as a moved fence is
    fn binding_fenced(&self) -> NvStxError {
        self.refuse(JobSeen::Fenced)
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
    /// (S3.5 slice 4, XO pre-key item 5) The binding's owner principal, who must be allowed to read every source a
    /// lineage record names. Not optional: no binding writes lineage without one.
    pub(crate) owner: PrincipalId,
}

impl LineageBinding {
    /// The bed's: the dev gate's binding for the release `package` under `generation`, the very identity its receipts
    /// name (`receipts::dev_gate_binding`), owned by `owner` (`[dev_gate] owner_principal`).
    #[cfg_attr(
        not(feature = "dev-gate"),
        allow(
            dead_code,
            reason = "the bed's `[dev_gate] lineage` key builds it; no product key does"
        )
    )]
    pub(crate) fn dev_gate(package: [u8; 32], generation: u64, owner: PrincipalId) -> Self {
        let (binding, config_digest) = super::receipts::dev_gate_binding(&package, generation);
        Self {
            binding,
            binding_generation: generation,
            config_digest,
            owner,
        }
    }
}

/// One source version of a derived output: its bucket, key and generation.
pub(crate) type LineageSourceRef<'a> = (BucketId, &'a [u8], [u8; 16]);

/// (S3.5 slice 4; SEAM-05 owner's ruling of 13 November 2026, the M1 bound) The most distinct (source bucket, folder
/// chain) evaluations one owner-read check makes: nv-stx-lb's `MAX_LINEAGE_POLICY_READS`, the same number, so a record
/// this writer accepts is never one the lb guard refuses for its spread.
pub(crate) const MAX_LINEAGE_POLICY_READS: usize = 16;

/// (SEAM-16 §3.18.5 [PROPOSED] default) The greatest hop count a derived output may have: 1 + its sources' greatest.
pub(crate) const MAX_HOP_COUNT: u32 = 4;

/// The longest candidate folder of `key` (through its last `/` that is not the key's own last byte; empty for none):
/// with the key's `too_long` it fixes the folder chain a policy read sends, as nv-stx-lb's lineage guard counts it.
fn folder_of(key: &[u8]) -> &[u8] {
    let last = key.len().saturating_sub(1);
    key.iter()
        .take(last)
        .rposition(|b| *b == b'/')
        .and_then(|i| key.get(..=i))
        .unwrap_or_default()
}

/// What one evaluation is shared by: the source bucket, the key's folder and whether its chain is too long to send.
type EvalSlot<'a> = (BucketId, &'a [u8], bool);

/// Whether `sources` need more than [`MAX_LINEAGE_POLICY_READS`] distinct (bucket, folder chain) evaluations (a bounded
/// scan of at most [`MAX_SOURCES`] sources, stopping at the first slot over the cap).
fn over_eval_cap(sources: &[LineageSourceRef<'_>]) -> bool {
    let mut seen: Vec<EvalSlot<'_>> = Vec::with_capacity(MAX_LINEAGE_POLICY_READS);
    for (bucket, key, _) in sources {
        let too_long = nv_stx_metadata::lb_adapter::FolderChain::of(key).is_err();
        let slot = (*bucket, folder_of(key), too_long);
        if !seen.contains(&slot) {
            if seen.len() == MAX_LINEAGE_POLICY_READS {
                return true;
            }
            seen.push(slot);
        }
    }
    false
}

/// (S3.5 slice 4) The checks a lineage record passes before anything is read for it or written: at most
/// [`MAX_LINEAGE_SOURCE_BUCKETS`] distinct source buckets and [`MAX_SOURCES`] sources; every source of the output's own
/// namespace, in a bucket in `owned`; at most [`MAX_LINEAGE_POLICY_READS`] distinct evaluations.
///
/// # Errors
/// `EXT_LINEAGE_DENIED` for each.
pub(crate) fn lineage_bounds(
    output_ns: &NamespaceScope,
    owned: &[BucketId],
    source_ns: &NamespaceScope,
    sources: &[LineageSourceRef<'_>],
) -> Result<(), PublishFailure> {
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
    // SEAM-16 INV-EXT-35: (S3.5 slice 4, the M1 bound) over the evaluation cap is refused before any read or
    // evaluation: fail closed, never a partial check
    if over_eval_cap(sources) {
        tracing::warn!(
            cap = MAX_LINEAGE_POLICY_READS,
            code = "EXT_LINEAGE_DENIED",
            "exec: a derived output's owner-read check is over its evaluation cap; refused"
        );
        return Err(refused(ext::EXT_LINEAGE_DENIED));
    }
    Ok(())
}

/// (S3.5 slice 4) What the owner-read check decides on: CP-019's one-snapshot read for the owner, and the host's
/// admitted authorization providers (`None`: none admitted, so only an explicit no-provider selection decides).
#[derive(Clone, Copy)]
pub(crate) struct OwnerRead<'a> {
    pub(crate) facts: &'a OwnerReadFacts,
    pub(crate) admitted: Option<&'a AuthzProviders>,
}

/// A source the owner may not read: logged with its index and the code only (SEAM-18 INV-TEL-10: never its bucket or
/// key), refused `EXT_LINEAGE_DENIED`.
fn owner_denied(index: usize) -> PublishFailure {
    tracing::warn!(
        source = index,
        code = "EXT_LINEAGE_DENIED",
        "exec: a derived output's owner may not read a lineage source; refused, nothing published"
    );
    refused(ext::EXT_LINEAGE_DENIED)
}

/// (S3.5 slice 4; XO pre-key item 5) Whether `owner` may read every one of `sources` (already within
/// [`lineage_bounds`]), each decided by the namespace's own evaluator exactly as the broker's search decides a hit:
/// the persisted selection through `choose_evaluator` and `resolve_evaluator` (a selected provider not admitted here
/// never falls back to owner-only), over the snapshot `read` holds for the source's bucket; `s3:GetObject` for a
/// current source, `s3:GetObjectVersion` for any other. Also returns the sources' greatest hop count.
///
/// # Errors
/// `EXT_LINEAGE_DENIED`: an owner whose membership is not from a stored PrincipalMirror row
/// ([`OwnerReadFacts::owner_mirror_stored`]), no selection or one that does not decode, a source with no snapshot (the
/// owner is no active member, or the bucket is not the namespace's active one), a bucket that ever held a folder, a
/// source version that is gone, or any deny. Retried, nothing published: a selected provider not admitted, or an evaluator that gives no
/// decision (`AUZ_EVALUATOR_UNAVAILABLE`).
pub(crate) fn owner_may_read(
    owner: PrincipalId,
    scope: &NamespaceScope,
    sources: &[LineageSourceRef<'_>],
    read: OwnerRead<'_>,
) -> Result<u32, PublishFailure> {
    if read.facts.sources.len() != sources.len() {
        tracing::error!("exec: the owner read answered another number of sources; refused");
        return Err(refused(err::ERR_INTERNAL));
    }
    // SEAM-14 INV-AUZ-28: (S3.5 key-on item (a)) the owner's PrincipalMirror guard is re-read locked at the commit, so
    // a membership from a stand-in (no stored row) could never commit; refused for good here, before any evaluator
    if !read.facts.owner_mirror_stored {
        tracing::warn!(
            code = "EXT_LINEAGE_DENIED",
            "exec: a derived output's binding owner has no stored PrincipalMirror row in the namespace; refused, \
             nothing published"
        );
        return Err(refused(ext::EXT_LINEAGE_DENIED));
    }
    let choice = choose_evaluator(read.facts.authz_selection.as_ref().map(|s| s.to_cbe_vec()).as_deref())
        .map_err(|_| {
            tracing::warn!(
                code = "EXT_LINEAGE_DENIED",
                "exec: the output namespace holds no authorization selection; a lineage record is refused"
            );
            refused(ext::EXT_LINEAGE_DENIED)
        })?;
    // SEAM-14 INV-AUZ-62: a selected provider with no admitted instance here fails closed (retried), never owner-only
    let evaluator = resolve_evaluator(&choice, |p| read.admitted.and_then(|admitted| admitted(p)))
        .map_err(|_| {
            tracing::warn!(
                "exec: the namespace's authorization provider is not admitted here; the derived output is retried"
            );
            PublishFailure::Retry(nv_stx_errors::auz::AUZ_EVALUATOR_UNAVAILABLE)
        })?;
    let get = "s3:GetObject".parse::<nv_stx_auth::action::ActionId>();
    let get_version = "s3:GetObjectVersion".parse::<nv_stx_auth::action::ActionId>();
    let (Ok(get), Ok(get_version)) = (get, get_version) else {
        return Err(refused(err::ERR_INTERNAL));
    };
    let mut hop = 0u32;
    for (index, ((bucket, key, _), facts)) in sources.iter().zip(&read.facts.sources).enumerate() {
        // a source version that is gone (or not an object, or a derived one whose row is missing) is no source
        let Some(source_hop) = facts.hop else {
            return Err(owner_denied(index));
        };
        hop = hop.max(source_hop);
        let Some(snapshot) = facts.snapshot.as_ref() else {
            return Err(owner_denied(index));
        };
        // SEAM-14 INV-AUZ-23: a folder ACL layer may apply in a bucket that ever held a folder, and this check runs the
        // product layer only: fail closed rather than decide on half of the decision
        if facts.folders_ever {
            return Err(owner_denied(index));
        }
        let Ok(object) = ObjectKey::from_wire_bytes(key) else {
            return Err(owner_denied(index));
        };
        let decision = evaluator
            .evaluate(
                &AuthzRequest {
                    scope: *scope,
                    principal: owner,
                    action: if facts.current {
                        get.clone()
                    } else {
                        get_version.clone()
                    },
                    target: AuthzTarget::Object(*bucket, object),
                },
                snapshot,
            )
            .map_err(|_| {
                tracing::warn!(
                    source = index,
                    "exec: the evaluator gave no decision on a lineage source; the derived output is retried"
                );
                PublishFailure::Retry(nv_stx_errors::auz::AUZ_EVALUATOR_UNAVAILABLE)
            })?;
        // SEAM-14 INV-AUZ-22: any effect but Allow refuses the whole output
        if !matches!(decision.effect, DecisionEffect::Allow) {
            return Err(owner_denied(index));
        }
    }
    Ok(hop)
}

/// (S3.5 key-on item 7; XO ruling of 14 November 2026) The guard set the owner-read decision was made on, for the
/// publication transaction to re-check (SEAM-03 `Guard::PolicyGuards`), with its SEAM-14 §3.12 digest: the pairs of
/// every source's snapshot ([`owner_may_read`] allowed on exactly these) of the kinds that have a stored record CP-019's
/// commit re-reads locked: `NsPolicy` (stripe 0), each source's `BucketPolicy` and the owner's `PrincipalMirror`. The
/// `TenantMirror` pair is not carried: it has no stored record (a bed stand-in, SEAM-03 OD-MD-29 item (3)), so nothing
/// in the store can move it between the read and the commit; it must be carried once the tenant mirror is a stored
/// (signed-catalog) row. Any other kind (`Folder`, `Credential`, the administrative kinds) is refused, never dropped
/// (key-on L1, nv-stx5's #2342 owner read): today none reaches here ([`owner_may_read`] refuses a bucket that ever held
/// a folder; the owner read binds no credential), and CP-019's commit refuses such a set whole.
///
/// # Errors
/// `EXT_LINEAGE_DENIED` for a source with no snapshot (never reached after [`owner_may_read`]); `ERR_FEATURE_DISABLED`
/// for a pair of a kind the commit does not re-check; `ERR_INTERNAL` for two snapshots naming one key at two
/// generations (they come from one snapshot) or a set the type refuses.
pub(crate) fn owner_guards(
    facts: &OwnerReadFacts,
) -> Result<(PolicyGuardSet, [u8; 16]), PublishFailure> {
    let mut pairs: Vec<(PolicyGuardKey, core::num::NonZeroU64)> = Vec::new();
    for source in &facts.sources {
        let Some(snapshot) = source.snapshot.as_ref() else {
            return Err(refused(ext::EXT_LINEAGE_DENIED));
        };
        for (k, g) in snapshot.guards.pairs() {
            match k {
                PolicyGuardKey::NsPolicy { .. }
                | PolicyGuardKey::BucketPolicy { .. }
                | PolicyGuardKey::PrincipalMirror { .. } => {}
                // SEAM-03 OD-MD-29: item (3), a stand-in with no stored record; nothing in the store moves it
                PolicyGuardKey::TenantMirror => continue,
                // key-on L1: a kind the commit does not re-check is refused here, never silently dropped
                PolicyGuardKey::Folder { .. }
                | PolicyGuardKey::Credential { .. }
                | PolicyGuardKey::SystemMirror
                | PolicyGuardKey::Principal { .. }
                | PolicyGuardKey::Tenant { .. }
                | PolicyGuardKey::System => {
                    tracing::warn!(
                        kind = k.code(),
                        "exec: the owner read's guards hold a kind the publication cannot re-check; refused"
                    );
                    return Err(refused(err::ERR_FEATURE_DISABLED));
                }
            }
            match pairs.iter().find(|(seen, _)| seen == k) {
                Some((_, seen)) if *seen == g => {}
                Some(_) => {
                    tracing::error!(
                        "exec: the owner read's snapshots name one guard at two generations; refused"
                    );
                    return Err(refused(err::ERR_INTERNAL));
                }
                None => pairs.push((k.clone(), g)),
            }
        }
    }
    let set = PolicyGuardSet::new(pairs).map_err(|_| refused(err::ERR_INTERNAL))?;
    let digest = nv_stx_auth::capability::guard_digest(&set);
    Ok((set, digest))
}

/// (S3.5 slice 3b-ii; SEAM-16 §3.17) The lineage record of an output published in `output_ns`, or `None` when `on` is
/// `None` (`[dev_gate] lineage` off: nothing is minted or checked). `owned` are the buckets this publication read as
/// `output_ns`'s own; `source_ns` is the source context's namespace; `owner` is CP-019's read of the sources for the
/// binding's owner (S3.5 slice 4), which a record needs.
///
/// # Errors
/// Before anything is written: [`lineage_bounds`]' refusals, checked first (so over the evaluation cap no evaluator
/// runs); `EXT_LINEAGE_DENIED` with no owner read, or for any source the owner may not read ([`owner_may_read`]);
/// `EXT_FANOUT_EXCEEDED` for a hop count over [`MAX_HOP_COUNT`]. `ERR_INTERNAL` for a record the codec would refuse; a
/// mint or transient evaluator failure's code, retried.
#[allow(
    clippy::too_many_arguments,
    reason = "each is one fact the record is decided on"
)]
pub(crate) fn lineage_of(
    on: Option<&LineageBinding>,
    output_ns: &NamespaceScope,
    owned: &[BucketId],
    source_ns: &NamespaceScope,
    sources: &[LineageSourceRef<'_>],
    owner: Option<OwnerRead<'_>>,
    release_digest: [u8; 32],
    entropy: &mut impl IdEntropy,
) -> Result<Option<DerivedArtifact>, PublishFailure> {
    let Some(b) = on else {
        return Ok(None);
    };
    lineage_bounds(output_ns, owned, source_ns, sources)?;
    // XO pre-key item 5: no lineage record without its owner's read of every source
    let Some(read) = owner else {
        tracing::warn!(
            code = "EXT_LINEAGE_DENIED",
            "exec: a derived output's lineage has no owner read; refused"
        );
        return Err(refused(ext::EXT_LINEAGE_DENIED));
    };
    let source_hop = owner_may_read(b.owner, output_ns, sources, read)?;
    // SEAM-16 INV-EXT-35: the hop bound (§3.18.5 [PROPOSED] default 4): an output one hop past its deepest source
    let hop_count = source_hop.saturating_add(1);
    if hop_count > MAX_HOP_COUNT {
        tracing::warn!(
            hop = hop_count,
            cap = MAX_HOP_COUNT,
            code = "EXT_FANOUT_EXCEEDED",
            "exec: a derived output's hop count is over its bound; refused, nothing published"
        );
        return Err(refused(ext::EXT_FANOUT_EXCEEDED));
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
        hop_count,
        policy: DependencyPolicy::Dependent.code(),
    };
    nv_stx_metadata::records::publication::Body::check(&row).map_err(|_| {
        tracing::error!("exec: a derived output's lineage record is malformed; refused");
        refused(err::ERR_INTERNAL)
    })?;
    Ok(Some(row))
}

/// (S4.7) Trusted time as an interval: the true time lies in `lower_ms..=upper_ms` (SEAM-06 `QualifiedNow`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TimeWindow {
    pub(crate) lower_ms: u64,
    pub(crate) upper_ms: u64,
}

/// (S4.7) Where a folder decision reads trusted time; `None` while it is not qualified.
pub(crate) type FolderClock = Arc<dyn Fn() -> Option<TimeWindow> + Send + Sync>;

/// (S4.7) The window of a SEAM-06 `QualifiedNow`; a pre-epoch bound is 0 (no mapping is ever valid at it), as the lb's.
pub(crate) fn window_of(q: &nv_stx_locks::time::QualifiedNow) -> TimeWindow {
    TimeWindow {
        lower_ms: u64::try_from(q.lower().as_millis()).unwrap_or(0),
        upper_ms: u64::try_from(q.upper().as_millis()).unwrap_or(0),
    }
}

/// (S4.7, SEAM-14 §3.14) The depth of object `key` below the folder whose prefix is its first `prefix_len` bytes: the
/// separators after the prefix, excluding one at the key's very end. nv-stx-lb's rule (`pipeline::authz::depth_below`),
/// which a PUT of the same key is decided at.
pub(super) fn depth_below(key: &[u8], prefix_len: usize) -> u32 {
    let below = key.get(prefix_len..).unwrap_or_default();
    let below = below.strip_suffix(b"/").unwrap_or(below);
    u32::try_from(below.iter().filter(|b| **b == b'/').count()).unwrap_or(u32::MAX)
}

/// (S4.7) A folder decision's refusal: the job dead-letters (SEAM-14 §3.16; the destination grant's own code, so every
/// authority refusal of a derived output reads alike).
fn folder_denied(why: &'static str) -> PublishFailure {
    // SEAM-18 INV-TEL-10: the reason only; never a key, prefix, SID, principal or descriptor byte
    tracing::warn!(
        reason = why,
        "exec: a derived output is refused: its invoking principal may not create it in its folder (EXT_CAPABILITY_DENIED)"
    );
    refused(ext::EXT_CAPABILITY_DENIED)
}

/// (S4.7, SEAM-14 §3.16) The folder layer of creating derived output `key`, over what [`read_job_facts`] read: `Ok(false)`
/// in a bucket that never had a folder (nothing decided, as before S4.7); `Ok(true)` when the bucket has folders and
/// the layer allows (no candidate folder is `Present`, or CP-018's `AddFile` grants `FILE_ADD_FILE` on the key's parent
/// container to the invoking principal's mapping, valid throughout the trusted-time window). Trusted time is read only
/// when a folder applies.
///
/// [`read_job_facts`]: nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::read_job_facts
///
/// # Errors
/// `EXT_CAPABILITY_DENIED` (refused for good) for a key with more candidate folders than one read names, a Windows deny
/// or refusal (no mapping or no invoker included), or a build without CP-018; `AUZ_TIME_UNTRUSTED` (retried) while
/// time is not qualified.
fn folder_decision(
    folders: &JobFolders,
    key: &[u8],
    product: DecisionEffect,
    time: &(dyn Fn() -> Option<TimeWindow> + Sync),
) -> Result<bool, PublishFailure> {
    // SEAM-14 INV-AUZ-23: the product layer applies in every bucket; the folder layer never stands in for it
    if product != DecisionEffect::Allow {
        return Err(product_denied("product_put_denied"));
    }
    if !folders.bucket_has_folders {
        return Ok(false);
    }
    // per SEAM-14 §3.14: in a bucket with folders the decision never rests on a partial ancestor set
    if folders.too_long {
        return Err(folder_denied("chain_too_long"));
    }
    let Some((prefix_len, canonical)) = folders.nearest.as_ref() else {
        // no explicit ancestor folder: the layer does not apply (the gate still pins the policy generation read)
        return Ok(true);
    };
    let Some(t) = time() else {
        tracing::warn!(
            "exec: a derived output under a folder with no qualified time; retried (AUZ_TIME_UNTRUSTED)"
        );
        return Err(PublishFailure::Retry(
            nv_stx_errors::auz::AUZ_TIME_UNTRUSTED,
        ));
    };
    add_file_allowed(
        product,
        canonical,
        depth_below(key, *prefix_len),
        folders.caller_mapping.as_ref(),
        t,
    )
    .map(|()| true)
}

/// CP-018's `windows_decide` of `AddFile` composed with `product`, the invoking principal's product decision of
/// `s3:PutObject` on the key (SEAM-14 §3.16; the derived output's other layers are decided apart: the grant in the
/// publication, the namespace and bucket at the mint), exactly as nv-stx-lb composes a PUT's.
#[cfg(feature = "provider-cp-018")]
fn add_file_allowed(
    product: DecisionEffect,
    canonical: &[u8],
    depth: u32,
    caller: Option<&nv_stx_metadata::lb_adapter::CallerSidMapping>,
    t: TimeWindow,
) -> Result<(), PublishFailure> {
    use nv_stx_cp_018_authz::compose::Composed;
    use nv_stx_cp_018_authz::sid_token::{MappedSid, SidRow};
    use nv_stx_cp_018_authz::windows_get::{
        NearestFolder, ObjectOwner, TrustedWindow, WindowsRequest, windows_decide,
    };
    use nv_stx_metadata::lb_adapter::SidRowState;
    let mapped = caller.map(|c| MappedSid {
        sid: &c.sid,
        sid_row: match c.sid_row {
            SidRowState::Active => SidRow::Active,
            SidRowState::Retired => SidRow::Retired,
            SidRowState::OtherSubject => SidRow::OtherSubject,
            SidRowState::Absent => SidRow::Absent,
        },
        valid_from_ms: c.valid_from_ms,
        valid_until_ms: c.valid_until_ms,
    });
    // SEAM-14 INV-AUZ-23: (§3.10 L1501) a new key is created in its parent container; it has no owner yet
    let (composed, refusal) = windows_decide(
        product,
        Some(NearestFolder { canonical, depth }),
        mapped.as_ref(),
        ObjectOwner::Unknown,
        TrustedWindow {
            lower_ms: t.lower_ms,
            upper_ms: t.upper_ms,
        },
        WindowsRequest::AddFile,
    );
    match composed {
        Composed::Allowed => Ok(()),
        Composed::ProductDenied(_) => Err(product_denied("product_put_denied")),
        Composed::WindowsDenied { .. } => Err(folder_denied(match refusal {
            None => "file_add_file_not_granted",
            Some(nv_stx_cp_018_authz::windows_get::WindowsRefused::Token(_)) => "no_mapping",
            Some(_) => "layer_refused",
        })),
    }
}

/// Without CP-018 linked no descriptor can be checked: a derived output under a folder fails closed.
#[cfg(not(feature = "provider-cp-018"))]
fn add_file_allowed(
    _product: DecisionEffect,
    _canonical: &[u8],
    _depth: u32,
    _caller: Option<&nv_stx_metadata::lb_adapter::CallerSidMapping>,
    _t: TimeWindow,
) -> Result<(), PublishFailure> {
    Err(folder_denied("no_windows_layer_linked"))
}

/// (S4.7) The publication gate every derived output carries (SEAM-05 `PublishGate`), so its product and folder
/// decisions are never left undecided between the fresh read and the commit. Each publication attempt checks it on its
/// own reads at its start timestamp (the fenced BucketRecord and NsPolicy stripe 0, one batch); a refusal is retryable
/// (`IO_PUBLISH_CONFLICT`), and the job decides again on a fresh read. A policy or folder change committed after an
/// attempt began waits for that attempt in CP-019's writer drain before it is acknowledged.
///
/// Both variants pin the generations the product decision bound (SEAM-14 §3.16), the pair the PUT's in-transaction
/// re-run pins (`put.rs` `RerunGate`): NsPolicy stripe 0 (every folder create, put or delete and every namespace policy
/// change advances all the namespace's stripes) and the bucket's `bucket_policy_generation` (its `BucketPolicy(b)` guard).
#[derive(Debug, PartialEq, Eq)]
pub(super) enum FolderDecisionGate {
    /// A bucket with folders, decided on the folder read as well.
    Decided { policy: u64, bucket_policy: u64 },
    /// A bucket whose fresh read said it never had a folder (no folder decided): the attempt's own BucketRecord must
    /// still say so. A first folder created since opens the gate (`folders_ever`), and the output is then decided with
    /// the folder read.
    NoFolders { policy: u64, bucket_policy: u64 },
}

/// The gate's retryable refusal.
fn gate_conflict(why: &'static str) -> NvStxError {
    // SEAM-18 INV-TEL-10: the reason only
    tracing::warn!(
        reason = why,
        "exec: a derived output's decision is stale at its commit; retried (IO_PUBLISH_CONFLICT)"
    );
    NvStxError::builder(nv_stx_errors::io::IO_PUBLISH_CONFLICT).build()
}

impl PublishGate for FolderDecisionGate {
    fn admit(&self, facts: &GateFacts<'_>) -> Result<(), NvStxError> {
        let (policy, bucket_policy, decided_folders) = match self {
            Self::Decided {
                policy,
                bucket_policy,
            } => (*policy, *bucket_policy, true),
            Self::NoFolders {
                policy,
                bucket_policy,
            } => (*policy, *bucket_policy, false),
        };
        // per SEAM-14 §3.16: the product (and folder) decision's NsPolicy stripe 0; an absent stripe is no match
        if facts.policy_stripe0.map(|s| s.policy_generation) != Some(policy) {
            return Err(gate_conflict("policy_generation"));
        }
        // an absent bucket is answered by the publication's own bucket check after the gate
        if let Some(b) = facts.bucket {
            // per SEAM-14 §3.16: the product decision's BucketPolicy(b) generation
            if b.bucket_policy_generation != bucket_policy {
                return Err(gate_conflict("bucket_policy_generation"));
            }
            if !decided_folders && b.folders_ever {
                return Err(gate_conflict("first_folder"));
            }
        }
        Ok(())
    }
}

/// (SEAM-14 §3.16) The product layer of creating a derived output: its invoking principal's `s3:PutObject` on the key,
/// as [`read_job_facts`] decided it. The generations it bound, or the output's refusal for good.
///
/// [`read_job_facts`]: nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::read_job_facts
///
/// # Errors
/// `EXT_CAPABILITY_DENIED` for anything but an allow (no invoker, no Active membership, no admitted evaluator, a deny).
fn product_decision(product: &JobProduct) -> Result<(u64, u64), PublishFailure> {
    match product {
        JobProduct::Allowed {
            policy_generation,
            bucket_policy_generation,
        } => Ok((*policy_generation, *bucket_policy_generation)),
        JobProduct::Denied(why) => Err(product_denied(why)),
        JobProduct::NotAsked => Err(product_denied("product_not_decided")),
    }
}

/// The product decision as the effect CP-018's composition takes: an allow only for [`JobProduct::Allowed`].
fn product_effect(product: &JobProduct) -> DecisionEffect {
    match product {
        JobProduct::Allowed { .. } => DecisionEffect::Allow,
        JobProduct::Denied(_) | JobProduct::NotAsked => {
            DecisionEffect::Deny(nv_stx_auth::decision::DenyReason::ActionNotPermitted)
        }
    }
}

/// A product-layer refusal: the job dead-letters, as for every authority refusal of a derived output.
fn product_denied(why: &'static str) -> PublishFailure {
    // SEAM-18 INV-TEL-10: the reason only; never a key, principal or ID
    tracing::warn!(
        reason = why,
        "exec: a derived output is refused: its invoking principal may not put it (EXT_CAPABILITY_DENIED)"
    );
    refused(ext::EXT_CAPABILITY_DENIED)
}

/// The publication's fresh read and its invoking principal's rights to create the output (S4.7, SEAM-14 §3.16): the
/// product decision in every bucket and, in a bucket with folders, the folder decision, all from one snapshot, nothing
/// written. The gate the publication carries: [`FolderDecisionGate::Decided`] in a bucket with folders,
/// [`FolderDecisionGate::NoFolders`] otherwise, each pinned to the product decision's generations. `authz` is the
/// host's admitted authorization providers (`None` admits none: a namespace that selects one is refused).
///
/// # Errors
/// As [`authority_read`], [`product_decision`] and [`folder_decision`]; a failed read is retried
/// (`MD_AUTHORITY_UNAVAILABLE`).
pub(super) async fn fresh_read<S: PolicyStateStore, G: GuardStandIns>(
    reads: &ExecReads<S, G>,
    authz: Option<&AuthzProviders>,
    scope: &NamespaceScope,
    p: &DerivedOutputProposal,
    time: &(dyn Fn() -> Option<TimeWindow> + Sync),
) -> Result<(JobAuthorityRead, FolderDecisionGate), PublishFailure> {
    fresh_read_in(reads, authz, scope, p, p.bucket, time).await
}

/// [`fresh_read`] of the output in `bucket` (CT-AUZ-34: the grant's second bucket of the namespace, or the source's
/// own): that bucket's fresh read, its policy and folders, and the invoking principal's rights to create the output
/// there.
///
/// # Errors
/// As [`fresh_read`].
pub(super) async fn fresh_read_in<S: PolicyStateStore, G: GuardStandIns>(
    reads: &ExecReads<S, G>,
    authz: Option<&AuthzProviders>,
    scope: &NamespaceScope,
    p: &DerivedOutputProposal,
    bucket: BucketId,
    time: &(dyn Fn() -> Option<TimeWindow> + Sync),
) -> Result<(JobAuthorityRead, FolderDecisionGate), PublishFailure> {
    let (facts, folders, product) = reads
        .job_facts(authz, scope, bucket, Some((&p.output.key, p.invoker)))
        .await
        .map_err(|_| PublishFailure::Retry(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE))?;
    let fresh = authority_read(scope, bucket, facts)?;
    // per SEAM-14 §3.16: rights = destination grant ∩ object ACL ∩ the invoker's own product rights; the product layer first,
    // in every bucket, before anything is written
    let (policy, bucket_policy) = product_decision(&product)?;
    if policy != fresh.policy_generation.get() {
        // one snapshot read both: a disagreement is a broken read, never decided
        return Err(PublishFailure::Retry(
            nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE,
        ));
    }
    // per SEAM-14 §3.16: the invoking principal's folder rights, composed with its product decision
    let gate = if folder_decision(&folders, &p.output.key, product_effect(&product), time)? {
        FolderDecisionGate::Decided {
            policy,
            bucket_policy,
        }
    } else {
        FolderDecisionGate::NoFolders {
            policy,
            bucket_policy,
        }
    };
    Ok((fresh, gate))
}

/// A refusal for good with `code`.
fn refused(code: ErrorCode) -> PublishFailure {
    PublishFailure::Refused(code)
}

/// The grant check's clock: the bed's system clock in Unix ms (the grant writer's own clock).
#[cfg(feature = "bed-file-identity")]
pub(crate) fn bed_now_ms() -> u64 {
    crate::acceptor::bed_system_clock().0
}

/// (S3.5 part (c)) A product grant check's clock: the synchronised kernel clock in Unix ms, the clock a product host's
/// `CreateDestinationGrant` stamps with (`StampClock::PRODUCT`, the read `serve` hands `ExecHost::product`). Not
/// synchronised: `u64::MAX`, so a grant with an expiry is refused (fail closed, never the system clock); an unsynchronised
/// clock already refuses the publication retryably before its transaction (no commit stamp).
pub(crate) fn synced_now_ms() -> u64 {
    crate::stamp::StampClock::PRODUCT
        .unix_ms()
        .unwrap_or(CLOCK_UNKNOWN_MS)
}

/// The grant check's clock of a host stamping with `stamp`: the bed's system clock on a bed, the synchronised kernel
/// clock otherwise ([`synced_now_ms`]).
pub(crate) fn grant_clock(stamp: crate::stamp::StampClock) -> fn() -> u64 {
    match stamp {
        #[cfg(feature = "bed-file-identity")]
        crate::stamp::StampClock::Bed => bed_now_ms,
        crate::stamp::StampClock::Synced { .. } => synced_now_ms,
    }
}

/// The derived-output sink: the handles a PUT's publication uses, held for the feed's thread, over the exec reads'
/// stand-ins `G` (the bed's source or a product start's catalog).
pub(crate) struct DerivedSink<G> {
    pub(crate) meta: SharedAuthority,
    pub(crate) reads: Arc<ExecReads<SharedAuthority, G>>,
    pub(crate) data: Arc<OnceLock<DataPath>>,
    pub(crate) service: LocalService,
    pub(crate) keys: KeyProviderHandle,
    pub(crate) limits: EngineLimits,
    pub(crate) sealer: Arc<AuditSealer>,
    pub(crate) index: Option<Arc<IndexFeed>>,
    pub(crate) reclaim: Arc<Reclaimer>,
    /// The host's own pointer, for a job under no binding record (`[dev_gate]`/`[dev_worker] output_grant`, bed builds
    /// only; `None`, a product sink's: such an output is refused). A bound job's pointer is its binding's
    /// ([`DerivedOutputProposal::grant`]), never this. A pointer only: the authority is the record, read in each
    /// publication attempt.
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
    /// (S4.7) SEAM-06 qualified time for a folder bucket's decision: the storage time sampler's `QualifiedNow` bounds,
    /// read only when a folder applies; `None` while time is not qualified (the output is retried).
    pub(crate) time: FolderClock,
    /// (S3.5 slice 4; SEAM-14 §3.16) The authorization providers this host admits (the configured CP-018 release, as
    /// the broker's search admits it): the owner-read check resolves a namespace's selection through them, and the
    /// invoking principal's product decision uses them; `None` admits none, so an output in a namespace that selects a
    /// provider is refused (never decided owner-only).
    pub(crate) authz: Option<AuthzProviders>,
    /// (S4.25 task 2) The node's metering switch: a job's version delete frees the removed bytes from the metered
    /// counter as this host's DELETE does (`DeleteRequest::metered`).
    pub(crate) metered: bool,
    /// (S4.25 task 2; SEAM-06, OD-LK-25) The qualified time a job's version delete judges a retention at:
    /// [`product_retention_time`] (`None`, unqualified) in every product build, so a version with a retention is never
    /// deleted by a job until storage's retention time is decided; tests inject one.
    pub(crate) retention_time:
        fn() -> Option<nv_stx_object_io::pipeline::versioning::QualifiedTime>,
    /// (S3.5 key-on item 7) Test seam: awaited after the owner read and its decision, before the publication
    /// transaction begins (the revoke-between e2e); `None` in every other build and test.
    #[cfg(test)]
    pub(crate) between: Option<BetweenHook>,
}

/// The [`DerivedSink::between`] test seam.
#[cfg(test)]
pub(crate) type BetweenHook = Arc<
    dyn Fn() -> core::pin::Pin<Box<dyn core::future::Future<Output = ()> + Send>> + Send + Sync,
>;

impl<G> core::fmt::Debug for DerivedSink<G> {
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

/// (S4.23 t5 slice 2) The extension a derived output is published as, which keys its job principal and names the
/// release its grant must cover: for a job under a PluginBinding, that binding and its pinned release, as the host's feed
/// read them from the job's own record (`OutputGrant::Binding`), with uid 0; for a job under none, the sink's own `host`.
// Interim job principal (SEAM-14 ruling of 9 Nov; uid 0 for bound jobs, 19 Nov): the slot uid a unit worker runs as is a
// launch detail (its delivery is still checked per launch against that slot, INV-ID-58); (tenant, namespace, release,
// binding) is the identity. A bound principal (binding ≠ 0, uid 0) never equals a bed one (binding 0, uid ≠ 0): the
// bound path refuses an all-zero binding and the host path a uid 0 (nv-stx7's condition 1).
pub(super) fn job_extension(
    host: &ExtensionRef,
    p: &DerivedOutputProposal,
) -> Result<ExtensionRef, PublishFailure> {
    job_extension_of(host, p.grant)
}

/// [`job_extension`] of a job whose grant pointer comes from `grant` (S4.25 task 2: a proposal's, as an output's).
pub(super) fn job_extension_of(
    host: &ExtensionRef,
    grant: OutputGrant,
) -> Result<ExtensionRef, PublishFailure> {
    match grant {
        OutputGrant::Binding {
            binding,
            release_digest,
            ..
        } => {
            if binding == [0u8; 16] {
                tracing::warn!(
                    "exec: a derived output of a job under an all-zero binding ID is refused (EXT_CAPABILITY_DENIED)"
                );
                return Err(refused(ext::EXT_CAPABILITY_DENIED));
            }
            Ok(ExtensionRef {
                release_digest,
                provider_uid: 0,
                binding,
            })
        }
        OutputGrant::Host => {
            if host.provider_uid == 0 {
                tracing::warn!(
                    "exec: a derived output of a job under no binding from a uid 0 extension is refused (EXT_CAPABILITY_DENIED)"
                );
                return Err(refused(ext::EXT_CAPABILITY_DENIED));
            }
            Ok(*host)
        }
    }
}

/// The checks a derived output passes before any read or write: a grant is named (its record is checked in the
/// publication's own transaction, [`StorageJob`]), the bounds the provider side checked, and slice 1's inline bound.
/// (S3.5 part (c)) The pointer is the job's binding's `output.destination_grant` when the job runs under a binding, and
/// `host` (the sink's own) only when it runs under none.
pub(super) fn precheck(
    host: Option<DestinationGrantId>,
    limits: &EngineLimits,
    p: &DerivedOutputProposal,
) -> Result<DestinationGrantId, PublishFailure> {
    let grant = match p.grant {
        // SEAM-16 INV-EXT-14: a bound job publishes only under its binding's own grant; a binding that names no output
        // publishes nothing, and the host's pointer never stands in for it
        OutputGrant::Binding { grant, .. } => grant,
        OutputGrant::Host => host,
    };
    let Some(grant) = grant else {
        tracing::warn!(
            bound = matches!(p.grant, OutputGrant::Binding { .. }),
            "exec: a derived output is refused: no destination grant is named (EXT_CAPABILITY_DENIED)"
        );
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

/// (S3.9 P5) The `x-amz-meta-` name of a derived output's source `versionId` (SEAM-02 OD-DM-02 text).
pub(crate) const SOURCE_VERSION_ID: &[u8] = b"nvstx-source-version-id";
/// (S3.9 P5) The `x-amz-meta-` name of a derived output's source version kind (`null` or `versioned`).
pub(crate) const SOURCE_VERSION_KIND: &[u8] = b"nvstx-source-version-kind";

/// (S3.9 P5, nv-stx6's SEAM-16 ruling (c)) A derived output's metadata: its `Content-Type`, and its lineage metadata,
/// the source version's public `versionId` and kind as the host read them with the delivery (never the worker's word).
///
/// # Errors
/// `IO_NOT_FOUND` when the delivery names no source version (its row was absent when the event was read: deleted before
/// the job): nothing is published, and no other version stands in for it.
pub(super) fn output_metadata(p: &DerivedOutputProposal) -> Result<PutMetadata, PublishFailure> {
    use nv_stx_types::version::PublicVersionId;
    // SEAM-16 INV-EXT-15: the source version is the delivery's, filled by the host; none is never guessed
    let Some(source) = p.source_version else {
        tracing::warn!(
            "exec: a derived output is refused: its source version was deleted before the job (IO_NOT_FOUND)"
        );
        return Err(refused(nv_stx_errors::io::IO_NOT_FOUND));
    };
    let kind: &[u8] = match source {
        PublicVersionId::Null => b"null",
        PublicVersionId::Versioned(_) => b"versioned",
    };
    Ok(PutMetadata {
        content_type: p.output.content_type.clone(),
        // SEAM-16 INV-EXT-15: (nv-stx6's P5 condition (a)) INFORMATIONAL ONLY: a client can PUT the same names and a
        // worker sees them in describe()'s user_metadata, so no product or SDK path reads them as lineage; the
        // DerivedArtifact 0x17 record is the lineage authority. The host writes both, from the delivery's version row;
        // the worker's `DerivedOutput` carries no user metadata at all (condition (b))
        // the names in strictly ascending order (`-id` < `-kind`), as `PutMetadata` requires
        user_metadata: vec![
            (SOURCE_VERSION_ID.to_vec(), source.to_string().into_bytes()),
            (SOURCE_VERSION_KIND.to_vec(), kind.to_vec()),
        ],
        tags: Vec::new(),
    })
}

/// (S3.9 P5) The version-lifecycle provider a derived output publishes under: the node's installed one, as a client
/// PUT's, so the publication follows the target bucket's own versioning as its transaction reads it (with none
/// installed a versioned bucket still fails closed, 501).
pub(crate) fn output_versioning()
-> Option<&'static dyn nv_stx_object_io::pipeline::versioning::VersionPolicy> {
    super::versioning::object_policy()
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
    let deadline = Deadline::after(Instant::now(), PUBLISH_DEADLINE);
    admit_job_until(service, source, ext, keys, fresh, request_id, deadline)
}

/// [`admit_job`], with the context ending at `deadline` (S4.24 slice 2: a catalog page's, the snapshot's own end).
fn admit_job_until(
    service: &LocalService,
    source: &RequestContext,
    ext: &ExtensionRef,
    keys: &KeyProviderHandle,
    fresh: JobAuthorityRead,
    request_id: nv_stx_types::id::RequestId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, PublishFailure> {
    let scope = *source.scope();
    let principal = job_principal(&scope, ext).ok_or(refused(err::ERR_INTERNAL))?;
    let ctx = mint_job_context(
        service,
        source,
        ExtensionJobPrincipal { principal },
        fresh,
        request_id,
        deadline,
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

/// (S3.9 slice 3) The context a job reads its source version under, minted as [`admit_job`] mints a publication's: the
/// kernel's job context from `source`'s tenant, namespace and epoch only and a fresh read of the event's `bucket`
/// (refused unless that bucket is `source`'s namespace's own and Active), under the extension's own principal, then
/// the key admit. Never `source` itself, which may name another bucket of the namespace. Nothing is written.
///
/// # Errors
/// As [`admit_job`]; a failed fresh read is retried (`MD_AUTHORITY_UNAVAILABLE`).
pub(crate) async fn job_read_context<S: PolicyStateStore, G: GuardStandIns>(
    reads: &ExecReads<S, G>,
    service: &LocalService,
    ext: &ExtensionRef,
    keys: &KeyProviderHandle,
    source: &RequestContext,
    bucket: BucketId,
) -> Result<Arc<RequestContext>, PublishFailure> {
    let deadline = Deadline::after(Instant::now(), PUBLISH_DEADLINE);
    job_read_context_until(reads, service, ext, keys, source, bucket, deadline).await
}

/// (S4.24 slice 2) [`job_read_context`], with the context ending at `deadline` rather than after the publication bound:
/// a catalog page's context ends with its snapshot, so the snapshot's first timestamp is held (SEAM-03 `ReadTs`, the
/// earlier of the scope's deadline and `MAX_SNAPSHOT_HOLD`) exactly as long as the worker was told.
///
/// # Errors
/// As [`job_read_context`].
pub(crate) async fn job_read_context_until<S: PolicyStateStore, G: GuardStandIns>(
    reads: &ExecReads<S, G>,
    service: &LocalService,
    ext: &ExtensionRef,
    keys: &KeyProviderHandle,
    source: &RequestContext,
    bucket: BucketId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, PublishFailure> {
    let scope = *source.scope();
    // no output and no invoker: the facts only (no product or folder decision is asked for a read)
    let (facts, _, _) = reads
        .job_facts(None, &scope, bucket, None)
        .await
        .map_err(|_| PublishFailure::Retry(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE))?;
    let fresh = authority_read(&scope, bucket, facts)?;
    let mint = |e: DomainError| PublishFailure::Retry(NvStxError::from(e).code());
    let request_id = ids::mint::<Storage, RequestKind>(&mut OsEntropy::new()).map_err(mint)?;
    admit_job_until(service, source, ext, keys, fresh, request_id, deadline)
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
        Some(JobSeen::Denied(_) | JobSeen::NotThisBinding | JobSeen::GranteeInactive) => {
            Err(refused(ext::EXT_CAPABILITY_DENIED))
        }
        // CT-AUZ-34: an unevaluable recheck defers, the delivery stays undelivered
        Some(JobSeen::Unevaluable) => Err(PublishFailure::Retry(err::ERR_DEPENDENCY_UNAVAILABLE)),
        None => {
            let code = e.code();
            // an undecided or retryable outcome is retried: the job row carries the output if the commit happened. (S3.5
            // key-on item 7) A policy guard that moved since the owner read (`AUZ_POLICY_CHANGED`, retry `refresh`)
            // refused the commit with nothing written: the redelivery reads the owner's rights again and decides anew
            let retry = matches!(e.retry(), nv_stx_errors::RetryClass::Backoff)
                || code == nv_stx_errors::io::IO_COMMIT_AMBIGUOUS
                || code == nv_stx_errors::auz::AUZ_POLICY_CHANGED;
            Err(if retry {
                PublishFailure::Retry(code)
            } else {
                refused(code)
            })
        }
    }
}

/// (CT-AUZ-34) `grant`'s DestinationGrant `0x44` record, read once unlocked under the source context's own namespace
/// scope (`None` when absent, or another tenant's or namespace's, which the scoped read conceals). A pointer read only:
/// it names the bucket the output goes to, and the publication transaction re-reads the row locked and decides on it.
async fn read_grant<M: nv_stx_metadata::authority::MetadataAuthority>(
    md: &M,
    source: &RequestContext,
    grant: DestinationGrantId,
) -> Result<Option<DestinationGrant>, NvStxError> {
    use nv_stx_metadata::authority::{GuardedTxn as _, MetadataScope, ScopePurpose, TxnMode};
    let scope = MetadataScope::from_verified(source, ScopePurpose::ObjectIo)?;
    // SEAM-03 INV-MD-02: one read-only transaction, no lock, no mutation budget, rolled back
    let options = nv_stx_metadata::authority::TxnOptions {
        mode: TxnMode::Optimistic,
        max_mutations: 0,
        max_write_bytes: 0,
        deadline: scope.deadline(),
    };
    let mut t = md.begin(&scope, options).await?;
    let got = t
        .get::<DestinationGrant>(&DestinationGrantKey { grant })
        .await;
    let _ = t.rollback().await;
    Ok(got?.map(|v| v.record))
}

impl<G: GuardStandIns + Send + Sync + 'static> DerivedSink<G> {
    /// (CT-AUZ-34, operator Q11; SEAM-16 owner nv-stx6's ruling) The bucket `p`'s output under `grant` goes to and, for
    /// a second bucket of the namespace, the binding its grant must name (`None`: the source's own bucket, published
    /// exactly as before). The grant's record is read once ([`read_grant`]): absent leaves the source's bucket, where
    /// the publication's locked read refuses it as before; the source's own bucket's grant keeps it; another bucket's
    /// grant names that bucket only through [`output_bucket`] (bound to the job's binding).
    ///
    /// # Errors
    /// `EXT_CAPABILITY_DENIED` (refused for good, nothing written) for another bucket's grant not bound to the job's
    /// binding, or under no binding record; a read that fails defers (`ERR_DEPENDENCY_UNAVAILABLE`), never publishes.
    async fn destination(
        &self,
        source: &RequestContext,
        p: &DerivedOutputProposal,
        grant: DestinationGrantId,
    ) -> Result<(BucketId, Option<SecondBucket>), PublishFailure> {
        let row = read_grant(self.meta.authority(), source, grant)
            .await
            .map_err(|e| {
                tracing::warn!(
                    code = %e.code(),
                    "exec: a derived output's grant could not be read; deferred (ERR_DEPENDENCY_UNAVAILABLE)"
                );
                PublishFailure::Retry(err::ERR_DEPENDENCY_UNAVAILABLE)
            })?;
        let Some(row) = row else {
            return Ok((p.bucket, None));
        };
        if row.bucket.as_slice() == p.bucket.as_bytes() {
            return Ok((p.bucket, None));
        }
        let binding = match p.grant {
            OutputGrant::Binding { binding, .. } => Some(binding),
            OutputGrant::Host => None,
        };
        // SEAM-14 INV-AUZ-36: another bucket of the namespace only under that bucket's grant bound to this binding
        match (
            output_bucket(&row, p.bucket, binding),
            binding,
            row.grantee_id(),
        ) {
            (Some(dest), Some(binding), Some(grantee)) => Ok((
                dest,
                Some(SecondBucket {
                    binding,
                    source: p.bucket,
                    grantee,
                }),
            )),
            _ => {
                tracing::warn!(
                    bound = binding.is_some(),
                    "exec: a derived output is refused: its grant is another bucket's and not bound to the job's binding \
                     (EXT_CAPABILITY_DENIED)"
                );
                Err(refused(ext::EXT_CAPABILITY_DENIED))
            }
        }
    }

    /// (S3.5 slice 4) CP-019's one-snapshot read of `sources` in `scope` for `owner`. A source that names no object key
    /// or version, or stored state that fails its checks, refuses `EXT_LINEAGE_DENIED`; an outage is retried. Nothing
    /// is written either way.
    async fn owner_read(
        &self,
        scope: &NamespaceScope,
        owner: PrincipalId,
        sources: &[LineageSourceRef<'_>],
    ) -> Result<OwnerReadFacts, PublishFailure> {
        let mut asked = Vec::with_capacity(sources.len());
        for (bucket, key, generation) in sources {
            let (Ok(key), Ok(generation)) = (
                ObjectKey::from_wire_bytes(key),
                InternalGenerationId::from_bytes(*generation),
            ) else {
                return Err(refused(ext::EXT_LINEAGE_DENIED));
            };
            asked.push(OwnerSource {
                bucket: *bucket,
                key,
                generation,
            });
        }
        self.reads
            .owner_sources(scope, &owner, &asked)
            .await
            .map_err(|code| {
                if code == nv_stx_errors::md::MD_VALUE_MALFORMED
                    || code == nv_stx_errors::md::MD_OWNERSHIP_MISMATCH
                {
                    refused(ext::EXT_LINEAGE_DENIED)
                } else {
                    PublishFailure::Retry(code)
                }
            })
    }

    async fn publish(
        &self,
        source: &RequestContext,
        p: &DerivedOutputProposal,
    ) -> Result<PublishedVersion, PublishFailure> {
        let scope = *source.scope();
        let grant = precheck(self.grant, &self.limits, p)?;
        // (S3.9 P5) the output's metadata names its exact source version; a source deleted before the job publishes
        // nothing, before any read or write
        let metadata = output_metadata(p)?;
        // S4.23 t5 slice 2: the job's own extension (its binding's, or the sink's for a job under none)
        let ext = job_extension(&self.ext, p)?;
        // (CT-AUZ-34) the bucket the output goes to: the source's own, or a second bucket of the namespace whose grant
        // names this binding; every gate below (rights, folders, quota, writer lock, retention, versioning) is that
        // bucket's
        let (dest, second_bucket) = self.destination(source, p, grant).await?;
        // (S4.7, SEAM-14 §3.16) the invoking principal's product decision and, in a bucket with folders, its
        // FILE_ADD_FILE decision, in the same snapshot
        let (fresh, folder_gate) = fresh_read_in(
            &*self.reads,
            self.authz.as_ref(),
            &scope,
            p,
            dest,
            &*self.time,
        )
        .await?;
        let mut entropy = OsEntropy::new();
        let mint = |e: DomainError| PublishFailure::Retry(NvStxError::from(e).code());
        let request_id = ids::mint::<Storage, RequestKind>(&mut entropy).map_err(mint)?;
        let ctx = admit_job(&self.service, source, &ext, &self.keys, fresh, request_id)?;
        // SEAM-21 INV-ADM-02: the output takes a PUT's bucket-limits decision before anything is written; E8 counts
        // it against the destination bucket and refuses it over the limit (`ADM_QUOTA_EXCEEDED`, dead-lettered), and a
        // limits read that fails fails closed (XO ruling, 11 November 2026)
        let quota = quota_decision(
            nv_stx_object_io::pipeline::quota::derived(self.meta.authority(), &ctx, dest).await,
        )?;
        // S3.5 slice 3b-ii: the lineage record (only with `[dev_gate] lineage`), decided before any write: the source is
        // the committed version the job was enqueued for, and the one bucket read as this namespace's own is the
        // output's, which the kernel minted into the job context
        let mut owned: Vec<BucketId> = ctx.bucket().map(|b| b.bucket).into_iter().collect();
        // SEAM-16 INV-EXT-28: (CT-AUZ-34) an output in a second bucket names its source in the source's bucket, which is
        // read fresh here as this namespace's own Active bucket before it may be named (lineage on only)
        if second_bucket.is_some() && self.lineage.is_some() {
            let (facts, _, _) = self
                .reads
                .job_facts(None, &scope, p.bucket, None)
                .await
                .map_err(|_| PublishFailure::Retry(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE))?;
            authority_read(&scope, p.bucket, facts)?;
            owned.push(p.bucket);
        }
        let sources = [(p.bucket, p.source_key.as_slice(), p.source_generation)];
        // S3.5 slice 4 (XO pre-key item 5): with the key on, the bounds first (nothing read over them), then CP-019's one
        // snapshot of the sources for the binding's owner, decided in `lineage_of` before any write
        let owner_facts = match self.lineage.as_ref() {
            None => None,
            Some(b) => {
                lineage_bounds(ctx.scope(), &owned, source.scope(), &sources)?;
                Some(self.owner_read(ctx.scope(), b.owner, &sources).await?)
            }
        };
        let lineage = lineage_of(
            self.lineage.as_ref(),
            ctx.scope(),
            &owned,
            source.scope(),
            &sources,
            owner_facts.as_ref().map(|facts| OwnerRead {
                facts,
                admitted: self.authz.as_ref(),
            }),
            ext.release_digest,
            &mut entropy,
        )?;
        // S3.5 key-on item 7 (XO ruling of 14 November 2026): with a lineage record (the key on), the guard set the owner
        // read was decided on goes into the publication transaction, so a revoke between that read and the commit
        // refuses it; with the key off, none (the publication is exactly the one before)
        let guards = match (&lineage, owner_facts.as_ref()) {
            (Some(_), Some(facts)) => Some(owner_guards(facts)?),
            _ => None,
        };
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
            // (CT-AUZ-34) the source's own bucket, or the grant's second bucket of the namespace
            bucket: dest,
            key,
            len,
            // nv-stx6's review (slice 1): a derived output is written only where no current version exists, so a broken
            // provider can never replace a client's object under the prefix (on an unversioned bucket, a lost object).
            // A re-derivation onto an existing output key is refused (`IO_PRECONDITION_FAILED`, dead-lettered); the job's
            // own replay is decided before this condition, on the job row, so a redelivered output is still answered as
            // published, unless the invoker's fresh product or folder decision refuses it first (MINOR-LOG, #2640 M1)
            conditional: PutCondition::IfNoneMatchAny,
            generation,
            metadata,
            expected_head: None,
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
            dest,
            grant,
            ext.release_digest,
            self.now_ms,
            lineage,
        )
        .with_guards(guards)
        .with_second_bucket(second_bucket)
        // S3.9 (CT-EXT-38): the job's binding lives in the source event's bucket
        .with_binding_bucket(p.bucket);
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
        // SEAM-05 INV-IO-45: (S6.21 gap 3e fence audit, HIGH) a derived output is a key writer: fenced as a client PUT on
        // the normal path is, before its commit time, and held until its publication ended, so it never publishes over
        // (or ahead of) an answered, unpublished one-sync PUT of its key (a conditional one included), and no PUT of the
        // key is answered early meanwhile. A fence that does not clear within the bound is retried
        let _fence = super::bench_ack::fence_key_writer(
            self.bench.as_ref(),
            p.bucket,
            put.key.as_bytes(),
            ctx.deadline(),
        )
        .map_err(|e| PublishFailure::Retry(e.code()))?;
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
            lease_guard: None,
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
            key_refs: &[],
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
            // (S4.7, SEAM-14 §3.16) every attempt rechecks the product decision's stripe 0 and bucket policy generations
            // and, in a bucket without folders, that it still has none (its own BucketRecord and stripe 0, one batch)
            gate: Some(&folder_gate),
            job: Some(&job),
            backup: None,
            // SEAM-16 INV-EXT-34: (S3.9 P5, nv-stx6's ruling) the output publishes per the TARGET bucket's own
            // versioning, read in this publication's transaction under the node's provider as a client PUT is: a
            // new version (a new versionId when Enabled) at its own per-source-version key, never None for a versioned
            // bucket; `IfNoneMatchAny` and the job row keep a second version of that key from ever being written
            versioning: output_versioning(),
            // S4.6 slice 3: a derived output presents no writer-lock token, so it publishes under NoWriterLock and a
            // client's held lock on the destination key refuses it
            writer: None,
            ec: None,
            copies: None,
            // S6.25 item 1(b): the metering of a derived output is not wired (the metered transitions are the PUT's
            // only, as `metering_at_start` says), so it writes no metering.evidence event, as before the switch
            metering_event_id: None,
            release: None,
            held_marker: false,
            coverage: None,
            dedup: None,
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
        // the test seam between the owner read and the publication transaction (the revoke-between e2e)
        #[cfg(test)]
        if let Some(hook) = &self.between {
            hook().await;
        }
        // boxed: the scope this publish holds grew past clippy's large_futures bound with the binding and limits scope fields
        // boxed: CP-019's commit future grew with the metadata-value selection read (S4.15 MV-c; clippy large_futures)
        match Box::pin(publisher.publish(&req)).await {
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

impl<G: GuardStandIns + Send + Sync + 'static> PublicationSink for DerivedSink<G> {
    fn publish_derived<'a>(
        &'a self,
        ctx: &'a RequestContext,
        p: &'a DerivedOutputProposal,
    ) -> PublishFuture<'a> {
        Box::pin(self.publish(ctx, p))
    }

    // SEAM-16 INV-EXT-26: (S4.25 task 2) a job's mutation proposal is rechecked and applied here only
    fn apply_mutation<'a>(
        &'a self,
        ctx: &'a RequestContext,
        m: &'a nv_stx_extension_api::publication::MutationRequest,
    ) -> nv_stx_extension_api::publication::MutationFuture<'a> {
        Box::pin(self.apply_delete(ctx, m))
    }
}

/// (S4.25 task 2; SEAM-06, OD-LK-25) A product build's retention time for a job's version delete: storage's retention
/// time is not decided yet, so always unqualified (as `product_retention_now`), never the system clock.
pub(crate) fn product_retention_time()
-> Option<nv_stx_object_io::pipeline::versioning::QualifiedTime> {
    None
}

mod job_delete;

#[cfg(test)]
pub(crate) mod tests;
