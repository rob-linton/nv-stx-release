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
//!   destination bucket's limit is `ADM_QUOTA_EXCEEDED`, refused. Versioning: the publication's own BucketRecord read.
//!   G4 writer locks, G1's epoch and G3 are the publication's.
//! - **Fence and idempotence.** The job row is locked with the publication, its fence must be the lease's, and the
//!   output's generation is recorded on it in the same transaction (Job field 19), so a cancelled or taken-over job
//!   publishes nothing and a redelivered event publishes no second version (MKT §10 L499).
//! - **Bounds.** Slice 1 publishes inline only: an output above the engine's inline bound (B4, 128 KiB by default) is
//!   refused `ERR_UNSUPPORTED`, so no record is written and a failed publication leaves nothing to reclaim.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nv_stx_auth::decision::DecisionEffect;
use nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::{JobFolders, JobProduct};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{AuthzProviders, GuardStandIns, PolicyStateStore};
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
use nv_stx_metadata::records::destination_grant::DestinationGrant;
use nv_stx_metadata::records::job::Job;
use nv_stx_object_io::pipeline::engine::{EngineLimits, PutCondition, PutMetadata, PutRequest};
use nv_stx_object_io::pipeline::publication::{
    GateFacts, GrantRefusal, JobRowRefusal, PublishGate, PublishJob, PublishRequest,
    admit_grant_row, admit_job_row,
};
use nv_stx_types::DomainError;
use nv_stx_types::context::{RequestContext, StorageFormatVersion};
use nv_stx_types::id::{
    AuditEventKind, BucketId, CommitKind, DestinationGrantId, InternalGenerationId,
    InternalGenerationKind, JobId, ManifestKind, OutboxEventKind, PrincipalId, RequestKind,
    StagingLeaseKind,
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
}

impl StorageJob {
    fn new(
        job: JobId,
        fence: u64,
        bucket: BucketId,
        grant: DestinationGrantId,
        release_digest: [u8; 32],
        now_ms: fn() -> u64,
    ) -> Self {
        Self {
            job,
            fence,
            bucket,
            grant,
            release_digest,
            now_ms,
            seen: Mutex::new(None),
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
    let (facts, folders, product) = reads
        .job_facts(authz, scope, p.bucket, Some((&p.output.key, p.invoker)))
        .await
        .map_err(|_| PublishFailure::Retry(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE))?;
    let fresh = authority_read(scope, p.bucket, facts)?;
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
    /// (S4.7) SEAM-06 qualified time for a folder bucket's decision: the storage time sampler's `QualifiedNow` bounds,
    /// read only when a folder applies; `None` while time is not qualified (the output is retried).
    pub(crate) time: FolderClock,
    /// (SEAM-14 §3.16) The authorization providers this host admits (the configured CP-018 release, as the broker's
    /// search admits it), for the invoking principal's product decision; `None` admits none, so an output in a
    /// namespace that selects a provider is refused (never decided owner-only).
    pub(crate) authz: Option<AuthzProviders>,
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
        // (S4.7, SEAM-14 §3.16) the invoking principal's product decision and, in a bucket with folders, its
        // FILE_ADD_FILE decision, in the same snapshot
        let (fresh, folder_gate) =
            fresh_read(&*self.reads, self.authz.as_ref(), &scope, p, &*self.time).await?;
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
            // own replay is decided before this condition, on the job row, so a redelivered output is still answered as
            // published, unless the invoker's fresh product or folder decision refuses it first (MINOR-LOG, #2640 M1)
            conditional: PutCondition::IfNoneMatchAny,
            generation,
            metadata: PutMetadata {
                content_type: p.output.content_type.clone(),
                user_metadata: Vec::new(),
                tags: Vec::new(),
            },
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
            p.bucket,
            grant,
            self.ext.release_digest,
            self.now_ms,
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
            // S4.6 (merge of main): no version-lifecycle provider, so a derived output publishes only into an
            // Unversioned bucket and a versioned one fails closed (501), never as an unasked-for version
            versioning: None,
            // S4.6 slice 3: a derived output presents no writer-lock token, so it publishes under NoWriterLock and a
            // client's held lock on the destination key refuses it
            writer: None,
            ec: None,
            copies: None,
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
