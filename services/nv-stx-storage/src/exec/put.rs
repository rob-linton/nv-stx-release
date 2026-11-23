//! D36 D9-3b: one admitted PUT on the worker, from `Accepted` to `Completed` (plan
//! `PLANS/implementation/notes/D36-D9-3-put-admission-permit-plan.md` §7 and §21).
//!
//! [`PutExec`] drives three machines together: SEAM-08's [`WorkerPut`] (the stream order and the permit gate,
//! INV-RPC-06), SEAM-05's [`PutSession`] (ingest to durable records and the engine's own SHA-256, INV-IO-19) and a
//! [`Publish`] port (the W6 transaction and its marker reconcile, INV-IO-21). Its steps are callable one by one:
//!
//! | Step | What it does |
//! |---|---|
//! | [`PutExec::accept`] | mints `CommitId`, `ManifestId` and `StagingLeaseId` (in that order), `PutSession::begin`, `WorkerPut::new` |
//! | [`PutExec::reserve_quota`] | SEAM-21 slice 2 W1: the bucket's `logical_total_bytes` reservation, before `Accepted` |
//! | [`PutExec::window`] | `WorkerPut::on_window`, then `PutSession::write` |
//! | [`PutExec::stream_end`] | `WorkerPut::on_stream_end`, `PutSession::finish`, `WorkerPut::manifest_staged` |
//! | [`PutExec::permit`] | [`PutExec::prepare`] then [`PutExec::publish_prepared`] (below) |
//!
//! The permit runs in a fixed order (§21.3 F4), and the first failure abandons with nothing published:
//! 1. `WorkerPut::on_permit`: binding, `alg`, key, constant-time tag, the worker's own digest;
//! 2. `PutReady::verdict` (G12): the engine's own length and SHA-256 again, the only `PermitVerdict` constructor;
//! 3. the SEAM-14 0.25 `PUBLISH` re-run, `reverify_publish`, over the admitted token bytes with the head's
//!    `StagePass`, this execution, the session's holder and the live `Currency` (API named in SEAM-14 0.29, nv-stx7's
//!    #718);
//! 4. `WorkerPut::verdict_persisted`, then `ready_to_publish` must hold;
//! 5. `Publish::publish`; an ambiguous outcome is reconciled through the marker (5a), never replayed;
//! 6. `WorkerPut::committed`: the only place a `Completed` exists (INV-IO-01).
//!
//! Once `publish` has been called the outcome is `Publishing` until it resolves (§21.3 F2): a late permit or a
//! `Cancel` is answered with the unresolved `IO_COMMIT_AMBIGUOUS` and never reaches `WorkerPut`.
//!
//! Every refusal is a [`PutRefused`]; only its status and error are rendered (§21.7 MED-B1). Until TR-REG registers
//! `TR_PERMIT_MISMATCH`, every status 15 carries the XO's Q7 interim [`PERMIT_MISMATCH_INTERIM`] (§21.4).
//!
//! Not wired here (§22): the production `Publish` over a `MetadataAuthority` (X8, H9), the `Ingress` bridge and
//! window credits (E5), the §3.18 timer, and audit admission (X10b): a permit refusal is one `tracing::warn!`.

use std::sync::Arc;
use std::time::Instant;

use nv_stx_auth::capability::{self, CapOps, Refusal, RequestFacts, StagePass};
use nv_stx_auth::error::AuthError;
use nv_stx_encoded_store::store::{EncodedStore, SegmentRef, StoreScope};
use nv_stx_errors::{Effect, ErrorCode, ErrorKind, NvStxError, ReconcileRef, auz, dm, err, io, md};
use nv_stx_format::crc32c::crc32c_combine;
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_kernel::resources::admission::{QuotaCommit, QuotaMode};
use nv_stx_locks::time::MonotonicClock;
use nv_stx_object_io::pipeline::dedup::{Fingerprint, RecordFingerprinter, ReuseLookup};
use nv_stx_object_io::pipeline::engine::{EngineLimits, PutCondition, PutMetadata, PutRequest};
use nv_stx_object_io::pipeline::lease_guard::{LeaseGuard, PublicationTiming};
use nv_stx_object_io::pipeline::multipart::{
    CompleteFate, OrderedComplete, PartCommitRequest, PartFate, PartOutcome,
};
use nv_stx_object_io::pipeline::publication::{
    ChunkIds, GateFacts, MAX_PART_LEAVES, PublishGate, PublishOutcome, PublishRequest,
    RetentionJudgement, chunk_count,
};
use nv_stx_object_io::pipeline::put::{PermitVerdict, PutReady, PutSession, RecordIds};
use nv_stx_object_io::pipeline::quota::{ReleaseRequest, Released, ReserveRequest};
use nv_stx_object_io::pipeline::seal::RecordSealer;
use nv_stx_rpc::exec::server::{
    AbandonReason, PermitFailure, PutState, PutStep, Timeouts, WorkerPut,
};
use nv_stx_rpc::exec::{ExecError, TargetKind, validate_completed, validate_permit_part};
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::DomainError;
use nv_stx_types::context::{ObjectTarget, RequestContext};
use nv_stx_types::generation::ExecutionGeneration;
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{
    AuditEventId, AuditEventKind, BucketId, CommitId, CommitKind, IdEntropy, InternalGenerationId,
    ManifestId, ManifestKind, OutboxEventKind, RecordId, RecordKind, ReservationId,
    ReservationKind, StagingLeaseId, StagingLeaseKind, UploadId,
};
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::version::ObjectIdentity;

use super::phase_point::{self, PhaseSet, Wp};
use super::quota_cache::QuotaCeilingCache;
use super::{Admitted, AdmittedTarget, AuthoritySource, ExecSession};
#[cfg(feature = "data-path")]
use {
    super::ExecAuthority,
    super::bed_authority::ExecReads,
    nv_stx_cp_019_tikv_metadata::lb_adapter::{GuardStandIns, PolicyStateStore},
    nv_stx_types::context::AdmissionRef,
};

/// q79 C4: the records of one chunk (one inline page): a chained body's link records close every chunk but the final.
#[cfg(feature = "data-path")]
const CHUNK_WIDTH: usize = nv_stx_object_io::pipeline::engine::MAX_INLINE_RECORDS as usize;

/// SEAM-08 15 `PERMIT_MISMATCH`'s code until TR-REG registers `TR_PERMIT_MISMATCH` (the XO's Q7 interim, D9-3 plan
/// §21.4)†. Its kind (`payload_invalid`) and retry (`no`) are `TR_PERMIT_MISMATCH`'s (SEAM-20 §3.6); the swap is owed.
pub(crate) const PERMIT_MISMATCH_INTERIM: ErrorCode = dm::DM_MALFORMED_ENCODING;

/// The publication port (D9-3 plan §7.1): the W6 transaction and the in-request marker reconcile. The production impl
/// over a `MetadataAuthority` is X8's (§22 H9); nothing in the product implements it yet.
pub(crate) trait Publish {
    /// SEAM-05 W6-W7 for one PUT (`nv_stx_object_io::pipeline::publication::publish`).
    async fn publish(&self, req: &PublishRequest<'_>) -> Result<PublishOutcome, NvStxError>;
    /// S5.9 task 7: the SEAM-05 §3.29 write-phase failpoints armed for a PUT or UploadPart of `key` (the bed's
    /// `NVSTX_BED_FAILPOINTS`, `MdPublisher`). A port without failpoints arms none.
    fn phase_points(&self, key: &nv_stx_types::name::ObjectKey) -> PhaseSet {
        let _ = key;
        PhaseSet::EMPTY
    }
    /// S4.9 slice 1: the reuse lookup of a dedup bucket's PUT over this port's metadata store, `store` and the node's
    /// READ scopes `read` (`MdPublisher`: object-io's `MdReuse`). A port without a metadata store has none, and its
    /// dedup PUT is refused `ERR_FEATURE_NOT_INSTALLED` before any byte (`route_put`'s `dedup_session`).
    ///
    /// # Errors
    /// A context the metadata scope refuses.
    fn reuse_lookup<'a, St: EncodedStore>(
        &'a self,
        ctx: &RequestContext,
        store: &'a St,
        read: Vec<StoreScope>,
        now_ns: i64,
    ) -> Result<Option<Box<dyn ReuseLookup + 'a>>, NvStxError> {
        let _ = (ctx, store, read, now_ns);
        Ok(None)
    }
    /// S4.9 slice 1: after a dedup PUT's publication committed, its fresh records join their fingerprints'
    /// FingerprintIndex entries (best effort: a miss costs a future dedup only, never the PUT). Answers how many
    /// entries it wrote; a port without a metadata store writes none.
    async fn index_fresh(&self, ctx: &RequestContext, fresh: &[(RecordId, Fingerprint)]) -> usize {
        let _ = (ctx, fresh);
        0
    }
    /// PILOT multipart: an UploadPart's commit in place of the publication
    /// (`nv_stx_object_io::pipeline::multipart::commit_part`). A port without it refuses every part.
    async fn commit_part(&self, req: &PartCommitRequest<'_>) -> Result<PartOutcome, NvStxError> {
        let _ = req;
        Err(code(err::ERR_UNSUPPORTED))
    }
    /// q87 MP1: an early-answered UploadPart's background commit, ruled by its order stamp
    /// (`nv_stx_object_io::pipeline::multipart::commit_part_ordered`). A port without it refuses every part.
    async fn commit_part_ordered(
        &self,
        req: &PartCommitRequest<'_>,
    ) -> Result<(PartOutcome, PartFate), NvStxError> {
        let _ = req;
        Err(code(err::ERR_UNSUPPORTED))
    }
    /// q87 MP2b: an early-answered CompleteMultipartUpload's background publication over its pinned root, ruled by its
    /// order stamp (`nv_stx_object_io::pipeline::multipart::complete_upload_ordered`); the second value is the
    /// Abort override. A port without it refuses every Complete.
    async fn complete_upload_ordered(
        &self,
        req: &OrderedComplete<'_>,
    ) -> Result<(CompleteFate, bool), NvStxError> {
        let _ = req;
        Err(code(err::ERR_UNSUPPORTED))
    }
    /// One snapshot read of `commit_id`'s PublicationMarker and, when it says committed, of the version at
    /// (`put.bucket`, `put.key`, `put.generation`), within `ctx`'s deadline and scope (§7.2 step 5a).
    async fn reconcile(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<Reconciled, NvStxError>;
    /// q79 C4: [`Self::reconcile`] for an answered chained body, whose withdrawal (an `Abandoned` marker over the absent
    /// one) hands `chunks` to CP-017 in the same transaction (C3b, lane nv-stx's ruling, condition 2). A port without it
    /// refuses (nothing is withdrawn).
    async fn reconcile_chunked(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
        chunks: &nv_stx_object_io::pipeline::gc_handoff::AnsweredChunks,
    ) -> Result<Reconciled, NvStxError> {
        let _ = (ctx, put, commit_id, chunks);
        Err(code(err::ERR_UNSUPPORTED))
    }
    /// Option (A): `commit_id`'s marker, read only (an absent one is never withdrawn). A port without it
    /// refuses.
    #[cfg(feature = "data-path")]
    async fn marker(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError> {
        let _ = (ctx, put, commit_id);
        Err(code(err::ERR_UNSUPPORTED))
    }
    /// SEAM-21 slice 2 W1 (`nv_stx_object_io::pipeline::quota::reserve`): the PUT's quota decision for its bucket,
    /// `None` when the bucket is not limited. A port without a metadata store limits nothing.
    async fn quota_reserve(
        &self,
        req: &ReserveRequest<'_>,
    ) -> Result<Option<QuotaCommit>, NvStxError> {
        let _ = req;
        Ok(None)
    }
    /// SEAM-21 slice 2 R1/R6 (`nv_stx_object_io::pipeline::quota::admitted_local`): the bucket's finite
    /// `logical_total_bytes` ceiling, `None` when it is not limited; a read-only probe that takes no gate. A port without
    /// a metadata store limits nothing.
    async fn quota_ceiling(
        &self,
        ctx: &RequestContext,
        bucket: BucketId,
    ) -> Result<Option<u64>, NvStxError> {
        let _ = (ctx, bucket);
        Ok(None)
    }
    /// SEAM-21 slice 2 R5 (`nv_stx_object_io::pipeline::quota::release`): returns a refused or aborted PUT's
    /// reservation. A port without a metadata store holds none.
    async fn quota_release(&self, req: &ReleaseRequest<'_>) -> Result<Released, NvStxError> {
        let _ = req;
        Ok(Released::Gone)
    }

    /// WP-D2-03 task 4 (Q3 (b)): one snapshot read of `bucket`'s BucketRecord and the namespace's policy stripe 0 under
    /// `ctx` (`nv_stx_object_io::pipeline::publication::gate_facts`), for a chunked PUT's pre-publish recheck. A port
    /// without it refuses, so a chunked pre-published PUT on it publishes nothing (fail closed).
    async fn gate_facts(
        &self,
        ctx: &RequestContext,
        bucket: BucketId,
    ) -> Result<GateRead, NvStxError> {
        let _ = (ctx, bucket);
        Err(code(err::ERR_UNSUPPORTED))
    }
    /// (S4.10b2-2; nv-stx7's SEAM-15 ruling Q2 (c)) The revision of `ctx`'s namespace's SecurityDomainRegistration
    /// `0xC3` row for `security_domain`, `None` when there is none (`crate::cp011::registration_revision`): read only
    /// after a PUT's `IssueDekBatch` was refused. A port without a metadata store has none.
    #[cfg(feature = "provider-cp-011")]
    async fn registration_revision(
        &self,
        ctx: &RequestContext,
        security_domain: nv_stx_types::id::SecurityDomainId,
    ) -> Result<Option<u64>, NvStxError> {
        let _ = (ctx, security_domain);
        Ok(None)
    }
    /// Option (A): [`Publish::publish`] within `deadline` instead of `req.ctx`'s (spent once the PUT has answered); the
    /// background publication gives each attempt a fresh one. A port without it publishes within `req.ctx`'s.
    #[cfg(feature = "data-path")]
    async fn publish_until(
        &self,
        req: &PublishRequest<'_>,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<PublishOutcome, NvStxError> {
        let _ = deadline;
        self.publish(req).await
    }
    /// Option (A): [`Publish::marker`] within `deadline` (as [`Publish::publish_until`]).
    #[cfg(feature = "data-path")]
    async fn marker_until(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError> {
        let _ = deadline;
        self.marker(ctx, put, commit_id).await
    }
    /// S6.28 L1: [`Publish::publish_until`] of every request in `reqs` in ONE transaction
    /// (`nv_stx_object_io::pipeline::publication::publish_group_in`). A port without it answers `Failed`, and its
    /// caller publishes each request alone.
    #[cfg(feature = "data-path")]
    async fn publish_group_until(
        &self,
        reqs: &[PublishRequest<'_>],
        deadline: nv_stx_errors::Deadline,
    ) -> nv_stx_object_io::pipeline::publication::GroupOutcome {
        let _ = (reqs, deadline);
        nv_stx_object_io::pipeline::publication::GroupOutcome::Failed(code(
            err::ERR_FEATURE_DISABLED,
        ))
    }
}

/// What [`Publish::gate_facts`] read: the bucket's record and the namespace's policy stripe 0, each `None` when absent.
pub(crate) type GateRead = (
    Option<nv_stx_metadata::records::policy_state::BucketRecord>,
    Option<nv_stx_metadata::records::publication::PolicyStripe>,
);

/// A version's S3 `versionId` in SEAM-02 text form (`CommittedOutcome.public_version_id`): `null`, or for a version
/// with an ID of its own, `1` plus the generation's 26 canonical digits.
pub(crate) fn public_version_text(generation: InternalGenerationId, versioned: bool) -> Vec<u8> {
    let id = if versioned {
        nv_stx_types::version::PublicVersionId::Versioned(nv_stx_types::version::VersionToken::of(
            generation,
        ))
    } else {
        nv_stx_types::version::PublicVersionId::Null
    };
    id.to_string().into_bytes()
}

/// The version-lifecycle provider a PUT publishes under (S4.6 slice 2): the installed one, in a build that has the
/// versioning module; none otherwise, so only an Unversioned bucket is written (fail closed).
pub(super) fn version_policy()
-> Option<&'static dyn nv_stx_object_io::pipeline::versioning::VersionPolicy> {
    // S4.6 (XO, 15 November 2026): the same gate as the versioning module itself (`exec.rs`), so a release build's
    // PUT publishes under the installed provider; a bed-only gate here left an Enabled bucket's PUT 501 in every dist
    // build even with the provider installed
    #[cfg(any(test, feature = "data-path"))]
    {
        super::versioning::object_policy()
    }
    #[cfg(not(any(test, feature = "data-path")))]
    {
        None
    }
}

/// S6.24 slice 1: the versioning a one-sync PUT is answered under, decided at its `T` on `state`, the bucket's stored
/// `versioning` in its permit view (`0`: no active bucket, which the permit then refuses as before). An Unversioned
/// bucket takes the unversioned row, unchanged; a state [`super::bench_ack::enabled_one_sync`] admits (Enabled, every
/// data-path build since S6.24 slice 2) takes the bound provider's `on_publish` (the decision its background publication makes again on the same
/// state); `None` sends the PUT to two-sync: any other state, or no provider able to decide.
#[cfg(any(test, feature = "data-path"))]
pub(crate) fn early_disposition(
    state: i32,
) -> Option<nv_stx_object_io::pipeline::versioning::PublishDisposition> {
    use nv_stx_object_io::pipeline::versioning::{UNVERSIONED_PUBLISH, publish_disposition};
    if unversioned_state(state) {
        return Some(UNVERSIONED_PUBLISH);
    }
    // a build without the data path has no one-sync window (`bench_ack`), so no versioned state is answered early
    #[cfg(feature = "data-path")]
    let one_sync = super::bench_ack::enabled_one_sync(state);
    #[cfg(not(feature = "data-path"))]
    let one_sync = false;
    if !one_sync {
        return None;
    }
    publish_disposition(version_policy(), state).ok()
}

/// S4.32 S5 part 3 (item 1): whether `state`, a bucket's stored `versioning`, is unversioned (Unversioned, or the
/// unspecified value an unversioned record reads as); every other value is a versioned bucket.
#[cfg(any(test, feature = "data-path"))]
pub(crate) fn unversioned_state(state: i32) -> bool {
    use nv_stx_metadata::records::policy_state::Versioning;
    state == Versioning::Unversioned as i32 || state == Versioning::Unspecified as i32
}

/// S6.24 slice 1: `committed_outcome`'s `(versioned, unversioned)` for a PUT answered under `d`: the unversioned row
/// names no version (`(false, true)`, as before); any other names `null` or its own version ID.
pub(crate) fn answer_versioning(
    d: nv_stx_object_io::pipeline::versioning::PublishDisposition,
) -> (bool, bool) {
    use nv_stx_object_io::pipeline::versioning::{PublicVersion, UNVERSIONED_PUBLISH};
    if d == UNVERSIONED_PUBLISH {
        return (false, true);
    }
    (d.version == PublicVersion::Versioned, false)
}

/// The one place a publication samples qualified time for its bucket's default retention rule (owner ruling
/// nv-stx-8c 7(iii), 10 November 2026: the storage time Evaluator, once per publication, before the publication
/// transaction). It returns `None` (time not qualified) in every build: storage's Evaluator runs in reporting mode with
/// no source (`serve.rs`, SEAM-06 OD-LK-08), and the bed clock is barred from retention (SEAM-06 §3.15.4 item 8,
/// OD-LK-25). So a PUT or Complete into a bucket with a default rule is refused `LK_TIME_UNQUALIFIED` (SEAM-06
/// OD-LK-07 interim), never published unprotected.
///
/// When time is qualified, this returns `TrustedTime::now()`'s interval, and the CHECK of 7(iii) applies: the version's
/// `Last-Modified` (its creation) must not be later than the sample its retain-until is computed from. Either stamp the
/// creation from this same sample, or compute retain-until from the later of the two (SEAM-06 INV-LK-35: from
/// `upper`).
// SEAM-06 INV-LK-31: never the system clock, a TSO or a file time
pub(crate) fn retention_time_sample()
-> Option<nv_stx_object_io::pipeline::versioning::QualifiedTime> {
    None
}

/// What a marker reconcile read (§7.2 step 5a).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reconciled {
    /// The marker says committed; the version at the PUT's generation holds these values.
    Committed {
        /// The version's own `commit_id`, which must be the stream's (§21.3 F5).
        version_commit: CommitId,
        /// The published generation.
        generation: InternalGenerationId,
        /// Its commit-order sequence.
        version_seq: u64,
        /// Its commit timestamp.
        commit_ts: u64,
        /// S4.6 slice 2: the version has a version ID of its own, so the answer names it (never `null`).
        versioned: bool,
    },
    /// The marker says abandoned: nothing was published.
    Abandoned,
    /// D9 S1.13: this reconcile found no marker and wrote `Abandoned` by CAS (SEAM-05 §3.7 step 6): the store failed
    /// the commit before it applied, nothing was published, and the candidate can never commit.
    Withdrawn,
    /// No marker yet: the outcome is still unknown.
    Absent,
}

/// Which step refused. Diagnostic only and never sent; the falsification mutants are told apart by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PutCheck {
    /// `verify_permit`'s binding (scope, commit, exec, length, issuer).
    Binding,
    /// The permit's `auth.alg` or its field rules.
    Alg,
    /// No permit key of that name and generation.
    KeyUnknown,
    /// The tag does not verify.
    Tag,
    /// The permit's digest is not the worker's own.
    OwnDigest,
    /// `PutReady::verdict` (G12) refused.
    Verdict,
    /// An event out of order, or a step not allowed in this state.
    Order,
    /// A structurally malformed permit (a status-21 `ExecError`, §21.3 F1).
    Malformed,
    /// A window or `StreamEnd` broke the byte rules.
    Payload,
    /// The publication failed.
    Publish,
    /// The SEAM-14 `PUBLISH` re-run refused.
    Publication,
    /// The engine (ID mint, `PutSession`) refused.
    Engine,
    /// SEAM-21 slice 2 W1: the bucket's quota refused (or its reservation could not be taken).
    Quota,
    /// The marker reconcile left the outcome open, abandoned it or contradicted it.
    Reconcile,
    /// The caller's audit evidence could never make a valid `Completed`.
    Audit,
    /// The lb cancelled the stream, or the session was lost.
    Cancelled,
    /// `object.pre-publish` (W5) denied, failed or proposed what the recheck refuses.
    PrePublish,
    /// The client's metadata names a binding's `x-nvstx-plugin-*` namespace.
    ReservedMetadata,
    /// `put.inspect` (W2, the first window) denied or failed.
    PutInspect,
    /// `multipart.part-ready` (a staged part, before its commit) denied or failed.
    PartReady,
    /// S5.9 task 7: a SEAM-05 §3.29 write-phase failpoint armed for the key fired (bed only).
    Failpoint,
    /// S4.32 S5: the W6 re-check of a cross-server copied PUT's held copies refused (DESIGN §3.5 rule 2).
    Protection,
}

/// S4.32 S5: a cross-server copied PUT's W6 re-check over each record's receipt and its copies
/// ([`PutExec::set_copies_check`]).
#[cfg(feature = "data-path")]
pub(crate) type CopiesCheck<'s> = Box<
    dyn Fn(
            &[nv_stx_encoded_store::receipt::DurabilityReceipt],
            Option<&nv_stx_object_io::pipeline::ec::CopyRows>,
        ) -> bool
        + Send
        + Sync
        + 's,
>;

/// SEAM-16 §3.10 (merge rule): the `x-nvstx-plugin-<binding>-*` metadata names only a binding's gate may write.
pub(crate) const PLUGIN_METADATA_PREFIX: &[u8] = b"x-nvstx-plugin-";

/// A refused PUT step: the response status and its SEAM-20 error. Only these two are rendered.
#[derive(Debug)]
pub(crate) struct PutRefused {
    /// The SEAM-08 §6.1 status.
    pub(crate) status: RpcStatus,
    /// The registered error.
    pub(crate) error: NvStxError,
    /// The step that refused (never on the wire).
    pub(crate) check: PutCheck,
    /// SEAM-14 step 3a, or a pass that is not this execution's at the re-run (audited once X10b exists).
    pub(crate) security_event: bool,
}

impl PutRefused {
    /// The `ResponseEnvelope` D9-4 sends: status and `ErrorStatus`, no body.
    pub(crate) fn to_response(&self) -> proto::ResponseEnvelope {
        proto::ResponseEnvelope {
            status: self.status.to_wire(),
            error: Some(self.error.to_status().into()),
            required: None,
            body: None,
        }
    }
}

/// What a PUT step answers.
#[derive(Debug)]
pub(crate) enum PutAnswer {
    /// The terminal OK body.
    Completed(Box<px::Completed>),
    /// A refusal.
    Refused(PutRefused),
    /// Nothing to send: the step arrived after the outcome resolved.
    Ignored,
}

/// The F2 outcome (§21.3): `Publishing` from the call to `publish` until the outcome is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Nothing published yet.
    Pending,
    /// `publish` was called and its outcome is not yet known.
    Publishing,
    /// Committed, or abandoned with nothing published.
    Resolved,
}

/// A permit that passed steps 1-4: the verdict to publish and the ETag. Holding one publishes nothing; dropping it
/// leaves the candidate unpublished (D7).
#[derive(Debug)]
pub(crate) struct Prepared {
    verdict: PermitVerdict,
    etag: Vec<u8>,
    /// A part's checksum: the permit's (MAC-covered) `checksums` entry of the part's `checksum_alg`, the trailer value
    /// the lb matched over the bytes; kept with the part for the completion to compare (SEAM-07 INV-S3-22).
    part_checksum: Option<Vec<u8>>,
}

fn refusal(
    check: PutCheck,
    status: RpcStatus,
    error: NvStxError,
    security_event: bool,
) -> PutRefused {
    // SEAM-08 INV-RPC-19: the check, the status and the error's code, kind and effect only; never the key, the tag, the
    // digest or the permit_id. (s629rf3 attempt 3: a Publish INTERNAL on 3 servers logged no cause; the code names it)
    tracing::warn!(
        check = ?check,
        status = status.name(),
        err.code = %error.code(),
        err.kind = error.kind().public_code(),
        err.effect = error.effect().name(),
        err.origin = error.origin().unwrap_or("-"),
        "exec put refused"
    );
    PutRefused {
        status,
        error,
        check,
        security_event,
    }
}

fn code(code: ErrorCode) -> NvStxError {
    NvStxError::builder(code).build()
}

/// A W1 refusal: the error's own status (SEAM-08 §6.1; `ADM_QUOTA_EXCEEDED` is FAILED).
fn quota_refusal(e: NvStxError) -> PutRefused {
    refusal(PutCheck::Quota, engine_status(&e), e, false)
}

fn internal(check: PutCheck) -> PutRefused {
    refusal(check, RpcStatus::Internal, code(err::ERR_INTERNAL), false)
}

/// A window's bytes as [`PutExec::window`] (borrowed, copied into records) or, S6.27, [`PutExec::window_shared`] (a
/// `Bytes` slice of the received frame, handed on as it is) takes them.
enum WindowBody<'b> {
    Copied(&'b [u8]),
    Shared(prost::bytes::Bytes),
}

impl WindowBody<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Copied(b) => b,
            Self::Shared(b) => b,
        }
    }
}

fn out_of_order() -> PutRefused {
    refusal(
        PutCheck::Order,
        RpcStatus::ProtocolViolation,
        code(err::ERR_MALFORMED_MESSAGE),
        false,
    )
}

/// §21.3 F1: the status is `ExecError::status`'s, and each status has one code. (S1.16) A gated Complete's permit
/// refusal is rendered by it too (`serve::complete_permit`).
pub(crate) fn permit_refusal(e: ExecError) -> PutRefused {
    let status = e.status();
    let (check, error) = match status {
        RpcStatus::PermitMismatch => {
            let check = match e {
                ExecError::PermitAuthUnsupported { .. } | ExecError::PermitAuthMalformed { .. } => {
                    PutCheck::Alg
                }
                ExecError::PermitKeyUnknown => PutCheck::KeyUnknown,
                ExecError::PermitTagInvalid => PutCheck::Tag,
                _ => PutCheck::Binding,
            };
            (check, PERMIT_MISMATCH_INTERIM)
        }
        RpcStatus::NamespaceMismatch => (PutCheck::Binding, dm::DM_OWNERSHIP),
        _ => (PutCheck::Malformed, err::ERR_MALFORMED_MESSAGE),
    };
    refusal(check, status, code(error), false)
}

/// q79 C7: whether a part of `declared_len` bytes, cut at `limits`' record size, has its leaf pages under one Interior
/// root ([`MAX_PART_LEAVES`]).
pub(crate) fn part_leaves_admitted(declared_len: u64, limits: &EngineLimits) -> bool {
    let records =
        usize::try_from(declared_len.div_ceil(limits.record_size.max(1))).unwrap_or(usize::MAX);
    chunk_count(records) <= MAX_PART_LEAVES
}

/// S6.21 T1 (SEAM-05 ruling of the seam owner, 22 November 2026): whether a PUT into `bucket` may be answered one-sync
/// by its transforms: none selected, or compression only and not a `part`. A compressed bucket's whole PutObject holds
/// its single or last record, written through the session's codec (LZ4, or `none` when it does not shrink) with its
/// OBJECT_META TLV in the header as a raw carrier's, never keyed, under one fdatasync. Encryption and dedup stay
/// two-sync, and so does a compressed bucket's UploadPart (`accept_with` refuses one before any byte; this never holds
/// it either). Erasure coding is excluded where the PUT is planned (`route_put`'s `ec_layout`, `early_eligible`).
///
/// S6.21 gap 3f(i) A (SEAM-05 owner ruling of 23 November 2026): with `dedup_miss` (the PUT's dedup-miss gate,
/// `PutExec::set_dedup_one_sync`), a dedup bucket's whole PutObject joins too when dedup is its only transform (no
/// compression, no encryption, never a part: condition 5, the other transforms keep their own rules); whether its body
/// missed on every record is decided by the session before its carrier flushes (`PutSession::decide_held_dedup`).
pub(crate) fn one_sync_transforms(
    bucket: Option<&nv_stx_types::context::BucketContext>,
    part: bool,
    dedup_miss: bool,
) -> bool {
    use nv_stx_types::context::EncryptionSummary;
    use nv_stx_types::profile::Selection;
    bucket.is_some_and(|b| {
        // SEAM-05 INV-IO-13: S6.21 gap 3f(i) A, a dedup carrier only for a raw-framed whole PutObject (dedup + sealed and
        // dedup + compressed stay two-sync)
        (matches!(b.deduplication, Selection::None)
            || (dedup_miss && !part && matches!(b.compression, Selection::None)))
            && matches!(b.encryption.mode, EncryptionSummary::None)
            // SEAM-05 INV-IO-09: a compressed carrier is the session's own codec output, so only a whole PutObject
            // (never a part, whose carrier is raw)
            && (matches!(b.compression, Selection::None) || !part)
    })
}

/// The answer to a `WorkerPut` abandonment.
fn abandoned(reason: AbandonReason) -> PutRefused {
    match reason {
        AbandonReason::PermitMismatch(PermitFailure::Refused(e)) => permit_refusal(e),
        AbandonReason::PermitMismatch(PermitFailure::Digest) => refusal(
            PutCheck::OwnDigest,
            RpcStatus::PermitMismatch,
            code(PERMIT_MISMATCH_INTERIM),
            false,
        ),
        AbandonReason::PayloadInvalid => refusal(
            PutCheck::Payload,
            RpcStatus::PayloadInvalid,
            code(dm::DM_MALFORMED_ENCODING),
            false,
        ),
        AbandonReason::Cancelled { .. } | AbandonReason::SessionLost => refusal(
            PutCheck::Cancelled,
            reason.status(),
            code(err::ERR_CANCELLED),
            false,
        ),
        AbandonReason::IdleTimeout | AbandonReason::PermitTimeout => refusal(
            PutCheck::Order,
            reason.status(),
            code(err::ERR_DEADLINE_EXCEEDED),
            false,
        ),
        AbandonReason::Order | AbandonReason::Fenced => out_of_order(),
    }
}

/// S4.3 C2 (SEAM-03 ruling R-S43C1-c): the G and D storage hands the publication guard, the KMS's own numbers (one
/// definition, `nv_stx_kms_proto::retire`, read by the KMS's RetireKey gate too).
pub(crate) const PUBLICATION_TIMING: PublicationTiming = PublicationTiming {
    grace_ms: nv_stx_kms_client::retire::PUBLISH_GRACE_MS,
    commit_max_ms: nv_stx_kms_client::retire::PUBLICATION_COMMIT_MAX_MS,
};

/// `CLOCK_BOOTTIME`, the clock a pool lease's `local_deadline` is kept on (SEAM-15 §3.11.1, SEAM-06 `MonotonicClock`),
/// which the publication guard reads; never a wall clock or trusted time.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct LeaseClock;

impl MonotonicClock for LeaseClock {
    fn boottime_ns(&self) -> u64 {
        let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
        let s = u64::try_from(t.tv_sec).unwrap_or(0);
        let ns = u64::try_from(t.tv_nsec).unwrap_or(0);
        s.saturating_mul(1_000_000_000).saturating_add(ns)
    }
}

/// S4.3 C2: the publication guard of a body whose sealed records' oldest DEK lease deadline is `oldest` (a
/// `PutReady::oldest_lease_deadline_ns`), under [`PUBLICATION_TIMING`] and [`LeaseClock`]; `None` (unguarded) for a
/// body with none. Only a publication before its answer takes one: an answered one-sync publication passes `None` and
/// is marked `answered` (`bench_ack::publish_request`), which object-io never refuses for a lease.
pub(crate) fn lease_guard(oldest: Option<u64>) -> Option<LeaseGuard<'static>> {
    static CLOCK: LeaseClock = LeaseClock;
    oldest.map(|d| LeaseGuard::new(d, PUBLICATION_TIMING, &CLOCK))
}

/// The status of an engine or publication error, by its SEAM-20 effect and kind.
pub(crate) fn engine_status(e: &NvStxError) -> RpcStatus {
    if e.effect() == Effect::Unknown {
        return RpcStatus::OutcomeUnknown;
    }
    match e.kind() {
        ErrorKind::DeadlineExceeded => RpcStatus::DeadlineExceeded,
        ErrorKind::AuthorityUnavailable | ErrorKind::QuorumUnavailable => {
            RpcStatus::AuthorityUnavailable
        }
        ErrorKind::IntegrityFailure | ErrorKind::Internal => RpcStatus::Internal,
        // Rule (SEAM-08 §6.1): FAILED (23) carries the code's kind; it is never mapped to INTERNAL
        _ => RpcStatus::Failed,
    }
}

/// The re-run's refusal, mapped as admission row b (D9-3 plan §4).
fn rerun_refusal(r: Refusal) -> PutRefused {
    let (status, error) = match r.error {
        AuthError::StaleGeneration => (RpcStatus::StaleGeneration, auz::AUZ_STALE_GENERATION),
        AuthError::DependencyUnavailable => (
            RpcStatus::AuthorityUnavailable,
            auz::AUZ_DEPENDENCY_UNAVAILABLE,
        ),
        _ => (RpcStatus::CapabilityInvalid, auz::AUZ_CAPABILITY_INVALID),
    };
    refusal(PutCheck::Publication, status, code(error), r.security_event)
}

#[cfg(all(test, feature = "data-path"))]
thread_local! {
    /// Test only: the early path's `worker.committed` fails, a fault after the marked flush (it is unreachable after
    /// the evidence check, so nothing else can make it fail).
    pub(crate) static FAIL_EARLY_COMMITTED: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// The unresolved outcome of a publication, with the reference that resolves it.
pub(crate) fn commit_ambiguous(commit_id: CommitId) -> NvStxError {
    // SEAM-20 INV-ERR-13: an unknown outcome is never answered as a definite failure
    NvStxError::builder(io::IO_COMMIT_AMBIGUOUS)
        .effect(Effect::Unknown)
        .reconcile(ReconcileRef::Commit {
            commit_id: u128::from_be_bytes(*commit_id.as_bytes()),
        })
        .build()
}

/// An answered-early PUT whose publication ran inline (its background thread was gone) and failed with `e`. A `marked`
/// PUT's OBJECT_META mark is durable and the next start replays it, so its outcome is open (SEAM-20 INV-ERR-13): the
/// unresolved `IO_COMMIT_AMBIGUOUS` with its `CommitId`, never `e`'s definite failure. An unmarked one fails with `e`.
#[cfg(feature = "data-path")]
pub(crate) fn inline_publication_failed(
    marked: bool,
    commit_id: CommitId,
    e: NvStxError,
) -> super::route_put::PutFailure {
    if marked {
        tracing::warn!(
            code = %e.code(),
            "exec put: an answered-early PUT's inline publication failed after its mark was durable; answered \
             outcome-unknown"
        );
        return refusal(
            PutCheck::Reconcile,
            RpcStatus::OutcomeUnknown,
            commit_ambiguous(commit_id),
            false,
        )
        .into();
    }
    super::route_put::PutFailure {
        status: engine_status(&e),
        error: e,
    }
}

/// The ETag (D10): `"` + lower-case hex of the MAC-verified `content_md5` + `"`.
fn etag_of(content_md5: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(content_md5.len().saturating_mul(2).saturating_add(2));
    out.push(b'"');
    for b in content_md5 {
        out.push(HEX[usize::from(b >> 4)]);
        out.push(HEX[usize::from(b & 0x0F)]);
    }
    out.push(b'"');
    out
}

/// The record IDs of one PUT, minted by the storage kernel over the execution's entropy.
pub(crate) struct Minted<'e, E: IdEntropy>(pub(crate) &'e mut E);

impl<E: IdEntropy> RecordIds for Minted<'_, E> {
    fn record_id(&mut self) -> Result<RecordId, NvStxError> {
        // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
        Ok(ids::mint::<Storage, RecordKind>(self.0)?)
    }

    fn ec_group_id(&mut self) -> Result<nv_stx_types::id::EcGroupId, NvStxError> {
        // SEAM-04 INV-PF-34: (S4.12 slice 1, pilot allocation) a stripe's ID is kernel-drawn and random, like a record's
        Ok(ids::mint::<Storage, nv_stx_types::id::EcGroupKind>(self.0)?)
    }
}

fn ms(session: &ExecSession, at: Instant) -> u64 {
    session.now_ns(at) / 1_000_000
}

/// PILOT multipart: what makes a streamed candidate an UploadPart instead of a PUT. Everything up to the verified,
/// matched permit is the PUT's; then the permit must name this part ([`validate_permit_part`]) and the candidate is
/// committed as a part ([`Publish::commit_part`]) instead of published.
#[derive(Clone, Debug)]
struct PartBinding {
    upload_id: UploadId,
    part_number: u16,
    /// The part target as the permit is checked against it (its upload, number and generation).
    wire: px::PartTarget,
}

/// One admitted PUT or UploadPart (D9-3 plan §7.1). Not `Clone`: one admission, one execution.
/// S4.9 slice 1: what a dedup bucket's whole PUT begins its session with (`route_put`'s `dedup_session`): the node's
/// keyed fingerprinter and the reuse lookup over the metadata store and the node's READ scopes.
pub(crate) struct DedupBegin<'s> {
    pub(crate) fingerprinter: Arc<dyn RecordFingerprinter>,
    pub(crate) lookup: Box<dyn ReuseLookup + 's>,
}

impl core::fmt::Debug for DedupBegin<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DedupBegin").finish_non_exhaustive()
    }
}

pub(crate) struct PutExec<'s, St: EncodedStore, E: IdEntropy> {
    ctx: Arc<RequestContext>,
    req: PutRequest,
    /// `Some` for an UploadPart (pilot multipart); `None` for a PUT.
    part: Option<PartBinding>,
    /// The admitted token bytes, the only bytes the re-run verifies (D9-3 plan §21.2).
    token: Vec<u8>,
    /// PILOT (D9-4): the admitted token's guard digest, which admission matched against the carried guard set; the
    /// re-run's step 6 reads it through `bed_authority::PilotView`.
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    guard_digest: [u8; 16],
    /// The head's pass, consumed by the re-run (a refusal consumes it too).
    pass: Option<StagePass>,
    execution: ExecutionGeneration,
    exec: px::ExecutionRef,
    commit_id: CommitId,
    manifest_id: ManifestId,
    placement: u64,
    worker: WorkerPut,
    /// The CRC-32C of the bytes received so far, in posting order: the combine of the window CRC-32Cs route_put
    /// verified over each window's bytes (`window_ok`) before `window` takes it. An alg-2 permit is matched with it
    /// (SEAM-08 bit 18); the SHA-256 the version records stays the engine's own.
    received_crc32c: u32,
    ingest: Option<PutSession<'s, St>>,
    ready: Option<PutReady>,
    entropy: E,
    outcome: Outcome,
    /// (SEAM-04 0.14) The stream a chunked PUT writes on, and every segment its receipts name so far.
    stream: Option<StagingLeaseId>,
    written: Vec<SegmentRef>,
    /// Rob q125: every segment a copied PUT's copies on its other pools name so far, with the copy's allocation.
    written_copies: Vec<([u8; 16], SegmentRef)>,
    /// Set when publication is called and never cleared: after it, metadata may reference the records, so the stream's
    /// segments are kept whatever the outcome.
    publish_began: bool,
    /// The staging lease every record of this request carries (WP-D0-13 task 6 PR-2: held live while it runs).
    lease: StagingLeaseId,
    /// SEAM-21 slice 2: the W1 decision ([`Self::reserve_quota`]) its publication carries to E8; `None` for an
    /// unlimited bucket, a part, or before W1.
    quota: Option<QuotaCommit>,
    /// R5: the durable reservation W1 took (or may have taken: an ambiguous W1), released by
    /// [`Self::release_quota`] when the PUT ends without committing.
    quota_reservation: Option<ReservationId>,
    /// R6: the bytes this PUT holds in its bucket's in-process pending total (an in-process admission), from W1 until
    /// its publication ends (moved into the background job when it is answered early).
    #[cfg(feature = "data-path")]
    quota_hold: Option<super::bench_ack::QuotaHold>,
    /// S4.6 slice 3: the writer lock the holder's PUT publishes under (`Guard::WriterLockHeld`; S5.12 step 2b: or its
    /// part commits under), from the admission whose fingerprint-matched token the handler opened; `None` for an
    /// unlocked PUT or a token-less part (`Guard::NoWriterLock`).
    writer: Option<nv_stx_object_io::pipeline::publication::HeldWriter>,
    /// Option (A): the active start asked for the OBJECT_META record ([`Self::set_object_meta`]); its token says the
    /// early answer's publication is `publish_settled` (C1), so the answer may carry a T1 carried ref.
    #[cfg(feature = "data-path")]
    object_meta: Option<super::bench_ack::Settles>,
    /// Option (A) 1-sync: the ingest holds the one record ([`Self::defer_for_bench`]).
    #[cfg(feature = "data-path")]
    deferring: bool,
    /// q79 slice 3: the held record is the LAST of 2..=16 (`object_meta_one_sync_multi_record`): its OBJECT_META is v5,
    /// listing the earlier records, and the stream takes no early place while it streams ([`Self::early_candidate`]).
    #[cfg(feature = "data-path")]
    deferring_last: bool,
    /// q79 C4: a body of more than 16 records held as a chain (C2's link records): its chunks' identities, minted by
    /// the kernel at admit (SEAM-02 INV-DM-32), named by its link records and its OBJECT_META v6, and published under
    /// (never re-minted, so a replay resumes them). Empty for every other PUT.
    chain_ids: Vec<ChunkIds>,
    /// S4.12: the ingest took the PUT's EC plan ([`Self::set_ec`]); a coded PUT is never answered early, so it never
    /// holds an early place either ([`Self::early_candidate`]).
    #[cfg(feature = "data-path")]
    coded: bool,
    /// Option (A) 1-sync: the held record, from the stream's end until it is written ([`Self::flush_deferred`]).
    #[cfg(feature = "data-path")]
    deferred: Option<nv_stx_object_io::pipeline::put::DeferredRecord<'s, St>>,
    /// S6.20 E3b-3: the T1 reserve check the early answer re-runs immediately before the carrier's flush
    /// ([`Self::set_reserve_check`]); `None`: none (no reserve configured).
    #[cfg(feature = "data-path")]
    reserve: Option<super::audit_reserve::ReserveCheck>,
    /// S6.20 E3b-3: the re-check found the reserve Unknown: the early answer is sent only after its publication
    /// ([`Self::publish_before_answer`]), never one-sync.
    publish_first: bool,
    /// Option (A) 1-sync: the held record's OBJECT_META mark is durable and the PUT was refused after it
    /// ([`Self::mark_durable_refused`]); the route withdraws the mark ([`Self::withdraw_durable_mark`]).
    #[cfg(feature = "data-path")]
    mark_durable: bool,
    /// Option (A) 1-sync: the held record was written with its OBJECT_META mark (the next start replays it).
    #[cfg(feature = "data-path")]
    mark_written: bool,
    /// WP-D2-02 slice 2: the bed's `object.pre-publish` gate, run at W5 on a whole PUT (never a part).
    #[cfg(feature = "data-path")]
    pre_publish: Option<super::pre_publish::PrePublishGate>,
    /// WP-D2-03 task 3: the bed's `put.inspect` gate, run at W2 on a whole PUT's first window (never a part's).
    #[cfg(feature = "data-path")]
    put_inspect: Option<super::pre_publish::PrePublishGate>,
    /// WP-D2-03 task 3: the bed's `multipart.part-ready` gate, run on an UploadPart before its part commit (never a PUT's).
    #[cfg(feature = "data-path")]
    part_ready: Option<super::pre_publish::PrePublishGate>,
    /// S3.3 G6: a whole PUT's required gates that answer before its release decision (`put.admit`, `put.inspect`), each
    /// with its binding's receipt book; the release at W5 needs each one's receipt for the candidate.
    #[cfg(feature = "data-path")]
    prior: Vec<super::receipts::PriorGate>,
    /// S4.32 S5: a cross-server copied PUT's W6 re-check over the copies it holds (`exec::copier`), run after the last
    /// copy is durable and before the publication opens; `None` for every other PUT.
    #[cfg(feature = "data-path")]
    copies_check: Option<CopiesCheck<'s>>,
    /// S4.32 S5 part 3 (item 1): this PUT's W1 placement is bound copies (C3, D2): its permit view at commit time
    /// re-reads the bucket's versioning, and a versioned bucket sends it to two-sync ([`Early::BoundVersioned`]).
    #[cfg(feature = "data-path")]
    bound_copies: bool,
    /// S6.21 gap 3e: a whole PutObject with `If-None-Match: *` may be held and answered one-sync
    /// (`object_meta_one_sync_conditional` on and a single-holder start, [`Self::set_conditional_one_sync`]); `None`
    /// keeps every conditional PUT two-sync, as before. `Some` holds the start's `BenchAck`, whose single-holder state
    /// is read again at the decision ([`Self::still_single_holder`]).
    #[cfg(feature = "data-path")]
    conditional_one_sync: Option<Arc<super::bench_ack::BenchAck>>,
    /// S6.21 gap 3f(i) A: a whole PutObject into a dedup bucket may be held for the all-miss decision and answered
    /// one-sync (`object_meta_one_sync_dedup_miss` on and a single-holder start, [`Self::set_dedup_one_sync`]); `None`
    /// keeps every dedup PUT two-sync, as before. `Some` holds the start's `BenchAck`, whose single-holder state is read
    /// again at the answer ([`Self::dedup_miss_still_open`]).
    #[cfg(feature = "data-path")]
    dedup_one_sync: Option<Arc<super::bench_ack::BenchAck>>,
    /// S6.21 gap 3f(i) A: this PUT was held for the all-miss decision (its dedup session allowed a carrier), so a body
    /// that ends without a held carrier took two-sync and is counted once ([`Self::count_dedup_two_sync`]).
    #[cfg(feature = "data-path")]
    dedup_held: bool,
    /// S3.7 task 4b: where the W5 `object.pre-publish` refusal goes as `ext.hook.denied`; `None` hands none over.
    #[cfg(feature = "data-path")]
    hook_audit: Option<Arc<dyn super::hook_denied::DenialSink>>,
    /// S5.9 task 7: the SEAM-05 §3.29 write-phase failpoints armed for this stream's key ([`Self::set_phase_points`]);
    /// empty unless a bed armed one.
    points: PhaseSet,
}

impl<St: EncodedStore, E: IdEntropy> core::fmt::Debug for PutExec<'_, St, E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-14 INV-AUZ-42: the token, the pass and the permit never appear here
        f.debug_struct("PutExec")
            .field("commit_id", &self.commit_id)
            .field("execution", &self.execution)
            .field("state", &self.worker.state())
            .field("received", &self.worker.received())
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

impl<'s, St: EncodedStore, E: IdEntropy> PutExec<'s, St, E> {
    /// `Accepted` for an admitted PUT: mints the commit, manifest and staging-lease IDs from `entropy`, begins the
    /// engine's session over `store` and `scope`, and starts the stream's `WorkerPut` with `peer`, the session peer's
    /// verified HELLO instance (§22 H6), as the only issuer a permit may name.
    ///
    /// # Errors
    /// A [`PutRefused`] with nothing written: an admission that is not a PUT with its pass, an entropy failure (its
    /// `From<DomainError>` code), or `PutSession::begin`'s refusal, passed through (§7.4).
    #[allow(clippy::too_many_arguments, reason = "the stream's inputs, one each")]
    pub(crate) fn accept(
        session: &ExecSession,
        admitted: Admitted,
        store: &'s St,
        scope: StoreScope,
        peer: proto::InstanceRef,
        timeouts: Timeouts,
        limits: &EngineLimits,
        entropy: E,
        at: Instant,
    ) -> Result<Self, PutRefused> {
        Self::accept_with(
            session, admitted, store, scope, peer, timeouts, limits, entropy, at, None, None, None,
        )
    }

    /// [`Self::accept`] with the PUT's record sealer (WP-M0-20 4c slice 2b): `Some` exactly for a whole PUT into an
    /// encrypted bucket of a `provider-cp-011` build, whose session then seals every record
    /// (`PutSession::begin_sealed`, never inline); `None` is [`Self::accept`].
    ///
    /// S4.8 task 3: `codec` is `Some` exactly for a whole PUT into a compressed bucket of a `provider-cp-010` build,
    /// whose session then compresses every record (`PutSession::begin_compressed`, never inline).
    ///
    /// S4.9 slice 1: `dedup` is `Some` exactly for a whole PUT into a dedup bucket of a `provider-cp-009` build, whose
    /// session then fingerprints every record and reuses a pinned identical one (`PutSession::begin_deduped`).
    ///
    /// # Errors
    /// As [`Self::accept`]; a sealer or a codec for an UploadPart, or both together, or dedup with either or with a
    /// part, is refused (`ERR_UNSUPPORTED`) before anything is written.
    #[allow(clippy::too_many_arguments, reason = "the stream's inputs, one each")]
    pub(crate) fn accept_with(
        session: &ExecSession,
        admitted: Admitted,
        store: &'s St,
        scope: StoreScope,
        peer: proto::InstanceRef,
        timeouts: Timeouts,
        limits: &EngineLimits,
        mut entropy: E,
        at: Instant,
        sealer: Option<Box<dyn RecordSealer + 's>>,
        codec: Option<std::sync::Arc<dyn nv_stx_object_io::pipeline::codec::RecordCodec>>,
        dedup: Option<DedupBegin<'s>>,
    ) -> Result<Self, PutRefused> {
        let (generation, declared_len, part, metadata, expected_head, if_none_match_any) =
            match &admitted.target {
                AdmittedTarget::Put {
                    generation,
                    declared_len,
                    metadata,
                    expected_head,
                    if_none_match_any,
                } => (
                    *generation,
                    *declared_len,
                    None,
                    metadata.clone(),
                    *expected_head,
                    *if_none_match_any,
                ),
                // a part stores no metadata (the version's comes at Complete)
                AdmittedTarget::Part {
                    generation,
                    declared_len,
                    upload_id,
                    part_number,
                    checksum_alg,
                } => (
                    *generation,
                    *declared_len,
                    Some((*upload_id, *part_number, *checksum_alg)),
                    PutMetadata::default(),
                    None,
                    false,
                ),
                _ => return Err(internal(PutCheck::Engine)),
            };
        // WP-D2-02 slice 2 (SEAM-16 §3.10 merge rule): a client never writes a binding's namespace, on every PUT, with
        // or without a bound gate: otherwise a client could forge what reads as a gate's annotation. Refused before any
        // byte is staged, as an invalid name (S3 InvalidArgument)
        if metadata
            .user_metadata
            .iter()
            .any(|(n, _)| n.starts_with(PLUGIN_METADATA_PREFIX))
        {
            return Err(refusal(
                PutCheck::ReservedMetadata,
                RpcStatus::Failed,
                code(dm::DM_INVALID_NAME),
                false,
            ));
        }
        let pass = admitted
            .stage_pass
            .ok_or_else(|| internal(PutCheck::Engine))?;
        let guard_digest = admitted.capability.body().guard_digest;
        let ctx = admitted.ctx;
        let (bucket, key) = match (ctx.bucket(), ctx.object()) {
            (Some(b), Some(ObjectTarget::Unresolved { key, .. })) => (b.bucket, key.clone()),
            _ => return Err(internal(PutCheck::Engine)),
        };
        let part = part.map(|(upload_id, part_number, checksum_alg)| PartBinding {
            upload_id,
            part_number,
            wire: px::PartTarget {
                bucket: bucket.as_bytes().to_vec(),
                key: key.as_bytes().to_vec(),
                upload_id: upload_id.as_bytes().to_vec(),
                part_number: u32::from(part_number),
                declared_len: Some(declared_len),
                generation: generation.as_bytes().to_vec(),
                checksum_alg,
                // S5.12 step 2b: never kept here; the part's writer is the admission's opened holding (`writer`)
                lock_token: Vec::new(),
            },
        });
        // SEAM-05 INV-IO-54: the PUT generation is adopted from PutTarget.generation; storage mints none. A part's is
        // PartTarget.generation, which its marker names and no version is published under
        let req = PutRequest {
            bucket,
            key,
            len: declared_len,
            // SEAM-05 INV-IO-07: (S3 If-None-Match) PutTarget field 11, held by the publication's G3 in W6 (a part
            // publishes no version and carries none); every early answer waits for it (`conditional` is not None)
            conditional: if if_none_match_any {
                PutCondition::IfNoneMatchAny
            } else {
                PutCondition::None
            },
            generation,
            metadata,
            // SEAM-05 INV-IO-07: (S4.7 folder ACL slice B) the lb's PutTarget pin, held by the publication's G3 HeadIs
            // on the head it reads for update in W6 (a part publishes no version and carries none)
            expected_head,
        };
        let engine = |e: NvStxError| refusal(PutCheck::Engine, engine_status(&e), e, false);
        // q79 C7 (XO ruling of 13 November 2026): a part of more than one page's records is admitted; its commit stages
        // its leaf pages under an Interior root (two syncs), unless q79 C8b's `object_meta_one_sync_chained` holds it as a
        // chain (`defer_for_bench`; the key is on by default since C10).
        // One whose leaves would not fit one Interior root (`MAX_PART_LEAVES`, far above S3's 5 GiB part) is refused
        // here, before any byte, rather than by its commit's guard after every record is written
        if part.is_some() && !part_leaves_admitted(declared_len, limits) {
            return Err(engine(code(err::ERR_UNSUPPORTED)));
        }
        let minted = |e: DomainError| engine(NvStxError::from(e));
        let commit_id = ids::mint::<Storage, CommitKind>(&mut entropy).map_err(minted)?;
        let manifest_id = ids::mint::<Storage, ManifestKind>(&mut entropy).map_err(minted)?;
        let lease = ids::mint::<Storage, StagingLeaseKind>(&mut entropy).map_err(minted)?;
        // B4: a whole PUT of at most 128 KiB carries its body inline in its version (no record write, no fdatasync:
        // it is durable with the publication's commit); a part is always written as records
        let mut ingest = match (sealer, codec) {
            // S4.9 slice 1: dedup with encryption, compression or a part is not served (slice 2's and later)
            _ if dedup.is_some() && part.is_some() => Err(code(err::ERR_UNSUPPORTED)),
            (Some(_), _) | (_, Some(_)) if dedup.is_some() => Err(code(err::ERR_UNSUPPORTED)),
            // SEAM-05 INV-IO-09: a dedup bucket's records are fingerprinted, and an identical pinned record reused
            (None, None) if dedup.is_some() => match dedup {
                Some(d) => PutSession::begin_deduped(
                    &ctx,
                    store,
                    scope,
                    &req,
                    limits,
                    lease,
                    d.fingerprinter,
                    d.lookup,
                ),
                None => Err(code(err::ERR_INTERNAL)),
            },
            // S4.8 task 3: compression with encryption, and a compressed part, are not served
            (Some(_), Some(_)) => Err(code(err::ERR_UNSUPPORTED)),
            (None, Some(_)) if part.is_some() => Err(code(err::ERR_UNSUPPORTED)),
            // SEAM-05 INV-IO-09: a compressed bucket's body is compressed record by record, never inline
            (None, Some(codec)) => {
                PutSession::begin_compressed(&ctx, store, scope, &req, limits, lease, codec)
            }
            (sealer, None) => match sealer {
                // WP-M0-20 4c slice 2b: multipart into an encrypted bucket is not served
                Some(_) if part.is_some() => Err(code(err::ERR_UNSUPPORTED)),
                // SEAM-05 INV-IO-09: an encrypted body is sealed record by record, never inline as plaintext
                Some(sealer) => {
                    PutSession::begin_sealed(&ctx, store, scope, &req, limits, lease, sealer)
                }
                None if part.is_some() => {
                    PutSession::begin(&ctx, store, scope, &req, limits, lease)
                }
                None => PutSession::begin_object(&ctx, store, scope, &req, limits, lease),
            },
        }
        .map_err(engine)?;
        // q143 = B (16 November 2026): the whole-body SHA-256 is opt-in, and the permit form is the signal. A SHA-256
        // permit (a signed payload, a SHA-256 checksum trailer, COPY, UploadPart, a direct PUT) is matched against it
        // (G12), so the session hashes every byte. A CRC-32C permit needs none: the session hashes only while its
        // running total is within the inline and one-stripe bound, so inline and one-stripe EC bodies keep it.
        // `set_pre_publish` turns it back on for a gated PUT, whose receipt binds it
        if admitted.digest_alg == nv_stx_rpc::exec::DIGEST_CRC32C {
            ingest.bound_whole_digest();
        }
        let local = session.local;
        let exec = px::ExecutionRef {
            worker: local.instance.id.as_bytes().to_vec(),
            instance_generation: local.instance.generation.get(),
            execution_generation: admitted.execution.get(),
        };
        let p = ctx.profile();
        let wire_scope = proto::EnvelopeScope {
            tenant: ctx.scope().tenant.as_bytes().to_vec(),
            namespace: ctx.scope().namespace.as_bytes().to_vec(),
            profile_id: p.profile_id.as_bytes().to_vec(),
            profile_version: p.profile_version.get(),
            policy_generation: ctx.policy_generation().get(),
            namespace_epoch: ctx.fencing().namespace_epoch.get(),
            storage_format_version: u32::from(ctx.storage_format().0),
        };
        let worker = WorkerPut::new(
            wire_scope,
            exec.clone(),
            commit_id.as_bytes().to_vec(),
            peer,
            timeouts,
            ms(session, at),
        )
        .with_digest_alg(admitted.digest_alg);
        Ok(Self {
            ctx,
            req,
            part,
            token: admitted.token,
            guard_digest,
            pass: Some(pass),
            execution: admitted.execution,
            exec,
            commit_id,
            manifest_id,
            placement: admitted.placement,
            worker,
            received_crc32c: 0,
            stream: ingest.stream(),
            written: Vec::new(),
            written_copies: Vec::new(),
            publish_began: false,
            lease,
            quota: None,
            quota_reservation: None,
            #[cfg(feature = "data-path")]
            quota_hold: None,
            writer: admitted.writer,
            ingest: Some(ingest),
            ready: None,
            entropy,
            outcome: Outcome::Pending,
            #[cfg(feature = "data-path")]
            object_meta: None,
            #[cfg(feature = "data-path")]
            deferring: false,
            #[cfg(feature = "data-path")]
            deferring_last: false,
            chain_ids: Vec::new(),
            #[cfg(feature = "data-path")]
            coded: false,
            #[cfg(feature = "data-path")]
            deferred: None,
            #[cfg(feature = "data-path")]
            reserve: None,
            publish_first: false,
            #[cfg(feature = "data-path")]
            mark_durable: false,
            #[cfg(feature = "data-path")]
            mark_written: false,
            #[cfg(feature = "data-path")]
            pre_publish: None,
            #[cfg(feature = "data-path")]
            put_inspect: None,
            #[cfg(feature = "data-path")]
            part_ready: None,
            #[cfg(feature = "data-path")]
            prior: Vec::new(),
            #[cfg(feature = "data-path")]
            copies_check: None,
            #[cfg(feature = "data-path")]
            bound_copies: false,
            #[cfg(feature = "data-path")]
            conditional_one_sync: None,
            #[cfg(feature = "data-path")]
            dedup_one_sync: None,
            #[cfg(feature = "data-path")]
            dedup_held: false,
            #[cfg(feature = "data-path")]
            hook_audit: None,
            points: PhaseSet::EMPTY,
        })
    }

    /// S4.32 S5: `check` is this cross-server copied PUT's W6 re-check (DESIGN §3.5 rule 2), given each record's
    /// receipt and its copies; it runs once every copy is durable, before the publication opens, and a refusal abandons
    /// the PUT retryable (`IO_ADMISSION_REJECTED` with Retry-After) with nothing published.
    #[cfg(feature = "data-path")]
    pub(crate) fn set_copies_check(&mut self, check: CopiesCheck<'s>) {
        self.copies_check = Some(check);
    }

    /// S4.32 S5 part 3 (item 1): `bound` is whether this PUT's W1 placement is bound copies (C3, D2;
    /// `ResolvedPlacement::bound_copies`). A bound PUT never answers one-sync over a versioned bucket: its permit view
    /// at commit time is read again for the bucket's versioning ([`Self::permit_early_with`]).
    #[cfg(feature = "data-path")]
    pub(crate) fn set_bound_copies(&mut self, bound: bool) {
        self.bound_copies = bound;
    }

    /// S6.21 gap 3e (SEAM-05 owner condition 1): `gate` is the start's `BenchAck` when `object_meta_one_sync_conditional`
    /// AND one-sync AND a single-holder start (`BenchAck::conditional_one_sync`) hold at admit, before
    /// [`Self::defer_for_bench`]; `None` otherwise. Only then may a whole PutObject with `If-None-Match: *` be held and
    /// answered one-sync; its decision is taken at its answer under the key writer's fence (`route_put::bench_permit`),
    /// where the single-holder state is read again ([`Self::still_single_holder`]). `If-Match` never reaches storage on
    /// a PutObject (CP-021 refuses it 501), so it is never one-sync.
    #[cfg(feature = "data-path")]
    pub(crate) fn set_conditional_one_sync(
        &mut self,
        gate: Option<Arc<super::bench_ack::BenchAck>>,
    ) {
        self.conditional_one_sync = gate;
    }

    /// S6.21 gap 3f(i) A (SEAM-05 owner ruling of 23 November 2026): `gate` is the start's `BenchAck` when
    /// `object_meta_one_sync_dedup_miss` AND one-sync AND a single-holder start (`BenchAck::dedup_miss_one_sync`) hold at
    /// admit, before [`Self::defer_for_bench`]; `None` otherwise. Only then may a whole, unconditional PutObject into a
    /// dedup bucket (no compression, no encryption) be held for the all-miss decision; the single-holder state is read
    /// again at its answer ([`Self::dedup_miss_still_open`]).
    #[cfg(feature = "data-path")]
    pub(crate) fn set_dedup_one_sync(&mut self, gate: Option<Arc<super::bench_ack::BenchAck>>) {
        self.dedup_one_sync = gate;
    }

    /// S6.21 gap 3f(i) A: whether the start is still single-holder with the dedup-miss key on, read again at the
    /// answer, not only at admit (as gap 3e's [`Self::still_single_holder`]: `BenchAck::demote_lifted` can clear it while
    /// the body streams). A PUT with no gate never answers a dedup body one-sync.
    #[cfg(feature = "data-path")]
    fn dedup_miss_still_open(&self) -> bool {
        self.dedup_one_sync
            .as_ref()
            .is_some_and(|ack| ack.dedup_miss_one_sync())
    }

    /// S6.21 gap 3f(i) A: whether this PUT's bucket selects dedup.
    fn dedup_bucket(&self) -> bool {
        self.ctx
            .bucket()
            .is_some_and(|b| !matches!(b.deduplication, nv_stx_types::profile::Selection::None))
    }

    /// S6.21 gap 3f(i) A (SEAM-05 owner condition 1, "counted"): a dedup PUT held for the all-miss decision whose body
    /// ended without its held carrier (a hit, a failed lookup or a key change released the hold) takes two-sync; counted
    /// once per PUT on the start's `BenchAck`.
    #[cfg(feature = "data-path")]
    pub(crate) fn count_dedup_two_sync(&mut self) {
        if std::mem::take(&mut self.dedup_held)
            && let Some(ack) = self.dedup_one_sync.as_ref()
        {
            ack.dedup_two_sync();
        }
    }

    /// S6.21 gap 3e: whether this PUT's precondition admits a one-sync answer: none, or `If-None-Match: *` on a whole
    /// PutObject with [`Self::set_conditional_one_sync`] given a gate.
    fn one_sync_condition(&self) -> bool {
        match self.req.conditional {
            PutCondition::None => true,
            #[cfg(feature = "data-path")]
            PutCondition::IfNoneMatchAny => {
                self.conditional_one_sync.is_some() && self.part.is_none()
            }
            _ => false,
        }
    }

    /// S6.21 gap 3e (the SEAM-05 owner's ruling on review M1, a HIGH): whether the start is still single-holder with
    /// the conditional key on, read again at the decision, not only at admit. `BenchAck::demote_lifted` (a second
    /// member, a drain, a process fallback) can clear it while the body streams; a conditional PUT decided after that is
    /// never answered one-sync. A PUT with no gate never decides one-sync.
    #[cfg(feature = "data-path")]
    fn still_single_holder(&self) -> bool {
        self.conditional_one_sync
            .as_ref()
            .is_some_and(|ack| ack.conditional_one_sync())
    }

    /// S6.21 gap 3e: whether this PUT is a conditional one, answered one-sync only after its decision under the key
    /// writer's fence (`route_put::bench_permit`, `bench_ack::fence_conditional`).
    pub(crate) fn decides_condition(&self) -> bool {
        matches!(self.req.conditional, PutCondition::IfNoneMatchAny)
    }

    /// S6.21 gap 3e (SEAM-05 owner condition 4): the head this PUT's carrier records it was decided against:
    /// `ExpectAbsent` for `If-None-Match: *`, `None` for an unconditional PUT. (`If-Match` is never held.)
    #[cfg(feature = "data-path")]
    fn meta_condition(&self) -> Option<nv_stx_format::object_meta::MetaCondition> {
        match self.req.conditional {
            PutCondition::IfNoneMatchAny => {
                Some(nv_stx_format::object_meta::MetaCondition::ExpectAbsent)
            }
            _ => None,
        }
    }

    /// S4.32 S5: whether the W6 re-check, when one is set, holds over `receipts` and `copies` (always, without one).
    #[cfg(feature = "data-path")]
    fn copies_hold(
        &self,
        receipts: &[nv_stx_encoded_store::receipt::DurabilityReceipt],
        copies: Option<&nv_stx_object_io::pipeline::ec::CopyRows>,
    ) -> bool {
        self.copies_check
            .as_ref()
            .is_none_or(|c| c(receipts, copies))
    }

    /// S4.32 S5: the refusal of a PUT whose W6 re-check failed: retryable, never an ack on fewer copies.
    #[cfg(feature = "data-path")]
    fn protection_refused(&mut self) -> PutRefused {
        let r = refusal(
            PutCheck::Protection,
            RpcStatus::Failed,
            NvStxError::builder(nv_stx_errors::io::IO_ADMISSION_REJECTED)
                .retry_after(super::cross_server::REFUSE_RETRY_AFTER_S * 1000)
                .build(),
            false,
        );
        self.abandon(r)
    }

    /// WP-D2-02 slice 2: runs `gate` as this PUT's `object.pre-publish` at W5 (SEAM-16 §3.9 0x0006).
    #[cfg(feature = "data-path")]
    pub(crate) fn set_pre_publish(&mut self, gate: Option<super::pre_publish::PrePublishGate>) {
        // Rule (SEAM-16 pre-publish receipt binds the whole SHA-256: forced on, q143)
        if gate.is_some()
            && let Some(ingest) = self.ingest.as_mut()
            && let Err(e) = ingest.need_whole_digest()
        {
            // called before any window, so never; the session is failed and the PUT is refused at its first byte
            tracing::error!(err.code = %e.code(), "exec: a gated PUT's whole digest could not be turned on");
        }
        self.pre_publish = gate;
    }

    /// WP-D2-03 task 3: runs `gate` as this PUT's `put.inspect` on its first window at W2 (SEAM-16 §3.9 0x0002).
    #[cfg(feature = "data-path")]
    pub(crate) fn set_put_inspect(&mut self, gate: Option<super::pre_publish::PrePublishGate>) {
        self.put_inspect = gate;
    }

    /// WP-D2-03 task 3: runs `gate` as this UploadPart's `multipart.part-ready` before its part commit (SEAM-16 §3.9
    /// 0x0004).
    #[cfg(feature = "data-path")]
    pub(crate) fn set_part_ready(&mut self, gate: Option<super::pre_publish::PrePublishGate>) {
        self.part_ready = gate;
    }

    /// S3.3 G6: the whole PUT's required earlier gates ([`super::receipts::PriorGate`]). Their receipts bind the
    /// candidate's whole SHA-256, so it is turned on as for a pre-publish gate (q143).
    #[cfg(feature = "data-path")]
    pub(crate) fn set_prior_gates(&mut self, prior: Vec<super::receipts::PriorGate>) {
        if !prior.is_empty()
            && let Some(ingest) = self.ingest.as_mut()
            && let Err(e) = ingest.need_whole_digest()
        {
            // called before any window, so never; the session is failed and the PUT is refused at its first byte
            tracing::error!(err.code = %e.code(), "exec: a gated PUT's whole digest could not be turned on");
        }
        self.prior = prior;
    }

    /// S3.3 G6: `put.inspect` continued on this whole PUT having been shown `inspected` bytes; its receipt is minted at
    /// W5. A gate the bucket's plan does not require records nothing.
    #[cfg(feature = "data-path")]
    fn inspected(&mut self, inspected: usize) {
        if let Some(p) = self
            .prior
            .iter_mut()
            .find(|p| p.hook.name() == "put.inspect")
        {
            p.answered = Some(u64::try_from(inspected).unwrap_or(u64::MAX));
        }
    }

    /// S3.7 task 4b: hands this PUT's W5 `object.pre-publish` refusal to `sink` as `ext.hook.denied`.
    #[cfg(feature = "data-path")]
    pub(crate) fn set_hook_audit(&mut self, sink: Option<Arc<dyn super::hook_denied::DenialSink>>) {
        self.hook_audit = sink;
    }

    /// S5.9 task 7: arms `points` (the port's [`Publish::phase_points`] for this stream's key), before W1.
    #[cfg_attr(
        not(feature = "data-path"),
        allow(dead_code, reason = "the PUT arm (route_put) is a data-path module")
    )]
    pub(crate) fn set_phase_points(&mut self, points: PhaseSet) {
        self.points = points;
    }

    /// SEAM-05 §3.29 `io.w1.after_reserve`, run by the PUT arm after its W1 step (the reserve taken, or skipped for an
    /// unlimited bucket or a part).
    ///
    /// # Errors
    /// The failpoint's refusal, when it is armed for this stream; the stream is then abandoned.
    #[cfg_attr(
        not(feature = "data-path"),
        allow(dead_code, reason = "the PUT arm (route_put) is a data-path module")
    )]
    pub(crate) fn after_reserve(&mut self) -> Result<(), PutRefused> {
        self.phase_point(Wp::AfterReserve)
    }

    /// S5.9 task 7: `p`, when armed for this stream, refuses it here (nothing published, no commit attempted) through
    /// the stream's normal abandonment; otherwise nothing.
    fn phase_point(&mut self, p: Wp) -> Result<(), PutRefused> {
        if !self.points.has(p) {
            return Ok(());
        }
        Err(self.phase_point_hit(p))
    }

    /// [`Self::phase_point`]'s refusal of an armed `p`: the stream abandoned.
    fn phase_point_hit(&mut self, p: Wp) -> PutRefused {
        let e = phase_point::hit(p);
        let r = refusal(PutCheck::Failpoint, engine_status(&e), e, false);
        self.abandon(r)
    }

    /// The `Accepted` body (D9-4 adds `windows` and `payload_bind`).
    /// The staging lease this request's records carry; no record is written before `accept` returns.
    pub(crate) fn staging_lease(&self) -> StagingLeaseId {
        self.lease
    }

    /// S6.18: the records the engine writes per `fdatasync` for this PUT (`PutSession::batch`); 1 before `accept`.
    pub(crate) fn ingest_batch(&self) -> usize {
        self.ingest.as_ref().map_or(1, PutSession::batch)
    }

    /// S6.27: stripes this PUT's records over the node's pools (`PutSession::set_stripe`, which applies it only to a
    /// multi-record PUT written as records, never to a held one); called right after `accept` and the bench hold,
    /// before any window. Whether it applies.
    ///
    /// # Errors
    /// The session's refusal of a plan that is not this request's own.
    pub(crate) fn set_stripe(
        &mut self,
        plan: nv_stx_object_io::pipeline::put::StripePlan<'s>,
    ) -> Result<bool, NvStxError> {
        match self.ingest.as_mut() {
            Some(ingest) => ingest.set_stripe(&self.ctx, plan),
            None => Ok(false),
        }
    }

    /// S4.12b C2b-2: the manifest-auth authenticator this PUT's coded stripes' descriptors are tagged with
    /// (`PutSession::set_descriptor_auth`); only after [`Self::set_ec`] applied. Whether it was taken.
    #[cfg(feature = "data-path")]
    pub(crate) fn set_descriptor_auth(
        &mut self,
        auth: std::sync::Arc<dyn nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth>,
    ) -> bool {
        self.ingest
            .as_mut()
            .is_some_and(|ingest| ingest.set_descriptor_auth(auth))
    }

    /// S4.12 slice 1: writes this PUT as erasure-coded stripes (`PutSession::set_ec`, which applies it only to a whole
    /// body of `n × k` records, S4.12b A2 over one page too, never to a held, chained or striped one); called right after
    /// `accept` and the bench hold, before any window and before [`Self::set_stripe`]. Whether it applies.
    ///
    /// # Errors
    /// The session's refusal of a plan that is not this request's own.
    #[cfg(feature = "data-path")]
    pub(crate) fn set_ec(
        &mut self,
        plan: nv_stx_object_io::pipeline::ec::EcPlan<'s>,
    ) -> Result<bool, NvStxError> {
        let on = match self.ingest.as_mut() {
            Some(ingest) => ingest.set_ec(&self.ctx, plan)?,
            None => false,
        };
        self.coded |= on;
        // q79 slice 4 (review MED on #2182): the ingest dropped a last-record hold taken at admit, so this PUT is
        // erasure-coded with its parity and never held one-sync
        if on && self.deferring_last {
            self.deferring = false;
            self.deferring_last = false;
        }
        // S4.12b A2: a coded body over one page writes nothing on its stream (its stripes go to each pool's shared lane),
        // so it has no stream segment to name or reclaim when it ends (`stream_release`); its abandoned records are
        // orphans for CP-017's sweep, as a one-page coded PUT's are
        if on {
            self.stream = self.ingest.as_ref().and_then(PutSession::stream);
        }
        Ok(on)
    }

    /// Rob q125: writes this PUT's records as `m + 1` full copies (`PutSession::set_copies`, which applies it only to a
    /// session that writes records, never to an inline, empty, held, coded or striped one); called after
    /// [`Self::set_ec`] declined, before any window and instead of [`Self::set_stripe`]. Whether it applies.
    ///
    /// # Errors
    /// The session's refusal of a plan that is not this request's own.
    #[cfg(feature = "data-path")]
    pub(crate) fn set_copies(
        &mut self,
        plan: nv_stx_object_io::pipeline::ec::CopyPlan<'s>,
    ) -> Result<bool, NvStxError> {
        let on = match self.ingest.as_mut() {
            Some(ingest) => ingest.set_copies(&self.ctx, plan)?,
            None => false,
        };
        // a copied PUT is never answered early, so it never holds an early place either
        self.coded |= on;
        Ok(on)
    }

    /// Rob q125: whether this PUT writes any record (not an inline or empty body), so needs copies under the EC layout.
    pub(crate) fn writes_records(&self) -> bool {
        self.ingest.as_ref().is_some_and(PutSession::writes_records)
    }

    pub(crate) fn accepted(&self) -> px::Accepted {
        px::Accepted {
            exec: Some(self.exec.clone()),
            commit_id: self.commit_id.as_bytes().to_vec(),
            ..px::Accepted::default()
        }
    }

    /// The stream's commit.
    pub(crate) fn commit_id(&self) -> CommitId {
        self.commit_id
    }

    /// SEAM-21 slice 2 W1 (R3, R6), after `accept` and before `Accepted`: the PUT's `logical_total_bytes` decision for
    /// its bucket, through `publisher` (one CP-019 transaction when it reserves). `pending` is the bucket's in-process
    /// admitted bytes; `local` asks for an in-process admission (a one-sync candidate). A part reserves nothing: its
    /// Complete is charged (R7, F8). The reservation and its transaction's `CommitId` are minted here (pilot
    /// allocation of 0x00B0 to the storage kernel).
    ///
    /// # Errors
    /// A [`PutRefused`], the stream then abandoned with nothing written: `ADM_QUOTA_EXCEEDED` (FAILED, 403
    /// QuotaExceeded) when the PUT's growth does not fit; an ID-mint failure; the store's failure class. An ambiguous
    /// W1 commit is answered `MD_AUTHORITY_UNAVAILABLE` (the PUT is definitely not published) and its reservation,
    /// if it landed, is released with the others ([`Self::release_quota`]).
    /// SEAM-21 R1/R6: whether this PUT's bucket has a finite `logical_total_bytes` ceiling (a multipart part never
    /// reserves). A bucket `ceilings` read as unlimited less than its TTL before `now` answers `false` with no probe;
    /// any other bucket is probed and the reading stored. A failed probe is not stored and answers `true`, so the
    /// caller takes the reserve, which fails closed.
    pub(crate) async fn quota_limited<Pb: Publish>(
        &self,
        publisher: &Pb,
        ceilings: &QuotaCeilingCache,
        now: std::time::Instant,
    ) -> bool {
        if self.part.is_some() {
            return false;
        }
        let key = self.read_scope();
        // SEAM-21 INV-ADM-01: (R2) only "unlimited" is served from the cache; a limited bucket's decision is the reserve's own
        // transaction, which re-reads the authoritative ceiling
        if ceilings.fresh_unlimited(key, now) {
            return false;
        }
        match publisher.quota_ceiling(&self.ctx, self.req.bucket).await {
            Ok(ceiling) => {
                ceilings.store(key, ceiling, now);
                ceiling.is_some()
            }
            Err(_) => true,
        }
    }

    pub(crate) async fn reserve_quota<Pb: Publish>(
        &mut self,
        publisher: &Pb,
        pending: u64,
        local: bool,
    ) -> Result<Option<QuotaCommit>, PutRefused> {
        if self.part.is_some() {
            return Ok(None);
        }
        let minted = ids::mint::<Storage, ReservationKind>(&mut self.entropy)
            .and_then(|r| Ok((r, ids::mint::<Storage, CommitKind>(&mut self.entropy)?)));
        let (reservation, commit_id) = match minted {
            Ok(v) => v,
            Err(e) => return Err(self.abandon(quota_refusal(NvStxError::from(e)))),
        };
        let req = ReserveRequest {
            ctx: &self.ctx,
            put: &self.req,
            anchor: self.commit_id,
            reservation,
            commit_id,
            pending,
            local,
        };
        match publisher.quota_reserve(&req).await {
            Ok(q) => {
                if let Some(QuotaCommit {
                    mode:
                        QuotaMode::Reserved {
                            reservation: Some(r),
                            ..
                        },
                    ..
                }) = q
                {
                    self.quota_reservation = Some(r);
                }
                self.quota = q;
                Ok(q)
            }
            Err(e) if e.effect() == Effect::Unknown => {
                // F7: the reservation may have landed; the PUT ends here unpublished, so it is released with the rest
                tracing::warn!(code = %e.code(), "exec put: the W1 quota commit is ambiguous; the PUT is refused");
                self.quota_reservation = Some(reservation);
                Err(self.abandon(refusal(
                    PutCheck::Quota,
                    RpcStatus::AuthorityUnavailable,
                    code(md::MD_AUTHORITY_UNAVAILABLE),
                    false,
                )))
            }
            Err(e) => Err(self.abandon(quota_refusal(e))),
        }
    }

    /// SEAM-21 slice 2 R5: returns the durable reservation of a PUT that ended without committing (refused, aborted,
    /// cancelled). The caller never calls it for an unresolved publication (`IO_COMMIT_AMBIGUOUS`): its holder is not
    /// fenced. The release fences the PUT's publication (its marker `Abandoned`), a `Committed` marker makes it a
    /// no-op, and a failure only logs (the bytes stay counted: over, never under; F7).
    pub(crate) async fn release_quota<Pb: Publish>(&mut self, publisher: &Pb) {
        let Some(reservation) = self.quota_reservation.take() else {
            return;
        };
        let commit_id = match ids::mint::<Storage, CommitKind>(&mut self.entropy) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = ?e, "exec put: no ID for the quota release; the reservation stays counted");
                return;
            }
        };
        let req = ReleaseRequest {
            ctx: &self.ctx,
            put: &self.req,
            anchor: self.commit_id,
            reservation,
            commit_id,
        };
        match publisher.quota_release(&req).await {
            Ok(r) => tracing::debug!(outcome = ?r, "exec put: quota reservation released"),
            Err(e) => tracing::warn!(
                code = %e.code(),
                "exec put: a quota reservation was not released; it stays counted"
            ),
        }
    }

    /// R6: counts this PUT's declared length in its bucket's in-process `pending` total (the caller holds `gate`'s
    /// lock, as `pending`) until its publication ends.
    #[cfg(feature = "data-path")]
    pub(crate) fn hold_quota(&mut self, gate: &Arc<std::sync::Mutex<u64>>, pending: &mut u64) {
        self.quota_hold = Some(super::bench_ack::QuotaHold::take(
            gate,
            pending,
            self.req.len,
        ));
    }

    /// The W1 decision.
    #[cfg_attr(
        not(any(test, feature = "data-path")),
        allow(dead_code, reason = "read by the bench arm and the tests")
    )]
    pub(crate) fn quota(&self) -> Option<QuotaCommit> {
        self.quota
    }

    /// The F2 outcome.
    pub(crate) fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// The stream's `WorkerPut` state.
    pub(crate) fn state(&self) -> PutState {
        self.worker.state()
    }

    /// Abandons the candidate after `on_permit` passed (or on an engine failure), so that nothing publishes it.
    fn abandon(&mut self, r: PutRefused) -> PutRefused {
        // general abandon owed to SEAM-08 rpc Publishing follow-up (lane nv-stx)
        let _ = self.worker.fenced();
        self.ingest = None;
        self.outcome = Outcome::Resolved;
        r
    }

    /// `WorkerPut` abandoned the stream itself.
    fn abandoned_by_worker(&mut self, reason: AbandonReason) -> PutRefused {
        self.ingest = None;
        self.outcome = Outcome::Resolved;
        abandoned(reason)
    }

    /// One posted window and its bytes.
    ///
    /// # Errors
    /// A byte-rule, order or engine refusal; the stream is then abandoned.
    pub(crate) async fn window(
        &mut self,
        session: &ExecSession,
        posted: &px::WindowPosted,
        bytes: &[u8],
        at: Instant,
    ) -> Result<(), PutRefused> {
        self.window_with(session, posted, WindowBody::Copied(bytes), at)
            .await
    }

    /// S6.27 (`put_zero_copy`): [`Self::window`] for a window held as `Bytes`, a slice of the frame it arrived in
    /// (`posted` carries its fields; its own `window` is unused). The same checks in the same order; the bytes go to
    /// `PutSession::write_shared`, which hands them to the record write as they are (never copied).
    ///
    /// # Errors
    /// As [`Self::window`].
    pub(crate) async fn window_shared(
        &mut self,
        session: &ExecSession,
        posted: &px::WindowPosted,
        bytes: prost::bytes::Bytes,
        at: Instant,
    ) -> Result<(), PutRefused> {
        self.window_with(session, posted, WindowBody::Shared(bytes), at)
            .await
    }

    async fn window_with(
        &mut self,
        session: &ExecSession,
        posted: &px::WindowPosted,
        body: WindowBody<'_>,
        at: Instant,
    ) -> Result<(), PutRefused> {
        let bytes = body.as_slice();
        if self.outcome != Outcome::Pending {
            return Err(out_of_order());
        }
        if u64::try_from(bytes.len()).ok() != Some(u64::from(posted.len)) {
            let r = refusal(
                PutCheck::Payload,
                RpcStatus::PayloadInvalid,
                code(dm::DM_MALFORMED_ENCODING),
                false,
            );
            return Err(self.abandon(r));
        }
        if let PutStep::Abandon(reason) = self.worker.on_window(posted, ms(session, at)) {
            return Err(self.abandoned_by_worker(reason));
        }
        // on_window held the offset to the bytes received so far, so the combine follows posting order: a dropped,
        // duplicated or reordered window changes it (SEAM-08 bit 18)
        self.received_crc32c =
            crc32c_combine(self.received_crc32c, posted.crc32c, u64::from(posted.len));
        // io.w2.mid_stream (SEAM-05 §3.29): a window after the first (on_window held its offset to the bytes already
        // received, so a non-zero one follows at least one received window), before it is written
        if posted.logical_offset > 0 {
            self.phase_point(Wp::MidStream)?;
        }
        // WP-D2-03 task 3, W2 (SEAM-16 §3.9 0x0002, M1 bounded inspection): a whole PUT's first window goes to the bed's
        // put.inspect gate before it is staged; a veto or a failure abandons the PUT with nothing published
        #[cfg(feature = "data-path")]
        if let (0, None, Some(g)) = (posted.logical_offset, &self.part, self.put_inspect.as_ref()) {
            let eos = u64::from(posted.len) == self.req.len;
            if let Err((status, c)) = super::put_inspect::run(g, &self.ctx, &self.req, bytes, eos) {
                let r = refusal(PutCheck::PutInspect, status, code(c), false);
                return Err(self.abandon(r));
            }
            if !g.optional {
                self.inspected(bytes.len());
            }
        }
        let Some(ingest) = self.ingest.as_mut() else {
            let r = internal(PutCheck::Order);
            return Err(self.abandon(r));
        };
        let written = match body {
            WindowBody::Copied(b) => ingest.write(b, &mut Minted(&mut self.entropy)).await,
            WindowBody::Shared(b) => ingest.write_shared(b, &mut Minted(&mut self.entropy)).await,
        };
        // io.w4.after_local_receipt (SEAM-05 §3.29): the stream's first record is durable (a window's write returns
        // after its records' fdatasync); an armed stream never gets past its first, so this fires once at most
        let local_durable = !ingest.receipts().is_empty();
        if self.stream.is_some() {
            for r in ingest.receipts() {
                let s = SegmentRef::of(r);
                if !self.written.contains(&s) {
                    self.written.push(s);
                }
            }
            // Rob q125: a copied PUT's stream has segments on every copy pool
            #[cfg(feature = "data-path")]
            for r in ingest.copy_receipts() {
                let s = (r.locator.allocation_id, SegmentRef::of(r));
                if !self.written_copies.contains(&s) {
                    self.written_copies.push(s);
                }
            }
        }
        if let Err(e) = written {
            let r = refusal(PutCheck::Engine, engine_status(&e), e, false);
            return Err(self.abandon(r));
        }
        if local_durable {
            self.phase_point(Wp::AfterLocalReceipt)?;
        }
        Ok(())
    }

    /// (SEAM-04 0.14 §3.18 "Abandoned stream segments") What to release when the PUT ends: `None` for a PUT without a
    /// stream; otherwise the stream and the segments to reclaim. A PUT that completed, or whose publication began
    /// (its outcome may be committed or open), reclaims nothing: metadata may reference its records. Only a PUT
    /// abandoned before publication names its segments.
    pub(crate) fn stream_release(
        &self,
        completed: bool,
    ) -> Option<(StagingLeaseId, &[SegmentRef])> {
        let stream = self.stream?;
        // SEAM-05 INV-IO-23: only unreferenced staging is reclaimed
        if completed || self.publish_began {
            return Some((stream, &[]));
        }
        Some((stream, &self.written))
    }

    /// Rob q125: [`Self::stream_release`] on the copy pool `scope` names (its allocation): the segments this PUT's
    /// copies wrote there, when it was abandoned before its publication.
    pub(crate) fn copy_stream_release(
        &self,
        completed: bool,
        scope: &StoreScope,
    ) -> Option<(StagingLeaseId, Vec<SegmentRef>)> {
        let stream = self.stream?;
        // SEAM-05 INV-IO-23: only unreferenced staging is reclaimed
        if completed || self.publish_began {
            return Some((stream, Vec::new()));
        }
        let allocation = *scope.allocation.as_bytes();
        Some((
            stream,
            self.written_copies
                .iter()
                .filter(|(a, _)| *a == allocation)
                .map(|(_, s)| *s)
                .collect(),
        ))
    }

    /// The lb's `StreamEnd`: the body is complete and every record is durable.
    ///
    /// # Errors
    /// A byte-rule, order or engine refusal; the stream is then abandoned.
    pub(crate) fn stream_end(
        &mut self,
        session: &ExecSession,
        e: &px::StreamEnd,
        at: Instant,
    ) -> Result<(), PutRefused> {
        if self.outcome != Outcome::Pending {
            return Err(out_of_order());
        }
        if let PutStep::Abandon(reason) = self.worker.on_stream_end(e, ms(session, at)) {
            return Err(self.abandoned_by_worker(reason));
        }
        // WP-D2-03 task 3 (XO HIGH, fail closed): a 0-byte whole PUT posts no window, so the gate is shown one empty
        // window here (len 0, the SHA-256 of nothing, end of stream); a veto, a failure or a missing provider abandons
        // it exactly as a non-empty PUT's first window does (INV-EXT-18), never a publish the gate did not see
        #[cfg(feature = "data-path")]
        if let (0, None, Some(g)) = (self.req.len, &self.part, self.put_inspect.as_ref()) {
            if let Err((status, c)) = super::put_inspect::run(g, &self.ctx, &self.req, &[], true) {
                let r = refusal(PutCheck::PutInspect, status, code(c), false);
                return Err(self.abandon(r));
            }
            if !g.optional {
                self.inspected(0);
            }
        }
        let Some(ingest) = self.ingest.take() else {
            let r = internal(PutCheck::Order);
            return Err(self.abandon(r));
        };
        // option (A) 1-sync: the held record, written with its OBJECT_META after the verdict (its manifest is staged
        // then, not here)
        #[cfg(feature = "data-path")]
        let finished = if self.deferring {
            ingest.finish_deferred().map(|(ready, held)| {
                self.deferred = held;
                ready
            })
        } else {
            ingest.finish()
        };
        #[cfg(not(feature = "data-path"))]
        let finished = ingest.finish();
        match finished {
            Ok(ready) => self.ready = Some(ready),
            Err(e) => {
                let r = refusal(PutCheck::Engine, engine_status(&e), e, false);
                return Err(self.abandon(r));
            }
        }
        // io.w4.after_local_receipt (SEAM-05 §3.29): a body whose first record became durable only at its end (shorter
        // than a record, or written in one batch); one durable during its windows was refused there
        if self
            .ready
            .as_ref()
            .is_some_and(|r| !r.receipts().is_empty())
        {
            self.phase_point(Wp::AfterLocalReceipt)?;
        }
        #[cfg(feature = "data-path")]
        if self.deferred.is_some() {
            return Ok(());
        }
        // MVP §9 step 4: every receipt is durable (PutSession::write returns after each record's fdatasync)
        // io.w4.after_all_receipts (SEAM-05 §3.29, DataDurable): before the manifest is staged
        self.phase_point(Wp::AfterAllReceipts)?;
        if self.worker.manifest_staged().is_err() {
            let r = internal(PutCheck::Order);
            return Err(self.abandon(r));
        }
        // io.w4.after_manifest_staged (SEAM-05 §3.29, ManifestStaged)
        self.phase_point(Wp::AfterManifestStaged)?;
        Ok(())
    }

    /// The lb's `FinalValidationPermit` (§7.2): [`Self::prepare`], then [`Self::publish_prepared`]. `authority` is a
    /// view read for this permit, of [`Self::read_scope`] (D9 E3: per call, never the admission's and never kept), and
    /// `None` when that read failed. `audit` is the caller's evidence for the `Completed` (D9; never fabricated here);
    /// `committed_at_ns` is the caller's `Last-Modified` time, which D9-4 reads from SEAM-06 trusted time (this layer
    /// reads no clock).
    #[allow(clippy::too_many_arguments, reason = "the permit's inputs, one each")]
    pub(crate) async fn permit(
        &mut self,
        session: &ExecSession,
        authority: AuthoritySource<'_>,
        p: &px::FinalValidationPermit,
        audit: px::AuditEvidence,
        committed_at_ns: i64,
        publisher: &impl Publish,
        at: Instant,
    ) -> PutAnswer {
        match self.prepare(session, authority, p, at) {
            Ok(Some(prepared)) => {
                self.publish_prepared(prepared, audit, committed_at_ns, publisher)
                    .await
            }
            Ok(None) => PutAnswer::Ignored,
            Err(r) => PutAnswer::Refused(r),
        }
    }

    /// The scope a permit's view is read for: the PUT's own namespace and bucket, from its admitted context.
    pub(crate) fn read_scope(&self) -> (NamespaceScope, BucketId) {
        (*self.ctx.scope(), self.req.bucket)
    }

    /// [`Self::permit`] over the bed's CP-019 reads (D9 E3), for the session's peer and its HELLO-verified
    /// `peer_admission`, never the admission's view.
    ///
    /// A PUT (the D36 permit-view fold; SEAM-05 owner ruling (b), SEAM-14 owner ruling (i), 7 November 2026): no view
    /// is read before publication. The re-run (step 3) runs inside each publication attempt over the view that
    /// attempt's own first read round makes ([`super::bed_authority::FoldedView`]: NsPolicy stripe 0 and the
    /// BucketRecord at the attempt's start timestamp), before its first write, again on every conflict retry; the
    /// pass is consumed only when the publication ends. An UploadPart reads one fresh [`ExecReads::view`] of
    /// [`Self::read_scope`] and re-runs before publication, as before (a failed read is passed as `None`: 12).
    #[cfg(feature = "data-path")]
    #[allow(clippy::too_many_arguments, reason = "the permit's inputs, one each")]
    pub(crate) async fn permit_over_reads<S, G>(
        &mut self,
        session: &ExecSession,
        reads: &ExecReads<S, G>,
        peer_admission: AdmissionRef,
        p: &px::FinalValidationPermit,
        audit: px::AuditEvidence,
        committed_at_ns: i64,
        publisher: &impl Publish,
        at: Instant,
    ) -> PutAnswer
    where
        S: PolicyStateStore + Sync,
        G: GuardStandIns + Sync,
    {
        let (scope, bucket) = self.read_scope();
        // a chunked PUT stages its chunks in transactions of their own before the version transaction's first attempt,
        // so its re-run stays before publication (nothing written before a refusal; SEAM-05 owner ruling (b))
        // SEAM-05 INV-IO-04: (S6.29) the records the publication will have, a held record `flush_deferred` turns into a
        // receipt counted, never the receipts so far (16 + a held 17th is chunked: a fold would be refused)
        let records = self.publish_records();
        if self.part.is_none() && chunk_count(records) == 0 {
            let folded = super::bed_authority::FoldedView::new(
                reads,
                &session.peer,
                peer_admission,
                scope,
                bucket,
                self.guard_digest,
            );
            let fold = Fold {
                session,
                at,
                authority: &folded,
            };
            return match self.prepare_steps(session, None, p, at) {
                Ok(Some(prepared)) => {
                    self.publish_folded(prepared, audit, committed_at_ns, publisher, Some(&fold))
                        .await
                }
                Ok(None) => PutAnswer::Ignored,
                Err(r) => PutAnswer::Refused(r),
            };
        }
        // the permit re-run's own view, its own span class (the c1 breakdown found it untimed: about 1.2 ms per PUT)
        let t = super::spans::Timer::start();
        let view = reads
            .view(&session.peer, peer_admission, scope, Some(bucket))
            .await;
        t.end("cp019.permit_view", view.is_ok());
        let view = view.ok();
        // PILOT (D9-4): step 6 over the admitted guard digest, no writer fence, no W1 read (bed_authority::PilotView)
        let pilot = view
            .as_ref()
            .map(|v| super::bed_authority::PilotView::new(v, Some(self.guard_digest)));
        let authority = pilot.as_ref().map(|v| v as &dyn ExecAuthority);
        self.permit(session, authority, p, audit, committed_at_ns, publisher, at)
            .await
    }

    /// The unresolved answer while `publish`'s outcome is open (F2).
    fn unresolved(&self) -> PutRefused {
        refusal(
            PutCheck::Reconcile,
            RpcStatus::OutcomeUnknown,
            commit_ambiguous(self.commit_id),
            false,
        )
    }

    /// Steps 1-4 of §7.2, in the F4 order. `Ok(None)`: the outcome is already resolved and the permit is ignored.
    ///
    /// # Errors
    /// The first refused step; the candidate is abandoned and nothing is published. While a publication's outcome is
    /// open, the unresolved `IO_COMMIT_AMBIGUOUS`, with `WorkerPut` untouched.
    pub(crate) fn prepare(
        &mut self,
        session: &ExecSession,
        authority: AuthoritySource<'_>,
        p: &px::FinalValidationPermit,
        at: Instant,
    ) -> Result<Option<Prepared>, PutRefused> {
        self.prepare_steps(session, Some(authority), p, at)
    }

    /// [`Self::prepare`]; with `step3` `None` (the D36 permit-view fold, a PUT only) the re-run is left to the
    /// publication transaction ([`Self::publish_folded`]), and only the pass's presence is checked here, in step 3's
    /// place.
    fn prepare_steps(
        &mut self,
        session: &ExecSession,
        step3: Option<AuthoritySource<'_>>,
        p: &px::FinalValidationPermit,
        at: Instant,
    ) -> Result<Option<Prepared>, PutRefused> {
        // §21.3 F2: once publish was called, a permit never reaches WorkerPut again
        match self.outcome {
            Outcome::Publishing => return Err(self.unresolved()),
            Outcome::Resolved => return Ok(None),
            Outcome::Pending => {}
        }
        // 1. Before StreamEnd there is no digest yet; WorkerPut answers Order without comparing it. q143 = B: a session
        // that computed no SHA-256 passes None, and a SHA-256 permit against it is refused, never compared with zeros
        let own = self.ready.as_ref().and_then(PutReady::sha256);
        // SEAM-08 INV-RPC-06: the permit verifies under the session key and matches the worker's own digest
        match self.worker.on_permit_with_crc32c(
            p,
            own,
            Some(self.received_crc32c),
            session.permit_key(),
            ms(session, at),
        ) {
            PutStep::PersistVerdict(_) => {}
            PutStep::Abandon(reason) => return Err(self.abandoned_by_worker(reason)),
            PutStep::Continue => {
                self.outcome = Outcome::Resolved;
                return Ok(None);
            }
        }
        // 1b. SEAM-08 INV-RPC-06: the permit names this stream's own target. A PUT takes only a Put permit; a part only
        // a Part permit naming its upload, part number and generation (pilot multipart), checked before part success
        let target = match &self.part {
            None => match p.target.as_ref().and_then(|t| t.kind.as_ref()) {
                Some(px::permit_target::Kind::Put(_)) => Ok(()),
                _ => Err(ExecError::PermitBinding { field: "target" }),
            },
            Some(part) => validate_permit_part(p, &part.wire),
        };
        if let Err(e) = target {
            let r = permit_refusal(e);
            return Err(self.abandon(r));
        }
        // 2. SEAM-05 INV-IO-19: G12, the engine's own length and digest, a second, independent match (D3)
        let verdict = match (
            self.ready.as_ref(),
            <[u8; 16]>::try_from(p.permit_id.as_slice()),
            p.digest.as_ref(),
        ) {
            (Some(ready), Ok(permit_id), Some(d)) if d.alg == nv_stx_rpc::exec::DIGEST_CRC32C => {
                <[u8; 4]>::try_from(d.value.as_slice()).ok().and_then(|c| {
                    ready.verdict_crc32c(
                        self.commit_id,
                        permit_id,
                        p.actual_len,
                        u32::from_be_bytes(c),
                        self.received_crc32c,
                    )
                })
            }
            (Some(ready), Ok(permit_id), Some(d)) => <[u8; 32]>::try_from(d.value.as_slice())
                .ok()
                .and_then(|digest| ready.verdict(self.commit_id, permit_id, p.actual_len, &digest)),
            _ => None,
        };
        let Some(verdict) = verdict else {
            let r = refusal(
                PutCheck::Verdict,
                RpcStatus::PermitMismatch,
                code(PERMIT_MISMATCH_INTERIM),
                false,
            );
            return Err(self.abandon(r));
        };
        // 3. The SEAM-14 0.25 PUBLISH re-run over the admitted bytes, this execution's pass and live authority; folded,
        // it runs in each publication attempt, and a PUT with no pass is refused here as the re-run would refuse it
        let step3 = match step3 {
            Some(authority) => self.rerun(session, authority, at),
            None if self.pass.is_none() => Err(capability_invalid()),
            None => Ok(()),
        };
        if let Err(r) = step3 {
            return Err(self.abandon(r));
        }
        // 4. SEAM-05 INV-IO-19: §3.12 walking skeleton, no StagingLease body; publish in-request
        // (BENCH ARM (A) 1-sync: a held record's manifest is staged when it is written, after this step)
        #[cfg(feature = "data-path")]
        let held = self.holds_deferred();
        #[cfg(not(feature = "data-path"))]
        let held = false;
        if self.worker.verdict_persisted().is_err() || !(self.worker.ready_to_publish() || held) {
            let r = internal(PutCheck::Order);
            return Err(self.abandon(r));
        }
        let part_checksum = self.part.as_ref().and_then(|part| {
            let alg = part.wire.checksum_alg;
            (alg != px::CHECKSUM_ALG_NONE)
                .then(|| {
                    p.checksums
                        .iter()
                        .find(|c| px::checksum_alg_code(&c.algorithm) == Some(alg))
                        .map(|c| c.value.clone())
                })
                .flatten()
        });
        Ok(Some(Prepared {
            verdict,
            etag: etag_of(&p.content_md5),
            part_checksum,
        }))
    }

    /// The SEAM-14 0.25 `PUBLISH` re-run (D9-3 plan §21.2): steps 1, 2, 3a, 3b, 5, 6 and 7, never step 4. It consumes
    /// the pass: a refusal is final.
    fn rerun(
        &mut self,
        session: &ExecSession,
        authority: AuthoritySource<'_>,
        at: Instant,
    ) -> Result<(), PutRefused> {
        let Some(pass) = self.pass.take() else {
            return Err(capability_invalid());
        };
        self.rerun_of().attempt(&pass, session, authority, at)
    }

    /// What the re-run checks of this PUT, borrowed.
    fn rerun_of(&self) -> Rerun<'_> {
        Rerun {
            token: &self.token,
            execution: self.execution,
            ctx: &self.ctx,
            req: &self.req,
        }
    }
}

/// The `AUZ_CAPABILITY_INVALID` refusal of the re-run.
fn capability_invalid() -> PutRefused {
    refusal(
        PutCheck::Publication,
        RpcStatus::CapabilityInvalid,
        code(auz::AUZ_CAPABILITY_INVALID),
        false,
    )
}

/// What the SEAM-14 `PUBLISH` re-run checks of one PUT: its admitted token bytes, its execution, its kernel-minted
/// context and its admitted request.
#[derive(Clone, Copy)]
struct Rerun<'a> {
    token: &'a [u8],
    execution: ExecutionGeneration,
    ctx: &'a RequestContext,
    req: &'a PutRequest,
}

impl Rerun<'_> {
    /// One run of the re-run with `pass` borrowed (SEAM-14 owner ruling (i): once before publication, or once per
    /// publication attempt in the D36 fold; the caller decides when the pass is consumed).
    fn attempt(
        &self,
        pass: &StagePass,
        session: &ExecSession,
        authority: AuthoritySource<'_>,
        at: Instant,
    ) -> Result<(), PutRefused> {
        let invalid = capability_invalid;
        // a torn-down session has no key, so the re-run fails step 2 before it runs (§21.7 MED-B3)
        let Some(holder) = session.holder(at) else {
            return Err(invalid());
        };
        // a failed read of this permit's view is 12, never "not yours" (D9 E3: no earlier view stands in for it)
        let Some(source) = authority else {
            return Err(refusal(
                PutCheck::Publication,
                RpcStatus::AuthorityUnavailable,
                code(md::MD_AUTHORITY_UNAVAILABLE),
                false,
            ));
        };
        // SEAM-08 INV-RPC-01: authority is read afresh for the PUT's own scope (nothing from the admission is reused),
        // and the session's peer must still authorize that scope; otherwise the concealed answer, as at admission
        if !session.peer.authorizes(&self.ctx.scope().namespace) {
            return Err(refusal(
                PutCheck::Publication,
                RpcStatus::NamespaceMismatch,
                code(dm::DM_OWNERSHIP),
                false,
            ));
        }
        let object = ObjectIdentity {
            bucket: BucketScope {
                ns: *self.ctx.scope(),
                bucket: self.req.bucket,
            },
            key: self.req.key.clone(),
        };
        let range = ByteRange::new(0, self.req.len).ok_or_else(invalid)?;
        // SEAM-14 INV-AUZ-64: step 5 compares PutTarget.generation, never the token's
        let facts = RequestFacts {
            object: &object,
            generation: self.req.generation.into(),
            range,
            operation: self.ctx.operation(),
            ops: CapOps::PUBLISH,
        };
        // steps 6 and 7 read live authority and the session's live revocation list at this call (no cached view): a
        // policy change or a revoke after admission is seen here, and a failed read refuses with 12
        let currency = session.currency(source);
        // SEAM-14 INV-AUZ-32: verified again at publication, with the head's pass for this execution
        capability::reverify_publish_attempt(
            self.token,
            pass,
            self.execution,
            &holder,
            &facts,
            &currency,
        )
        .map(|_verified| ())
        .map_err(rerun_refusal)
    }
}

/// Builds one publication attempt's live authority from what that attempt read ([`GateFacts`]) and runs `f` over it
/// (`None` when the facts do not make a view: a refusal with 12, as a failed view read). The bed's is
/// `bed_authority::FoldedView`.
pub(crate) trait AttemptAuthority: Send + Sync {
    /// Runs `f` over the authority `facts` make.
    ///
    /// # Errors
    /// `f`'s.
    fn with(
        &self,
        facts: &GateFacts<'_>,
        f: &mut dyn FnMut(AuthoritySource<'_>) -> Result<(), PutRefused>,
    ) -> Result<(), PutRefused>;
}

/// The D36 permit-view fold's inputs: the session, the permit's instant and the attempt authority.
pub(crate) struct Fold<'a> {
    pub(crate) session: &'a ExecSession,
    pub(crate) at: Instant,
    pub(crate) authority: &'a dyn AttemptAuthority,
}

/// WP-D2-03 task 4 (Q3 (b)): a chunked pre-published PUT's recheck, just before it publishes. The answer's `pipeline`
/// and `policy` generations go through the same [`super::pre_publish::ProposalGate`] as a one-page PUT's, on one fresh
/// read of the bucket record and policy stripe 0; a moved generation, a missing record or a failed read refuses.
#[cfg(feature = "data-path")]
async fn recheck_chunked(
    publisher: &impl Publish,
    ctx: &RequestContext,
    pipeline: u64,
    policy: u64,
) -> Result<(), PutRefused> {
    let refused = |e: NvStxError| refusal(PutCheck::PrePublish, engine_status(&e), e, false);
    let Some(b) = ctx.bucket() else {
        return Err(refused(code(err::ERR_INTERNAL)));
    };
    let (bucket, stripe0) = publisher.gate_facts(ctx, b.bucket).await.map_err(refused)?;
    super::pre_publish::ProposalGate {
        pipeline,
        policy,
        inner: None,
    }
    .admit(&GateFacts {
        bucket: bucket.as_ref(),
        policy_stripe0: stripe0.as_ref(),
    })
    .map_err(refused)
}

/// The SEAM-14 `PUBLISH` re-run as the publication's [`PublishGate`] (the D36 permit-view fold; SEAM-05 owner ruling
/// (b), SEAM-14 owner ruling (i)): it runs inside every publication attempt, on that attempt's own reads at its start
/// timestamp, before its first write, with the head's pass borrowed (a conflict never consumes it). Its refusal is kept
/// so the PUT answers it exactly as a step-3 refusal.
struct RerunGate<'a> {
    rerun: Rerun<'a>,
    pass: &'a StagePass,
    fold: &'a Fold<'a>,
    refused: std::sync::Mutex<Option<PutRefused>>,
}

impl core::fmt::Debug for RerunGate<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-14 INV-AUZ-42: the token and the pass never appear here
        f.debug_struct("RerunGate")
            .field("execution", &self.rerun.execution)
            .finish_non_exhaustive()
    }
}

impl PublishGate for RerunGate<'_> {
    fn admit(&self, facts: &GateFacts<'_>) -> Result<(), NvStxError> {
        let mut run = |authority: AuthoritySource<'_>| {
            self.rerun
                .attempt(self.pass, self.fold.session, authority, self.fold.at)
        };
        match self.fold.authority.with(facts, &mut run) {
            Ok(()) => Ok(()),
            Err(r) => {
                // the publication's answer carries the refusal's code; the PUT answers the kept refusal itself
                let e = code(r.error.code());
                if let Ok(mut slot) = self.refused.lock() {
                    *slot = Some(r);
                }
                Err(e)
            }
        }
    }
}

impl<St: EncodedStore, E: IdEntropy> PutExec<'_, St, E> {
    /// S6.29: the records this PUT's synchronous publication has: its receipts, plus the held record when one is still
    /// to be written and `flush_deferred` will add its receipt, i.e. unless the body is inline (its record is only the
    /// commit mark, never a receipt of the body; `flush_deferred`'s own `inline` condition). Before and after that
    /// flush the answer is the same, so the D36 fold choice and the chunk plan both read it. Built in every feature
    /// set: its callers are (the zero-provider `--no-default-features` build, CT-WS-60).
    fn publish_records(&self) -> usize {
        let receipts = self.ready.as_ref().map_or(0, |r| r.receipts().len());
        let inline = self.ready.as_ref().is_some_and(|r| r.inline().is_some());
        receipts.saturating_add(usize::from(self.holds_deferred() && !inline))
    }

    /// Whether a held record is still to be written (BENCH ARM (A) 1-sync only; always `false` otherwise, and always
    /// `false` without `data-path`, which has no held record).
    fn holds_deferred(&self) -> bool {
        #[cfg(feature = "data-path")]
        return self.deferred.is_some();
        #[cfg(not(feature = "data-path"))]
        false
    }

    /// S6.23 A2: whether this PUT's commit time is a raw TSO stamp: exactly when option (A) is configured, whose route
    /// takes every commit time from `route_put::ordered_at_ns` (a one-sync PUT's view TSO, a two-sync PUT's fresh one).
    fn tso_ordered(&self) -> bool {
        #[cfg(feature = "data-path")]
        return self.object_meta.is_some();
        #[cfg(not(feature = "data-path"))]
        false
    }

    /// Steps 5, 5a and 6 of §7.2: publish once, reconcile an ambiguous outcome by `CommitId`, build `Completed`.
    /// `committed_at_ns` is for `Last-Modified` only: informational, never a decision (SEAM-06 INV-LK-31).
    pub(crate) async fn publish_prepared(
        &mut self,
        prepared: Prepared,
        audit: px::AuditEvidence,
        committed_at_ns: i64,
        publisher: &impl Publish,
    ) -> PutAnswer {
        self.publish_folded(prepared, audit, committed_at_ns, publisher, None)
            .await
    }

    /// [`Self::publish_prepared`], with the re-run (step 3) run inside the publication transaction when `fold` is set
    /// (a PUT only; [`Self::prepare_steps`] skipped it). The pass is consumed when the publication ends (committed,
    /// refused or ambiguous), never by a conflict.
    async fn publish_folded(
        &mut self,
        prepared: Prepared,
        audit: px::AuditEvidence,
        committed_at_ns: i64,
        publisher: &impl Publish,
        fold: Option<&Fold<'_>>,
    ) -> PutAnswer {
        if self.outcome != Outcome::Pending {
            return PutAnswer::Ignored;
        }
        // a part's re-run runs in `prepare` (a part commit has no publication attempt to fold it into): a folded part
        // would commit without it, so it is a wiring fault, refused with nothing published
        if fold.is_some() && self.part.is_some() {
            let r = internal(PutCheck::Order);
            return PutAnswer::Refused(self.abandon(r));
        }
        // SEAM-05 INV-IO-04: (S6.29) a fold is one page's publication; one whose records (a held record counted) need
        // chunks is a wiring fault, refused here, before the held record is written, never at object-io's guard
        if fold.is_some() && chunk_count(self.publish_records()) != 0 {
            tracing::error!(
                records = self.publish_records(),
                "exec put: a folded publication would be chunked"
            );
            let r = internal(PutCheck::Order);
            return PutAnswer::Refused(self.abandon(r));
        }
        // BENCH ARM (A) 1-sync ONLY: a held record that falls back to this synchronous path (no early place) is
        // written first, as a plain data record with no commit mark, so the publication references a durable record
        #[cfg(feature = "data-path")]
        if self.deferred.is_some()
            && let Err(r) = self.flush_deferred(None).await
        {
            return PutAnswer::Refused(self.abandon(r));
        }
        // D9: evidence that could never make a valid Completed is refused before anything is published
        let (kind, probe) = match &self.part {
            None => (
                TargetKind::Put,
                // the evidence probe: every version answer passes the same Completed check
                px::outcome::Kind::Committed(self.committed_outcome(
                    self.req.generation,
                    &prepared.etag,
                    false,
                    false,
                )),
            ),
            Some(part) => (
                TargetKind::Part,
                px::outcome::Kind::PartStaged(self.part_outcome(part, 1, &prepared.etag)),
            ),
        };
        let probe = px::Completed {
            outcome: Some(px::Outcome { kind: Some(probe) }),
            audit: Some(audit.clone()),
        };
        if validate_completed(&probe, kind, self.commit_id.as_bytes()).is_err() {
            let r = internal(PutCheck::Audit);
            return PutAnswer::Refused(self.abandon(r));
        }
        // WP-D2-02 slice 2, W5 (SEAM-16 §3.9 0x0006, INV-EXT-17): the exact candidate goes to the bed's pre-publish gate
        // before the commit transaction opens. A required gate under the `deny` policy (§3.10.4): every answer but an
        // accepted proposal abandons the PUT with nothing published, and the version stores the rechecked metadata.
        // S3.3 (WP-D2-03): the kernel's release decision on a gated PUT, for its version release row; none, no gate
        #[cfg_attr(not(feature = "data-path"), allow(unused_mut))]
        let mut release: Option<nv_stx_object_io::pipeline::publication::ReleaseRecord> = None;
        #[cfg(feature = "data-path")]
        // S3.3 G6: so does a whole PUT whose plan runs only earlier required gates (put.admit, put.inspect): its release
        // needs their receipts for the candidate (`release_prior`)
        if self.part.is_none() && (self.pre_publish.is_some() || !self.prior.is_empty()) {
            // WP-D2-03 task 1: the receipt binds the exact candidate and its verified logical-byte digest. Rule (SEAM-16
            // pre-publish receipt binds the whole SHA-256: forced on, q143): a gated PUT always has it; one without it
            // is refused here, never run as an ungated candidate
            let content = match self.ready.as_ref().map(PutReady::sha256) {
                Some(Some(d)) => Some((self.req.generation, *d)),
                Some(None) => {
                    let r = internal(PutCheck::PrePublish);
                    return PutAnswer::Refused(self.abandon(r));
                }
                None => None,
            };
            let c = super::pre_publish::Candidate::put(&self.req);
            let decided = match self.pre_publish.as_ref() {
                Some(g) => super::pre_publish::run_released(g, &self.ctx, &c, content, &self.prior),
                None => super::pre_publish::release_prior(&self.ctx, &c, content, &self.prior)
                    .map(|d| (self.req.metadata.clone(), d)),
            };
            match decided {
                Ok((md, decided)) => {
                    self.req.metadata = md;
                    release = decided;
                }
                Err((status, c)) => {
                    // S3.7 task 4b: the gate's refusal (never the missing-digest one above) also goes to S1; a release
                    // refused with no pre-publish gate bound (S3.3 G6 `release_prior`) is not that hook's
                    if self.pre_publish.is_some() {
                        super::hook_denied::record(
                            self.hook_audit.as_deref(),
                            &self.ctx,
                            super::hook_denied::PRE_PUBLISH,
                            c,
                        );
                    }
                    let r = refusal(PutCheck::PrePublish, status, code(c), false);
                    return PutAnswer::Refused(self.abandon(r));
                }
            }
        }
        // a whole PUT of more than one page's records is published in chunks, each with its own kernel-minted commit
        // and manifest (SEAM-02 INV-DM-32: object-io mints nothing)
        // SEAM-05 INV-IO-04: (S6.29) the count the fold choice used (`permit_over_reads`), so the two cannot disagree
        let records = self.publish_records();
        let mut chunks = Vec::new();
        // q79 C4: a chained body's link records name the identities minted at admit: it publishes under those
        if self.part.is_none() && !self.chain_ids.is_empty() {
            if self.chain_ids.len() != chunk_count(records) {
                let r = internal(PutCheck::Engine);
                return PutAnswer::Refused(self.abandon(r));
            }
            chunks.clone_from(&self.chain_ids);
        } else if self.part.is_none() {
            for _ in 0..chunk_count(records) {
                match (
                    ids::mint::<Storage, CommitKind>(&mut self.entropy),
                    ids::mint::<Storage, ManifestKind>(&mut self.entropy),
                ) {
                    (Ok(commit_id), Ok(manifest_id)) => chunks.push(ChunkIds {
                        commit_id,
                        manifest_id,
                    }),
                    _ => {
                        let r = internal(PutCheck::Engine);
                        return PutAnswer::Refused(self.abandon(r));
                    }
                }
            }
        }
        // q79 C7: a part of more than one page's records is staged as leaf pages of its own manifest, each under its own
        // kernel-minted commit identity
        let mut leaves = Vec::new();
        // q79 C8b: a chained part's leaves are its chain's chunk commits (its link records name them), so a crash after
        // a leaf resumes under the identities its carrier's chain carries
        if self.part.is_some() && !self.chain_ids.is_empty() {
            if self.chain_ids.len() != chunk_count(records) {
                let r = internal(PutCheck::Engine);
                return PutAnswer::Refused(self.abandon(r));
            }
            leaves.extend(self.chain_ids.iter().map(|c| c.commit_id));
        } else if self.part.is_some() {
            for _ in 0..chunk_count(records) {
                match ids::mint::<Storage, CommitKind>(&mut self.entropy) {
                    Ok(c) => leaves.push(c),
                    Err(_) => {
                        let r = internal(PutCheck::Engine);
                        return PutAnswer::Refused(self.abandon(r));
                    }
                }
            }
        }
        // and the `gc.handoff` event its first leaf transaction commits (kind 7: CP-017 retires the leaves once no part
        // row names them)
        let part_staged_event = if leaves.is_empty() {
            None
        } else {
            match ids::mint::<Storage, OutboxEventKind>(&mut self.entropy) {
                Ok(e) => Some(e),
                Err(_) => {
                    let r = internal(PutCheck::Engine);
                    return PutAnswer::Refused(self.abandon(r));
                }
            }
        };
        // WP-D0-11 (e): the IDs of the publication's T1 audit record and of the outbox event carrying it (SEAM-02 0x00A3,
        // 0x0022: the storage kernel's), drawn before anything is published
        // WP-D0-13 task 6: and of the `gc.handoff` events an overwrite, and a chunked PUT's first chunk, commit with
        let (Ok(audit_event_id), Ok(outbox_event_id), Ok(handoff_event_id)) = (
            ids::mint::<Storage, AuditEventKind>(&mut self.entropy),
            ids::mint::<Storage, OutboxEventKind>(&mut self.entropy),
            ids::mint::<Storage, OutboxEventKind>(&mut self.entropy),
        ) else {
            let r = internal(PutCheck::Engine);
            return PutAnswer::Refused(self.abandon(r));
        };
        let Some(ready) = self.ready.as_ref() else {
            let r = internal(PutCheck::Order);
            return PutAnswer::Refused(self.abandon(r));
        };
        if let Some(part) = self.part.clone() {
            // WP-D2-03 task 3 (SEAM-16 §3.9 0x0004, INV-EXT-17): the staged part goes to the bed's part-ready gate before
            // its part commit opens; a veto or a failure refuses the part with nothing committed (INV-EXT-18)
            #[cfg(feature = "data-path")]
            if let Some(g) = self.part_ready.as_ref()
                && let Err((status, c)) = super::part_ready::run(
                    g,
                    &self.ctx,
                    &self.req,
                    part.upload_id,
                    part.part_number,
                )
            {
                let r = refusal(PutCheck::PartReady, status, code(c), false);
                return PutAnswer::Refused(self.abandon(r));
            }
            let staged = PublishRequest {
                // S4.3 C2 (R-S43C1-c): the part is committed before its answer, so its sealed records' leases guard it
                lease_guard: lease_guard(ready.oldest_lease_deadline_ns()),
                ctx: &self.ctx,
                put: &self.req,
                verdict: &prepared.verdict,
                commit_id: self.commit_id,
                manifest_id: self.manifest_id,
                receipts: ready.receipts(),
                key_refs: ready.key_refs(),
                // B4: a part is never inline (it begins with `PutSession::begin`)
                inline: None,
                etag: prepared.etag.clone(),
                committed_at_ns,
                tso_ordered: self.tso_ordered(),
                placement_generation: self.placement,
                quota: None,
                chunks: &[],
                audit_event_id,
                outbox_event_id,
                handoff_event_id,
                staged_event_id: part_staged_event,
                answered: false,
                // a part is not a version: no object.committed
                committed_event_id: None,
                // a part commits no version: its `+P` evidence is OD-BIL-16's later slice, not this field
                metering_event_id: None,
                // a part's re-run ran in `prepare` (the fold is a PUT's only)
                gate: None,
                job: None,
                backup: None,
                // a part is not a version (multipart in a versioned bucket stays refused, S4.6 slice 2b)
                versioning: None,
                // a part commit publishes no version (G11 runs at Complete); unused by `commit_part`
                retention: RetentionJudgement::InTransaction(None),
                // S5.12 step 2b (SEAM-06 §3.9): the holder's part, its opened token's holding (`commit_part` admits it only
                // under that exact holding); None for a token-less part, which a held lock refuses
                writer: self.writer,
                // S4.12 B1, S4.12b B2: a coded part commits every stripe's descriptor and parity rows with its part row,
                // or (over one page) with the leaf page of the stripe's last data record
                ec: ready.ec(),
                // Rob q125: a body written as m + 1 copies under the EC layout publishes every copy as a placement
                copies: ready.copies(),
                release: None,
                held_marker: false,
                dedup: None,
            };
            let req = PartCommitRequest {
                leaves: &leaves,
                staged: &staged,
                upload_id: part.upload_id,
                part_number: part.part_number,
                checksum_alg: part.wire.checksum_alg,
                checksum: prepared.part_checksum.as_deref(),
            };
            // io.w5.after_validate (SEAM-05 §3.29): the part validated, its commit transaction not opened
            if self.points.has(Wp::AfterValidate) {
                return PutAnswer::Refused(self.phase_point_hit(Wp::AfterValidate));
            }
            // SEAM-05 INV-IO-17: (S4.32 S5, DESIGN §3.5 rule 2) the W6 re-check of the copies held, before the commit
            #[cfg(feature = "data-path")]
            if !self.copies_hold(ready.receipts(), ready.copies()) {
                return PutAnswer::Refused(self.protection_refused());
            }
            // §21.3 F2: from here until the outcome is known, only part_staged() or fenced() reaches WorkerPut
            self.outcome = Outcome::Publishing;
            let committed = publisher.commit_part(&req).await;
            return self.part_committed(&part, committed, &prepared.etag, audit);
        }
        let staged_event_id = if chunks.is_empty() {
            None
        } else {
            match ids::mint::<Storage, OutboxEventKind>(&mut self.entropy) {
                Ok(id) => Some(id),
                Err(_) => {
                    let r = internal(PutCheck::Engine);
                    return PutAnswer::Refused(self.abandon(r));
                }
            }
        };
        // WP-D2-03 task 4 (SEAM-16 INV-EXT-26, SEAM-05 INV-IO-05): a pre-published PUT's metadata came from a gate answer
        // given under the admission's pipeline and policy generations; it publishes only while both still hold, and an
        // admission that names no bucket generation to recheck is refused (fail closed)
        #[cfg(feature = "data-path")]
        let answered = match self
            .pre_publish
            .as_ref()
            .map(|_| super::pre_publish::proposal_gate(&self.ctx, None))
        {
            None => None,
            Some(Ok(p)) => Some((p.pipeline, p.policy)),
            Some(Err(e)) => {
                let r = refusal(PutCheck::PrePublish, RpcStatus::Internal, e, false);
                return PutAnswer::Refused(self.abandon(r));
            }
        };
        // Q3 (b): a chunked PUT stages its chunks in transactions of their own before the version transaction, so
        // object-io takes no gate with chunks (a refusal would come after writes). It rechecks both generations on a
        // fresh read just before publishing instead; a change, a missing record or a failed read refuses with nothing
        // published. This narrows the window to that read and the commit and never closes it: the same class as the G2
        // snapshot reads (SEAM-05 OD-IO-05), whose ruling the in-transaction recheck with chunks waits for
        #[cfg(feature = "data-path")]
        if let (Some((pipeline, policy)), false) = (answered, chunks.is_empty())
            && let Err(r) = recheck_chunked(publisher, &self.ctx, pipeline, policy).await
        {
            return PutAnswer::Refused(self.abandon(r));
        }
        // the D36 permit-view fold: step 3 runs inside every publication attempt, with the head's pass borrowed
        let gate = match fold {
            None => None,
            Some(fold) => {
                // SEAM-05 INV-IO-04: (S6.29) the planned chunks, after the held record was written: a gate with chunks
                // is never sent to the publication (object-io refuses the pair as a wiring fault)
                if !chunks.is_empty() {
                    tracing::error!(
                        chunks = chunks.len(),
                        "exec put: a folded publication was planned chunked"
                    );
                    let r = internal(PutCheck::Order);
                    return PutAnswer::Refused(self.abandon(r));
                }
                let Some(pass) = self.pass.as_ref() else {
                    return PutAnswer::Refused(self.abandon(capability_invalid()));
                };
                Some(RerunGate {
                    rerun: Rerun {
                        token: &self.token,
                        execution: self.execution,
                        ctx: &self.ctx,
                        req: &self.req,
                    },
                    pass,
                    fold,
                    refused: std::sync::Mutex::new(None),
                })
            }
        };
        // task 4: a PUT of one page rechecks the answer's generations in every publication attempt, on that attempt's
        // own reads, inside the transaction and before any write; a change refuses with nothing published (a chunked
        // PUT rechecked them above, task 4 review H1)
        #[cfg(feature = "data-path")]
        let proposal = match (answered, chunks.is_empty()) {
            (Some((pipeline, policy)), true) => Some(super::pre_publish::ProposalGate {
                pipeline,
                policy,
                inner: gate.as_ref().map(|g| g as &dyn PublishGate),
            }),
            _ => None,
        };
        #[cfg(feature = "data-path")]
        let publish_gate: Option<&dyn PublishGate> = match &proposal {
            Some(p) => Some(p),
            None => gate.as_ref().map(|g| g as &dyn PublishGate),
        };
        #[cfg(not(feature = "data-path"))]
        let publish_gate: Option<&dyn PublishGate> = gate.as_ref().map(|g| g as &dyn PublishGate);
        let req = PublishRequest {
            // S4.3 C2 (R-S43C1-c): a two-sync PUT (a CopyObject destination too) publishes before its answer, so its
            // sealed records' leases guard it
            lease_guard: lease_guard(ready.oldest_lease_deadline_ns()),
            ctx: &self.ctx,
            put: &self.req,
            verdict: &prepared.verdict,
            commit_id: self.commit_id,
            manifest_id: self.manifest_id,
            receipts: ready.receipts(),
            key_refs: ready.key_refs(),
            inline: ready.inline(),
            etag: prepared.etag.clone(),
            committed_at_ns,
            tso_ordered: self.tso_ordered(),
            placement_generation: self.placement,
            // SEAM-21 INV-ADM-02: (E8, R4) the W1 decision
            quota: self.quota,
            chunks: &chunks,
            audit_event_id,
            outbox_event_id,
            handoff_event_id,
            staged_event_id,
            // the foreground PUT publishes before its answer (q79 C3b)
            answered: false,
            // WP-D1-07 task 5 slice 2: the publisher with an object.committed feed names it (`MdPublisher`)
            committed_event_id: None,
            // S6.25 item 1(b): the publisher with metering on names it (`MdPublisher`)
            metering_event_id: None,
            gate: publish_gate,
            job: None,
            backup: None,
            // S4.6 slice 2: the installed version-lifecycle provider decides inside the attempt (none: Unversioned
            // only)
            versioning: version_policy(),
            // S4.6 Object Lock slice 2 step 2d (owner ruling nv-stx-8c 7(ii)): G11 in every attempt, on the field 64 it
            // reads, with the one time sample of this publication (7(iii)), taken here, before the transaction
            retention: RetentionJudgement::InTransaction(retention_time_sample()),
            // S4.6 slice 3: the holding the opened token named (WriterLockHeld), or none (NoWriterLock)
            writer: self.writer,
            // S4.12 slice 1: an erasure-coded PUT's descriptor and parity rows commit with its version
            ec: ready.ec(),
            // Rob q125: a body written as m + 1 copies under the EC layout publishes every copy as a placement
            copies: ready.copies(),
            // S3.3: the gate's release decision, written into the version release row
            release: release.as_ref(),
            held_marker: false,
            // S4.9 slice 1: a dedup PUT's reused records and fresh self-pins (`None` for every other PUT)
            dedup: ready.dedup(),
        };
        // io.w5.after_validate (SEAM-05 §3.29): the candidate validated and its receipts collected, the publication
        // transaction (and any chunk staging) not opened
        if self.points.has(Wp::AfterValidate) {
            return PutAnswer::Refused(self.phase_point_hit(Wp::AfterValidate));
        }
        // SEAM-05 INV-IO-17: (S4.32 S5, DESIGN §3.5 rule 2) the W6 re-check of the copies held, before the publication
        #[cfg(feature = "data-path")]
        if !self.copies_hold(ready.receipts(), ready.copies()) {
            return PutAnswer::Refused(self.protection_refused());
        }
        // §21.3 F2: from here until the outcome is known, only committed() or fenced() reaches WorkerPut
        self.outcome = Outcome::Publishing;
        // from here metadata may reference the records (chunk staging included): the stream's segments are kept
        self.publish_began = true;
        let published = publisher.publish(&req).await;
        // the publication ended (committed, refused or ambiguous), so the pass is consumed (SEAM-14 owner ruling (i))
        let gate_refused = gate.and_then(|g| g.refused.into_inner().ok().flatten());
        self.pass = None;
        // the re-run refused inside an attempt, before any write: answered exactly as a step-3 refusal
        if let (Err(_), Some(r)) = (&published, gate_refused) {
            return PutAnswer::Refused(self.abandon(r));
        }
        match published {
            Ok(o) if o.commit_id == self.commit_id && o.generation == self.req.generation => {
                // S4.9 slice 1: the fresh records join the FingerprintIndex after the commit, best effort (a miss or a
                // lost race costs a future dedup only, never this PUT)
                if let Some(rows) = self.ready.as_ref().and_then(PutReady::dedup)
                    && !rows.fresh.is_empty()
                {
                    let indexed = publisher.index_fresh(&self.ctx, &rows.fresh).await;
                    tracing::debug!(
                        fresh = rows.fresh.len(),
                        indexed,
                        "exec put: a dedup PUT's fresh records indexed"
                    );
                }
                // WP-D0-11 (e): the Completed names the publication's T1 audit record (MVP §12 L854)
                let audit = o
                    .audit
                    .and_then(|at| t1_evidence(&self.ctx, audit_event_id, at))
                    .unwrap_or(audit);
                self.complete(
                    o.generation,
                    &prepared.etag,
                    audit,
                    o.versioned,
                    o.unversioned,
                )
            }
            // §21.3 F5: an outcome that is not this stream's is never this stream's success; the outcome stays open
            Ok(o) => {
                // which half differs (s629rf3 attempt 3): booleans only, never the IDs' bytes
                tracing::warn!(
                    commit_matches = o.commit_id == self.commit_id,
                    generation_matches = o.generation == self.req.generation,
                    "exec put: the publisher's outcome is not this stream's"
                );
                PutAnswer::Refused(refusal(
                    PutCheck::Publish,
                    RpcStatus::Internal,
                    code(io::IO_INTEGRITY_FAILURE),
                    false,
                ))
            }
            // SEAM-05 INV-IO-21: an ambiguous commit is reconciled by CommitId through the marker, never replayed
            Err(e) if e.code() == io::IO_COMMIT_AMBIGUOUS || e.effect() == Effect::Unknown => {
                self.reconcile(publisher, &prepared.etag, audit).await
            }
            Err(e) => {
                // a definite failure with nothing published (IO_GENERATION_EXISTS is 22 by its kind)
                let r = refusal(PutCheck::Publish, engine_status(&e), e, false);
                PutAnswer::Refused(self.abandon(r))
            }
        }
    }

    /// §7.2 step 5a: only a marker says what happened; absence never proves a failure (SEAM-03 INV-MD-60).
    async fn reconcile(
        &mut self,
        publisher: &impl Publish,
        etag: &[u8],
        audit: px::AuditEvidence,
    ) -> PutAnswer {
        match publisher
            .reconcile(&self.ctx, &self.req, self.commit_id)
            .await
        {
            Ok(Reconciled::Committed {
                version_commit,
                generation,
                versioned,
                ..
            }) if version_commit == self.commit_id && generation == self.req.generation => {
                // the reconcile reads no bucket record, so it never answers "no version" (`unversioned` false): the
                // answer names the null version, or the version's own ID when the settled version is `Versioned`
                self.complete(generation, etag, audit, versioned, false)
            }
            // §21.3 F5: a committed version that is not this stream's is never this stream's success
            Ok(Reconciled::Committed { .. }) => PutAnswer::Refused(refusal(
                PutCheck::Reconcile,
                RpcStatus::Internal,
                code(io::IO_INTEGRITY_FAILURE),
                false,
            )),
            Ok(Reconciled::Abandoned) => {
                let r = refusal(
                    PutCheck::Reconcile,
                    RpcStatus::Internal,
                    code(io::IO_CANDIDATE_ABANDONED),
                    false,
                );
                PutAnswer::Refused(self.abandon(r))
            }
            // D9 S1.13: the store lost the commit and this reconcile settled it as never published, so the client gets
            // the definite, retryable 503 of an unavailable metadata store (nothing to duplicate), never a 500
            Ok(Reconciled::Withdrawn) => {
                let e = code(md::MD_QUORUM_UNAVAILABLE);
                let r = refusal(PutCheck::Reconcile, engine_status(&e), e, false);
                PutAnswer::Refused(self.abandon(r))
            }
            // still unknown: the outcome stays open, answered with the reference that resolves it
            Ok(Reconciled::Absent) | Err(_) => PutAnswer::Refused(self.unresolved()),
        }
    }

    /// The `Committed` of this stream's version. X5-b2 publishes Null versioning: the answer names the null version,
    /// except on a bucket that was never versioned (`unversioned`), whose answer names none, so the client gets no
    /// `x-amz-version-id`, as AWS answers (the warp-mixed fix, 10 November 2026).
    fn committed_outcome(
        &self,
        generation: InternalGenerationId,
        etag: &[u8],
        versioned: bool,
        unversioned: bool,
    ) -> px::CommittedOutcome {
        px::CommittedOutcome {
            internal_generation: generation.as_bytes().to_vec(),
            // in the SEAM-02 text form: `null`, or (S4.6 slice 2, an Enabled bucket's PUT) the version's own ID, the
            // generation's canonical digits; empty for a never-versioned bucket (`unversioned`)
            public_version_id: if unversioned {
                Vec::new()
            } else {
                public_version_text(generation, versioned)
            },
            etag: etag.to_vec(),
            commit_id: self.commit_id.as_bytes().to_vec(),
            delete_marker: false,
        }
    }

    /// PILOT multipart: the `PartStaged` of this stream's part at `part_generation`, under the stream's commit.
    fn part_outcome(
        &self,
        part: &PartBinding,
        part_generation: u64,
        etag: &[u8],
    ) -> px::PartStaged {
        px::PartStaged {
            upload_id: part.upload_id.as_bytes().to_vec(),
            part_number: u32::from(part.part_number),
            part_generation,
            etag: etag.to_vec(),
            commit_id: self.commit_id.as_bytes().to_vec(),
        }
    }

    /// PILOT multipart, steps 5 and 6 for a part: the part commit's outcome. There is no part reconcile in the pilot:
    /// an undetermined commit is answered with the unresolved `IO_COMMIT_AMBIGUOUS` (a failure for the lb; the client
    /// retries the part, which then commits generation g+1), never as a success.
    fn part_committed(
        &mut self,
        part: &PartBinding,
        committed: Result<PartOutcome, NvStxError>,
        etag: &[u8],
        audit: px::AuditEvidence,
    ) -> PutAnswer {
        match committed {
            Ok(o) => {
                let staged = self.part_outcome(part, o.part_generation, etag);
                // SEAM-05 INV-IO-01: part success only after its commit, through WorkerPut's gate
                match self.worker.part_staged(staged, audit) {
                    Ok(c) => {
                        self.outcome = Outcome::Resolved;
                        PutAnswer::Completed(Box::new(c))
                    }
                    // unreachable after the evidence check; the part stands, so the outcome stays open
                    Err(_) => PutAnswer::Refused(internal(PutCheck::Audit)),
                }
            }
            // SEAM-05 INV-IO-21: an unknown outcome is never a success, and never a definite failure either
            Err(e) if e.code() == io::IO_COMMIT_AMBIGUOUS || e.effect() == Effect::Unknown => {
                PutAnswer::Refused(self.unresolved())
            }
            // a definite failure with nothing committed: a missing, aborted or other key's upload is the concealed
            // ERR_CONCEALED_NOT_FOUND (kind not_found, so FAILED 23 with its code)
            Err(e) => {
                let r = refusal(PutCheck::Publish, engine_status(&e), e, false);
                PutAnswer::Refused(self.abandon(r))
            }
        }
    }

    /// Step 6: the only place a `Completed` exists.
    fn complete(
        &mut self,
        generation: InternalGenerationId,
        etag: &[u8],
        audit: px::AuditEvidence,
        versioned: bool,
        unversioned: bool,
    ) -> PutAnswer {
        let outcome = self.committed_outcome(generation, etag, versioned, unversioned);
        // SEAM-05 INV-IO-01: success only after Committed, through WorkerPut's gate
        match self.worker.committed(outcome, audit) {
            Ok(c) => {
                self.outcome = Outcome::Resolved;
                PutAnswer::Completed(Box::new(c))
            }
            // unreachable after the evidence check; the publication stands, so the outcome stays open
            Err(_) => PutAnswer::Refused(internal(PutCheck::Audit)),
        }
    }

    /// The lb's `Cancel` (§3.17). After `publish` was called it is answered with the unresolved outcome and never
    /// reaches `WorkerPut` (F2).
    pub(crate) fn cancel(&mut self, c: &px::Cancel) -> PutAnswer {
        match self.outcome {
            Outcome::Publishing => PutAnswer::Refused(self.unresolved()),
            Outcome::Resolved => PutAnswer::Ignored,
            Outcome::Pending => match self.worker.on_cancel(c) {
                PutStep::Abandon(reason) => PutAnswer::Refused(self.abandoned_by_worker(reason)),
                _ => PutAnswer::Ignored,
            },
        }
    }

    /// The session to the lb ended: before a matched permit the stream is abandoned; an open publication keeps its
    /// outcome (§22 H8).
    pub(crate) fn session_lost(&mut self) {
        if self.outcome == Outcome::Pending
            && let PutStep::Abandon(_) = self.worker.session_lost()
        {
            self.ingest = None;
            self.outcome = Outcome::Resolved;
        }
    }
}

/// BENCH CEILING ONLY, NOT CRASH-SAFE (`super::bench_ack`): what [`PutExec::permit_early`] answers.
#[cfg(feature = "data-path")]
#[derive(Debug)]
pub(crate) enum Early {
    /// The terminal `Completed`, built before the publication, and the publication to run in the background.
    Acked(Box<px::Completed>, Box<super::bench_ack::Job>),
    /// What [`PutExec::permit`] would answer (a refusal or `Ignored`); nothing was published.
    Answer(PutAnswer),
    /// S6.22 slice A2: the key's head carries no raw TSO stamp (`HeadOrder::PreTso`), so its age cannot be compared
    /// with this PUT's; nothing was prepared or published, and the PUT takes the two-sync path once (no head-age guard),
    /// whose publication writes a TSO-ordered head. q87 MP1: also a part whose view does not find its upload
    /// `Initiated` or finds another checksum algorithm; its two-sync commit then refuses it exactly as before.
    Normal,
    /// S6.25 slice 1 item 1: the permit view (at this PUT's `T`) holds a writer-lock record on the key that the
    /// publication's `Guard::NoWriterLock` refuses (its code), or one that does not read: nothing was prepared or
    /// published, and the PUT takes the two-sync path, whose publication guard answers it before any answer.
    Locked(nv_stx_errors::ErrorCode),
    /// S4.6 Object Lock slice 2 step 2d (OL2 D1): the permit view (at this PUT's `T`) holds the bucket's field 64, so
    /// the bucket is lock-enabled: nothing was prepared or published, and the PUT takes the two-sync path, answered only
    /// after its publication (whose G11 judges the default rule).
    LockEnabled,
    /// S6.24 slice 1: the permit view (at this PUT's `T`) holds a bucket versioning this build does not answer one-sync
    /// (`bench_ack::enabled_one_sync`: Suspended always, or no bound provider): nothing was
    /// prepared or published, and the PUT takes the two-sync path, answered after its publication.
    Versioned,
    /// S4.32 S5 part 3 (item 1): a bound write (C3/D2) whose permit view at commit time holds a versioned bucket
    /// (whatever its W1 view held): nothing was prepared or published, and the PUT takes the two-sync path, counted
    /// apart (`BenchAck::bound_versioned_at_commit`).
    BoundVersioned,
    /// S6.21 gap 3e: a conditional (`If-None-Match: *`) PUT whose permit view, read under the key writer's fence after
    /// every pending answered write of the key was published, holds a head row for the key (a current version, a
    /// delete marker, an emptied head, or one that does not read): nothing was prepared or published, and the PUT takes
    /// the two-sync path, whose publication's G3 decides it exactly as before (412 over a current object).
    HeadPresent,
    /// S6.21 gap 3e (the SEAM-05 owner's ruling on review M1): a conditional PUT admitted on a single-holder start that
    /// is no longer single-holder at its decision (`BenchAck::demote_lifted` ran while its body streamed): nothing was
    /// prepared or published, and the PUT takes the two-sync path (a cluster stays two-sync), whose G3 decides it.
    Demoted,
}

/// S6.28 A′ (XO ruling, 12 Nov 2026): a one-sync PUT's permit view, read on its own thread while the PUT's body streamed
/// (`route_put::serve_put`), after the PUT's early place was taken (the E3b-2 HIGH-2 order: place, view, issue).
#[cfg(feature = "data-path")]
pub(crate) struct EarlyView {
    /// Taken before the view's snapshot asked for its TSO, so the age measured from it is never less than the view's.
    pub(crate) read_at: Instant,
    /// What `ExecReads::view_for_put` answered.
    pub(crate) view: Result<
        (
            super::bed_authority::ExecView,
            Option<u64>,
            nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::HeadOrder,
            nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::KeyLock,
        ),
        super::ReadFailed,
    >,
}

#[cfg(test)]
thread_local! {
    /// TEST ONLY: this thread's [`early_view_bound`], in place of the read lease's.
    pub(crate) static EARLY_VIEW_BOUND: core::cell::Cell<Option<core::time::Duration>> =
        const { core::cell::Cell::new(None) };
}

/// The oldest an [`EarlyView`] may be when the permit uses it: the read lease's own bound
/// (`read_lease::LEASE_TTL`), within which a Dispatch view answered from a lease entry may already show a decision a
/// revoke has moved (a writer of a leased record waits `WRITER_WAIT` after its commit before it answers). So the early
/// view's guard decision is never older than what the Dispatch view already accepts at admit.
#[cfg(feature = "data-path")]
pub(crate) fn early_view_bound() -> core::time::Duration {
    #[cfg(test)]
    if let Some(b) = EARLY_VIEW_BOUND.with(core::cell::Cell::get) {
        return b;
    }
    nv_stx_cp_019_tikv_metadata::read_lease::LEASE_TTL
}

#[cfg(feature = "data-path")]
impl<St: EncodedStore, E: IdEntropy> PutExec<'_, St, E> {
    /// q87 MP1: whether this stream is an UploadPart.
    pub(crate) fn is_part(&self) -> bool {
        self.part.is_some()
    }

    /// The object key's wire bytes (the bench ceiling orders background publications per key).
    pub(crate) fn key_bytes(&self) -> &[u8] {
        self.req.key.as_bytes()
    }

    /// The request's deadline (its context's), which bounds a key writer's wait (`bench_ack::fence_key_writer`).
    pub(crate) fn deadline(&self) -> nv_stx_errors::Deadline {
        self.ctx.deadline()
    }

    /// S6.28 A′: whether this stream may still be [`Self::early_eligible`] once its body is in: a PutObject (not a part),
    /// unconditional, with no writer-lock token, into a raw bucket (S6.21 T1: or a compressed-only one), whose outcome
    /// is open. The body-dependent half (one
    /// held record, no chunks, quota and gates) is checked by `early_eligible` after the body, which discards the early
    /// view and place of a stream that turned out ineligible. Only a PUT whose declared length is held as one record
    /// ([`Self::defer_for_bench`], decided at admit) is a candidate: a larger body never holds an early place while it
    /// streams, so a GET, listing or key writer of its key is not held behind it (review MED-1, XO 12 Nov 2026).
    #[cfg(feature = "data-path")]
    pub(crate) fn early_candidate(&self) -> bool {
        // S6.21 T1: a raw bucket's PutObject, or a compressed-only bucket's; S6.21 gap 3f(i) A: never a dedup bucket's,
        // whose all-miss decision is known only once its body is in (it takes its place at the permit)
        let raw = one_sync_transforms(self.ctx.bucket(), self.part.is_some(), false);
        self.outcome == Outcome::Pending
            && self.deferring
            // q79 slice 3: a multi-record body takes its place at the permit, never while it streams (review MED-1)
            && !self.deferring_last
            && !self.coded
            && self.part.is_none()
            && self.writer.is_none()
            // S6.21 gap 3e: a conditional PUT takes its place only at the permit, under the key writer's fence it decides
            // under (`route_put::bench_permit`), never while it streams: a place before the fence would be decided
            // against a head that later writers could still change
            && matches!(self.req.conditional, PutCondition::None)
            && raw
    }

    /// The PUT's object key, as its permit view reads it.
    #[cfg(feature = "data-path")]
    pub(crate) fn object_key(&self) -> &nv_stx_types::name::ObjectKey {
        &self.req.key
    }

    /// Whether this stream may be answered before its publication: a whole, unconditional PutObject (no `If-Match` /
    /// `If-None-Match`, guard G3), written as records (not B4 inline), in one publication (no chunks), with no selected
    /// transform but compression (S6.21 T1, [`one_sync_transforms`]), whose body is complete and whose outcome is still
    /// open. Everything else takes the normal path.
    pub(crate) fn early_eligible(&self) -> bool {
        let Some(ready) = self.ready.as_ref() else {
            return false;
        };
        // S6.21 T1: no selected transform but compression, and a compressed bucket's whole PutObject only; S6.21 gap
        // 3f(i) A: or a dedup bucket's all-miss whole PutObject ([`Self::dedup_all_miss`])
        #[cfg(feature = "data-path")]
        let dedup_miss = self.dedup_all_miss();
        #[cfg(not(feature = "data-path"))]
        let dedup_miss = false;
        let raw = one_sync_transforms(self.ctx.bucket(), self.part.is_some(), dedup_miss);
        // option (A): with the OBJECT_META asked for, only a PUT whose one record is held (it carries its OBJECT_META
        // under one fdatasync, and was checked to fit when it was held, `defer_for_bench`); any other keeps the
        // synchronous publication (the bench 2-sync form, a separate OBJECT_META record, is removed: never replayed)
        #[cfg(feature = "data-path")]
        let meta_ok = self.deferred.is_some() || self.object_meta.is_none();
        #[cfg(not(feature = "data-path"))]
        let meta_ok = true;
        // q79 C4: a chunked body is answered early only when held as a chain (its v6 carrier names the chain)
        #[cfg(feature = "data-path")]
        let chained = self.chained();
        #[cfg(not(feature = "data-path"))]
        let chained = false;
        // SEAM-21 INV-ADM-03: (R6) a PUT holding a durable reservation (or admitted with a commit-time recheck)
        // publishes in the request, so a refusal at E8 is answered and its reservation released; only an in-process
        // admission or an unlimited bucket may be answered early
        let quota_ok = !matches!(
            self.quota,
            Some(QuotaCommit {
                mode: QuotaMode::Reserved { .. },
                ..
            })
        );
        // WP-D2-02 (SEAM-16 INV-EXT-18, SEAM-05 INV-IO-01): a PUT with a bound object.pre-publish gate is never answered
        // before its publication: the gate runs at W5 on the synchronous path only, and the early job never runs it;
        // likewise an UploadPart with a bound multipart.part-ready gate (WP-D2-03 task 3, run before the part commit on
        // the synchronous path only), so a part the gate would refuse is never answered PartStaged early
        #[cfg(feature = "data-path")]
        // S3.3 G6: nor is a PUT whose release needs its earlier gates' receipts (decided at W5 only)
        let ungated =
            self.pre_publish.is_none() && self.part_ready.is_none() && self.prior.is_empty();
        #[cfg(not(feature = "data-path"))]
        let ungated = true;
        // q87 MP1: a part is answered early only with its one record held (its OBJECT_META v3 rides that record); S6.21
        // gap 3d': or the last of its 2..=16 records (v5 with the part section), or a chain's final record (q79 C8b)
        let part_ok = self.part.is_none() || self.deferred.is_some();
        self.outcome == Outcome::Pending
            && quota_ok
            && part_ok
            // S4.6 slice 3: the holder's PUT (S5.12 step 2b: or part) is never answered before its guarded publication
            // or part commit (two-sync): the ordered, answered part path carries no holding
            && self.writer.is_none()
            // SEAM-05 INV-IO-01: S6.21 gap 3e, unconditional, or If-None-Match on a whole PutObject with the conditional
            // key on a single-holder start (decided at its answer under the key writer's fence, `route_put::bench_permit`)
            && self.one_sync_condition()
            // SEAM-05 INV-IO-01: (S4.7 folder ACL slice B) a pinned PUT is never answered before the W6 transaction that
            // holds its G3 HeadIs: a moved head must refuse it (IO_SELECTION_MOVED), never be found after an answer
            && self.req.expected_head.is_none()
            && (ready.inline().is_none() || self.holds_deferred())
            && (chunk_count(ready.receipts().len()) == 0 || chained)
            && raw
            && meta_ok
            && ungated
            // S4.12: an erasure-coded PUT is never answered early: the early job publishes no stripe rows
            && ready.ec().is_none()
            // Rob q125: nor is a PUT written as m + 1 copies under the EC layout (it is published before its answer)
            && ready.copies().is_none()
    }

    /// Option (A): asks this PUT to write its OBJECT_META record after its verdict, before its early answer (`Some`:
    /// the start's [`super::bench_ack::BenchAck::settles`] token, also what lets that answer carry a T1 carried ref).
    #[cfg(feature = "data-path")]
    pub(crate) fn set_object_meta(&mut self, settles: Option<super::bench_ack::Settles>) {
        self.object_meta = settles;
    }

    /// S6.20 E3b-3: the request's kernel-minted context (the T1 reserve reads its namespace; the sealer kick queues it).
    pub(crate) fn context(&self) -> &RequestContext {
        &self.ctx
    }

    /// S6.20 E3b-3: the T1 reserve check the early answer re-runs just before the carrier's flush
    /// (`route_put::bench_permit` set it after the check before the place passed).
    #[cfg(feature = "data-path")]
    pub(crate) fn set_reserve_check(&mut self, check: Option<super::audit_reserve::ReserveCheck>) {
        self.reserve = check;
    }

    /// S6.20 E3b-3: the early answer's re-check found the T1 reserve Unknown, so the caller publishes before it answers
    /// (`Unsent::publish_inline`): an Unknown reserve never answers one-sync.
    pub(crate) fn publish_before_answer(&self) -> bool {
        self.publish_first
    }

    /// S6.20 E3b-3: refuses this PUT at a T1 reserve floor with `TEL_AUDIT_RESERVE_FULL` and abandons its candidate:
    /// nothing is answered and nothing is published.
    pub(crate) fn refuse_reserve_full(&mut self) -> PutRefused {
        let e = code(nv_stx_errors::tel::TEL_AUDIT_RESERVE_FULL);
        // SEAM-18 INV-TEL-02: refused rather than answered before its audit event can be admitted
        let r = refusal(PutCheck::Audit, engine_status(&e), e, false);
        self.abandon(r)
    }

    /// q79 C4: the earlier records a chained body's v6 value lists: the final chunk's, every record of the body past the
    /// last full chunk but the final record itself (0 when the final chunk is the final record alone).
    #[cfg(feature = "data-path")]
    fn final_earlier(planned: usize) -> usize {
        let full = chunk_count(planned)
            .saturating_sub(1)
            .saturating_mul(CHUNK_WIDTH);
        planned.saturating_sub(1).saturating_sub(full)
    }

    /// Option (A): whether this PUT's OBJECT_META value, with an ETag at its 64-byte bound, fits
    /// `object_meta::MAX_OBJECT_META_LEN` (the fixed part is `object_meta::FIXED`, v2's 190 bytes since E3a, its 2-byte
    /// `tag_count` included; the principal at most `object_meta::MAX_PRINCIPAL`; each metadata entry 4 + name + value;
    /// each tag 4 + key + value; q79 slice 3: `earlier` v7 entries of `object_meta::EARLIER_ENTRY_LEN` and the sections
    /// byte, for a held last record). A PUT that does not fit is never held, so it takes the synchronous
    /// publication (two syncs) and is never refused for it. A tag the codec cannot carry does not fit either: S3
    /// bounds a tag in characters (128 key, 256 value), the codec in bytes, so a multi-byte key S3 accepts can be over
    /// `object_meta::MAX_TAG_KEY` (a held PUT whose value does not encode is refused, `permit_early`).
    #[cfg(feature = "data-path")]
    fn object_meta_fits(&self, earlier: usize, chain: bool) -> bool {
        use nv_stx_format::object_meta::{MAX_TAG_KEY, MAX_TAG_VALUE, MAX_TAGS};
        let m = &self.req.metadata;
        if m.tags.len() > MAX_TAGS
            || m.tags
                .iter()
                .any(|(k, v)| k.is_empty() || k.len() > MAX_TAG_KEY || v.len() > MAX_TAG_VALUE)
        {
            return false;
        }
        let entries: usize = m
            .user_metadata
            .iter()
            .map(|(n, v)| 4 + n.len() + v.len())
            .sum();
        let tags: usize = m.tags.iter().map(|(k, v)| 4 + k.len() + v.len()).sum();
        // q87 MP1: a part's v3 section, its checksum at its bound
        let part = if self.part.is_some() {
            26 + nv_stx_format::object_meta::MAX_PART_CHECKSUM
        } else {
            0
        };
        // S6.21 gap 3e: the condition section a conditional carrier records (`Self::meta_condition`), 0 for none
        let condition = self.meta_condition().map_or(0, |c| c.encoded_len());
        // S6.21 gap 3f(i) A: the dedup section a dedup bucket's carrier records (its fingerprint key version)
        let dedup = if self.dedup_bucket() {
            nv_stx_format::object_meta::DEDUP_SECTION_LEN
        } else {
            0
        };
        let len = nv_stx_format::object_meta::FIXED
            + part
            + nv_stx_format::object_meta::MAX_PRINCIPAL
            + 64
            + self.req.key.as_bytes().len()
            + m.content_type.len()
            + entries
            + tags
            + condition
            + dedup
            + if earlier > 0 || chain {
                1 + nv_stx_format::object_meta::EARLIER_ENTRY_LEN * earlier
            } else {
                0
            }
            // q79 C4: v6's chain section (chunk count, the final chunk's identities, the last link)
            + if chain {
                nv_stx_format::object_meta::CHAIN_SECTION_LEN
            } else {
                0
            };
        len <= nv_stx_format::object_meta::MAX_OBJECT_META_LEN
    }

    /// Option (A) 1-sync: holds this PUT's one record until after its verdict, when it is written with its
    /// OBJECT_META under one `fdatasync` ([`Self::flush_deferred`]). Only a PUT that will be [`Self::early_eligible`]
    /// whatever its body (a whole, unconditional PutObject of one record whose metadata fits, into a raw or, S6.21 T1, a
    /// compressed-only bucket: [`one_sync_transforms`]); called right after
    /// [`Self::accept`], before any window. Returns whether the record is held.
    ///
    /// q79 slice 3: with `multi_record` (`object_meta_one_sync_multi_record`), a PutObject of 2..=16 records whose v5
    /// value fits holds its LAST record instead, written with its OBJECT_META v5 once every earlier record is durable
    /// (SEAM-05 ruling (a) of lane nv-stx on #2169). S6.21 gap 3d': an UploadPart of 2..=16 records (4-64 MiB at the
    /// product's 4 MiB records) is held the same way, its v5 value carrying the part section (as MP1's v3 and C8b's v6
    /// do), only with `multipart_parts` (`object_meta_one_sync_multipart_parts`, off by default) as well as
    /// `multi_record`; a compressed bucket's part or a conditional one never is.
    #[cfg(feature = "data-path")]
    pub(crate) fn defer_for_bench(
        &mut self,
        multi_record: bool,
        chained: bool,
        multipart_parts: bool,
    ) -> bool {
        // S6.21 T1 (SEAM-05 owner ruling, 22 Nov 2026): a single or last record is held for a raw bucket, or for a
        // compressed-only bucket's whole PutObject (its held record compressed through the session's codec); never for
        // a compressed bucket's UploadPart, nor with encryption or dedup (two-sync)
        // S6.21 gap 3f(i) A: a dedup bucket's whole, unconditional PutObject is held only with the dedup-miss gate, its
        // session told first that its held record may carry (`allow_dedup_miss_carrier`); a conditional or multipart
        // dedup PUT never is (condition 5)
        let dedup = self.dedup_bucket();
        let dedup_ok = !dedup
            || (self.dedup_one_sync.is_some()
                && self.part.is_none()
                && matches!(self.req.conditional, PutCondition::None));
        let carrier = dedup_ok
            && one_sync_transforms(self.ctx.bucket(), self.part.is_some(), dedup)
            && (!dedup
                || self
                    .ingest
                    .as_mut()
                    .is_some_and(|i| i.allow_dedup_miss_carrier()));
        // q79 C4: a chain's carriers stay raw only (the S6.21 T1 ruling covers single and last records); S6.21 gap
        // 3f(i) A: and never a dedup body's (its chunks are not decided all-miss before their links are written)
        let raw = carrier
            && !dedup
            && self
                .ctx
                .bucket()
                .is_some_and(|b| matches!(b.compression, nv_stx_types::profile::Selection::None));
        // q87 MP1: an UploadPart is held as a PUT is (its OBJECT_META is v3, with the part section)
        // (S4.7 folder ACL slice B) a pinned PUT is never answered early (`early_eligible`), so it holds nothing either
        // S6.21 gap 3e: a whole PutObject with If-None-Match is held too when the conditional key is on (single holder)
        let condition_ok = self.one_sync_condition();
        if condition_ok
            && self.req.expected_head.is_none()
            && carrier
            && self.object_meta_fits(0, false)
            && let Some(ingest) = self.ingest.as_mut()
        {
            self.deferring = ingest.defer_single_record();
        }
        let earlier = self
            .ingest
            .as_ref()
            .map_or(0, |i| i.planned().saturating_sub(1));
        // S6.21 gap 3d': an UploadPart too, only with `multipart_parts` (`object_meta_one_sync_multipart_parts`, off by
        // default): its v5 value carries the part section, which `object_meta_fits` counts; its part commit is MP1's
        // (one page, no leaves), so the replay re-stages the part, never a version. A part is never pinned (accept
        // sets no `expected_head` for one); PutObject's rule is unchanged
        if !self.deferring
            && multi_record
            && (self.part.is_none() || multipart_parts)
            && earlier >= 1
            && condition_ok
            && carrier
            && self.object_meta_fits(earlier, false)
            && let Some(ingest) = self.ingest.as_mut()
        {
            self.deferring = ingest.defer_last_record();
            self.deferring_last = self.deferring;
        }
        // q79 C4 (design note S6.19-q79-design-chunked): a stream-lane body of more than 16 records is held as a chain
        // (its link records written as its chunks complete, its final record held), its chunk identities minted here,
        // at admit; its v6 value lists only the final chunk's earlier records, plus the chain section
        // q79 C8b: an UploadPart too (its v6 value with the part section); its chunk commits become its leaves
        let planned = earlier.saturating_add(1);
        let chunks = chunk_count(planned);
        if !self.deferring
            && chained
            && chunks > 0
            && condition_ok
            && raw
            && self.object_meta_fits(Self::final_earlier(planned), true)
            && let Some(ids) = self.mint_chunk_ids(chunks)
            && let Some(ingest) = self.ingest.as_mut()
            && ingest.defer_chained(ids.clone())
        {
            self.deferring = true;
            self.deferring_last = true;
            self.chain_ids = ids;
        }
        self.dedup_held = dedup && self.deferring;
        self.deferring
    }

    /// q79 C4: `n` chunk identities, kernel-minted; `None` on an entropy failure (the PUT is then not held, never a
    /// substitute ID, SEAM-02 INV-DM-24).
    #[cfg(feature = "data-path")]
    fn mint_chunk_ids(&mut self, n: usize) -> Option<Vec<ChunkIds>> {
        (0..n)
            .map(|_| {
                Some(ChunkIds {
                    commit_id: ids::mint::<Storage, CommitKind>(&mut self.entropy).ok()?,
                    manifest_id: ids::mint::<Storage, ManifestKind>(&mut self.entropy).ok()?,
                })
            })
            .collect()
    }

    /// q79 C4: whether this PUT's held tail is a chain (C2): its chunk identities were minted at admit and the ingest
    /// handed the final record over with the chain's tail.
    #[cfg(feature = "data-path")]
    fn chained(&self) -> bool {
        !self.chain_ids.is_empty() && self.deferred.as_ref().is_some_and(|d| d.chain().is_some())
    }

    /// Option (A) 1-sync: writes the held record, with `meta` as its OBJECT_META (the early path) or plain
    /// (`None`: a fallback to the synchronous publication), adds its receipt to the body and stages the manifest (the
    /// worker becomes ready to publish).
    ///
    /// # Errors
    /// `ERR_INTERNAL` with nothing held or no ready body; the store's error.
    #[cfg(feature = "data-path")]
    async fn flush_deferred(&mut self, meta: Option<Vec<u8>>) -> Result<(), PutRefused> {
        let Some(held) = self.deferred.take() else {
            return Err(internal(PutCheck::Order));
        };
        // S6.21 (q79): an inline body is published inline, so its record is only the commit mark (and the replay's
        // copy): written with the mark on the early path, not at all on the synchronous one (inline is durable with
        // its publication), and never a receipt of the body
        let inline = self.ready.as_ref().is_some_and(|r| r.inline().is_some());
        if inline && meta.is_none() {
            return self
                .worker
                .manifest_staged()
                .map_err(|_| internal(PutCheck::Order));
        }
        let id = Minted(&mut self.entropy)
            .record_id()
            .map_err(|e| refusal(PutCheck::Engine, engine_status(&e), e, false))?;
        let t = super::spans::Timer::start();
        let marked = meta.is_some();
        let written = held.write(id, meta).await;
        t.end(
            if marked {
                "bench.object_meta"
            } else {
                "bench.deferred_plain"
            },
            written.is_ok(),
        );
        let receipt = match written {
            Ok(r) => r,
            // the store answered the marked write as done but its receipts do not name the record: the mark may be
            // durable (SEAM-20 INV-ERR-13), as below
            Err(f) if f.written && marked => return Err(self.mark_durable_refused()),
            // q79 slice 3 (SEAM-05 ruling (a) condition 4): a held last record's failed carrier write or sync leaves its
            // mark's durability unknown, so the outcome is open (ERR_OUTCOME_UNKNOWN with this PUT's commit, withdrawn
            // through the marker by the route), never a definite refusal; the single-record path is unchanged
            Err(_) if marked && self.deferring_last => return Err(self.mark_durable_refused()),
            Err(f) => {
                return Err(refusal(
                    PutCheck::Engine,
                    engine_status(&f.error),
                    f.error,
                    false,
                ));
            }
        };
        self.mark_written = marked;
        // S6.21 (q79): an inline body's record is only the commit mark, never a receipt of the body
        let staged = match self.ready.as_mut() {
            Some(ready) => {
                // S6.21 gap 3f(i) A: a dedup carrier's receipt joins the body with its fingerprint (`fresh` row), so the
                // publication's RecordDirectory entry is fingerprinted and the index learns it after the commit
                (inline || ready.push_deferred_record(&held, receipt).is_ok()) && {
                    // MVP §9 step 4: the one record is durable now; the matched, persisted verdict makes the worker ready
                    self.worker.manifest_staged().is_ok()
                }
            }
            None => false,
        };
        match (staged, marked) {
            (true, _) => Ok(()),
            // SEAM-20 INV-ERR-13: (nv-stx3's E3b-2 residual) the carrier and its mark are durable, so the next start
            // replays this PUT. A step after the write failed: the outcome is open, never the step's own refusal
            (false, true) => Err(self.mark_durable_refused()),
            // a plain record (the synchronous fallback) carries no mark: nothing replays it, the refusal is definite
            (false, false) => Err(internal(PutCheck::Order)),
        }
    }

    /// Option (A) 1-sync: the held record was written with its OBJECT_META mark.
    #[cfg(feature = "data-path")]
    pub(crate) fn mark_written(&self) -> bool {
        self.mark_written
    }

    /// [`Self::permit_early`] after its flush: `r`, unless a held record was written with its OBJECT_META mark (the
    /// next start replays it), when the outcome is open ([`Self::mark_durable_refused`]).
    fn after_the_mark(&mut self, r: PutRefused) -> PutRefused {
        #[cfg(feature = "data-path")]
        if self.mark_written {
            return self.mark_durable_refused();
        }
        r
    }

    /// Option (A) 1-sync: the answer when a held record and its OBJECT_META mark are durable but a later step fails.
    /// The next start replays the mark, so the outcome is open: the unresolved `IO_COMMIT_AMBIGUOUS` with this PUT's
    /// `CommitId` (reconciled through the marker), and the stream's segments are kept (`publish_began`), as for a
    /// publication whose outcome is open. The route then withdraws the mark ([`Self::withdraw_durable_mark`]).
    #[cfg(feature = "data-path")]
    fn mark_durable_refused(&mut self) -> PutRefused {
        // SEAM-05 INV-IO-23: metadata may come to reference the carrier, so nothing it shares is reclaimed
        self.publish_began = true;
        self.mark_durable = true;
        self.unresolved()
    }

    /// Option (A) 1-sync: [`Self::mark_durable_refused`] ran, so the next start would replay this PUT's mark.
    #[cfg(feature = "data-path")]
    pub(crate) fn mark_durable(&self) -> bool {
        self.mark_durable
    }

    /// Option (A) 1-sync, a PUT refused after its mark became durable: settles its `CommitId` through the marker
    /// before the answer, while the PUT still holds its key's place (so a DELETE of the key waits for it, its read
    /// barrier). The reconcile writes `Abandoned` over the absent marker, the replay never publishes an `Abandoned`
    /// commit, and the refusal is then definite; a marker the reconcile cannot settle keeps the outcome open.
    #[cfg(feature = "data-path")]
    pub(crate) async fn withdraw_durable_mark(&mut self, publisher: &impl Publish) -> PutRefused {
        let settled = publisher
            .reconcile(&self.ctx, &self.req, self.commit_id)
            .await;
        // the CommitId pairs this answer (SEAM-18 fields) with the replay's line for the same mark
        let commit = u128::from_be_bytes(*self.commit_id.as_bytes());
        match settled {
            // SEAM-05 INV-IO-21: the commit can never land (the replay skips an Abandoned marker): a definite refusal
            Ok(Reconciled::Withdrawn | Reconciled::Abandoned) => {
                tracing::warn!(
                    commit_id = %format_args!("{commit:032x}"),
                    "exec put: a one-sync PUT refused after its mark was durable; its commit is withdrawn"
                );
                internal(PutCheck::Order)
            }
            // nothing published it, and a marker that is not withdrawn may still be replayed: the outcome stays open
            Ok(Reconciled::Committed { .. } | Reconciled::Absent) | Err(_) => {
                tracing::error!(
                    commit_id = %format_args!("{commit:032x}"),
                    "exec put: a one-sync PUT's durable mark could not be withdrawn; answered outcome-unknown"
                );
                self.unresolved()
            }
        }
    }

    /// Option (A): this PUT's OBJECT_META value (v2), naming the record that carries it as the whole object (1-sync: no
    /// record list), with the request ID and `audit_event_id`, the T1 event's ID drawn before the answer, so the
    /// replay writes that very event. `None` when it does not encode (a bound).
    #[cfg(feature = "data-path")]
    fn object_meta_value(
        &self,
        etag: &[u8],
        part_checksum: Option<&[u8]>,
        committed_at_ns: i64,
        audit_event_id: AuditEventId,
    ) -> Option<Vec<u8>> {
        use nv_stx_format::object_meta::{
            MetaAudit, MetaChain, MetaEarlierRecord, MetaPart, ObjectMetaV1,
        };
        let ready = self.ready.as_ref()?;
        // q79 slice 3 option (a): a held last record names every earlier record (all durable, their receipts in object
        // order) with its logical length and whole-payload CRC-32C from its receipt, so the replay can rebuild and
        // check the body from its blocks (OBJECT_META v7/v8); a held single record is the whole object
        let entries = self.deferred.as_ref().map_or(&[][..], |d| d.earlier());
        // q79 C4: a chained body's v8 lists only its final chunk's earlier records; the rest are named along the chain
        let chain = self.deferred.as_ref().and_then(|d| d.chain());
        let start = match chain {
            Some(c) => usize::try_from(c.chunks)
                .ok()?
                .checked_sub(1)?
                .checked_mul(CHUNK_WIDTH)?,
            None => 0,
        };
        let listed = ready.receipts().get(start..)?;
        // SEAM-04 INV-PF-13: the held entries are exactly the receipts the body publishes, entry for entry (record,
        // locator, length, CRC), or no value is written and the held PUT is refused (`permit_early`), never answered
        // over a carrier naming other records
        if self.deferring_last
            && (entries.len() != listed.len()
                || entries
                    .iter()
                    .zip(listed)
                    .any(|(e, r)| *e != nv_stx_object_io::pipeline::put::earlier_entry(r)))
        {
            return None;
        }
        let earlier: Vec<MetaEarlierRecord> = if self.deferring_last {
            entries.to_vec()
        } else {
            Vec::new()
        };
        let meta = ObjectMetaV1 {
            bucket: *self.req.bucket.as_bytes(),
            generation: *self.req.generation.as_bytes(),
            commit_id: *self.commit_id.as_bytes(),
            manifest_id: *self.manifest_id.as_bytes(),
            policy_generation: self.ctx.policy_generation().get(),
            placement_generation: self.placement,
            committed_at_ns,
            logical_length: ready.logical_length(),
            // q143 = B: v9 records "no whole digest" (flag clear) for a body that computed none, never zero bytes
            sha256: ready.sha256().copied(),
            etag: etag.to_vec(),
            key: self.req.key.as_bytes().to_vec(),
            content_type: self.req.metadata.content_type.clone(),
            // the principal the publication names as owner (`publication::version_rows`): replay mints its recovery
            // context for it (small-put-parity-replay.md §4)
            principal: nv_stx_types::Cbe::to_cbe_vec(self.ctx.principal()),
            user_metadata: self.req.metadata.user_metadata.clone(),
            // S4.6 (E3a): the acked tag set rides the same fdatasync, so the replay publishes it (never none)
            tags: self.req.metadata.tags.clone(),
            records: Vec::new(),
            // q79 slice 3: a v5 carrier (carrier code 2) is the body's last record, not the whole object
            carrier_is_object: !self.deferring_last,
            // SEAM-18 INV-TEL-02: the T1 event's non-derivable inputs ride the data fdatasync (no extra write or sync)
            audit: Some(MetaAudit {
                request_id: *self.ctx.request_id().as_bytes(),
                audit_event_id: *audit_event_id.as_bytes(),
            }),
            // q87 MP1: an UploadPart's v3 section, so the replay commits the part row (never a head), with the checksum
            // the lb matched (the Complete compares it)
            part: self.part.as_ref().map(|p| {
                let alg = p.wire.checksum_alg;
                MetaPart {
                    upload_id: *p.upload_id.as_bytes(),
                    part_number: u32::from(p.part_number),
                    checksum_alg: alg,
                    checksum: if alg == 0 {
                        Vec::new()
                    } else {
                        part_checksum.map(<[u8]>::to_vec).unwrap_or_default()
                    },
                }
            }),
            // a PUT or a part is never a Complete (q87 MP2b: the Complete's carrier is written by `complete_sync`)
            complete: None,
            earlier,
            chain: chain.map(|c| MetaChain {
                chunks: c.chunks,
                final_commit_id: *c.final_ids.commit_id.as_bytes(),
                final_manifest_id: *c.final_ids.manifest_id.as_bytes(),
                prev: c.prev.clone(),
            }),
            // SEAM-04 INV-PF-04: S6.21 gap 3e, a conditional carrier records the head it was decided against (sections
            // bit 4), which a pre-3e decoder refuses, so no older binary publishes it without its guard
            condition: self.meta_condition(),
            // SEAM-04 INV-PF-04: S6.21 gap 3f(i) A, an all-miss dedup carrier records the fingerprint key version of
            // every record's DEDUP_FINGERPRINT (sections bit 5), which a pre-3f decoder refuses, so no older binary
            // publishes it without indexing its records
            dedup_key_version: self.deferred.as_ref().and_then(|d| d.dedup_key_version()),
        };
        meta.encode().ok()
    }

    /// S6.21 gap 3f(i) A (SEAM-05 owner condition 1): whether this dedup PUT is an all-miss body still held as its
    /// carrier: the dedup-miss gate still open at the answer ([`Self::dedup_miss_still_open`]), a whole unconditional
    /// PutObject, its held record decided a clean miss under one key version (`DeferredRecord::dedup_key_version`), and
    /// no record of the body reused. Anything else is two-sync.
    #[cfg(feature = "data-path")]
    fn dedup_all_miss(&self) -> bool {
        self.dedup_miss_still_open()
            && self.part.is_none()
            && matches!(self.req.conditional, PutCondition::None)
            && self
                .deferred
                .as_ref()
                .is_some_and(|d| d.dedup_key_version().is_some())
            && self
                .ready
                .as_ref()
                .and_then(|r| r.dedup())
                .is_some_and(|rows| rows.reused.is_empty())
    }

    /// The permit of an [`Self::early_eligible`] stream, answered before its publication. Steps 1-4 run exactly as
    /// [`Self::permit`] runs them, the SEAM-14 `PUBLISH` re-run included, over the permit's own view read here (the
    /// D36 fold is not used: it would move the re-run into the publication, after the answer). Then the `Completed`
    /// is built from what the stream already holds (generation, ETag, commit, `null` version, and as audit evidence the
    /// T1 carried `AuditRef` when the PUT has a carrier record under a settling start (S6.20 E3b-2,
    /// [`carried_evidence`]), else the caller's: the T1 outbox position exists only once the publication commits), and
    /// the publication is returned as a [`super::bench_ack::Job`] holding the same request [`Self::publish_prepared`]
    /// would publish, less the gate.
    #[cfg(feature = "data-path")]
    #[allow(clippy::too_many_arguments, reason = "the permit's inputs, one each")]
    pub(crate) async fn permit_early<S, G>(
        &mut self,
        session: &ExecSession,
        reads: &ExecReads<S, G>,
        peer_admission: AdmissionRef,
        p: &px::FinalValidationPermit,
        audit: px::AuditEvidence,
        at: Instant,
    ) -> Early
    where
        S: PolicyStateStore + Sync,
        G: GuardStandIns + Sync,
    {
        self.permit_early_with(
            session,
            reads,
            peer_admission,
            p,
            audit,
            at,
            None,
            super::route_put::ordered_at_ns,
        )
        .await
    }

    /// [`Self::permit_early`] with the PUT's commit time issued by `issue`, called at most once, right after the
    /// permit view was read, with the view's TSO; never without one (a view with no TSO is refused retryable after its
    /// checks, never stamped from a clock). E3b-2 HIGH-2 fix: the order is place, then view (TSO), then issue under
    /// the BenchAck lock. The caller took the PUT's early place BEFORE this call (`BenchPut::start`, the place a drain
    /// or gate checks), and `issue` is that place's `Slot::issue`; every exit after this returns without an answer
    /// releases the place when the caller drops its slot.
    ///
    /// S6.28 A′: `early` is this PUT's permit view read while its body streamed (`route_put::serve_put`, after the place
    /// was taken); it is used only while younger than [`early_view_bound`], else the view is read here as before.
    #[cfg(feature = "data-path")]
    #[allow(clippy::too_many_arguments, reason = "the permit's inputs, one each")]
    pub(crate) async fn permit_early_with<S, G>(
        &mut self,
        session: &ExecSession,
        reads: &ExecReads<S, G>,
        peer_admission: AdmissionRef,
        p: &px::FinalValidationPermit,
        audit: px::AuditEvidence,
        at: Instant,
        early: Option<EarlyView>,
        issue: impl FnOnce(u64) -> i64,
    ) -> Early
    where
        S: PolicyStateStore + Sync,
        G: GuardStandIns + Sync,
    {
        if !self.early_eligible() {
            return Early::Answer(PutAnswer::Refused(internal(PutCheck::Order)));
        }
        let (scope, bucket) = self.read_scope();
        let t = super::spans::Timer::start();
        // q87 MP1: a part reads its upload in its view's snapshot at its `T` (Initiated, and the checksum algorithm
        // requested at Create); anything else takes two-sync, which refuses it as before. A part has no head to order.
        if let Some(part) = &self.part {
            let view = reads
                .view_for_part(
                    &session.peer,
                    peer_admission,
                    scope,
                    bucket,
                    &self.req.key,
                    part.upload_id,
                )
                .await;
            t.end("cp019.permit_view", view.is_ok());
            let wanted = part.wire.checksum_alg;
            let (view, order_ts) = match view {
                Ok((_, _, None)) => return Early::Normal,
                Ok((_, _, Some(u)))
                    if wanted != 0 && u.checksum_alg != 0 && wanted != u.checksum_alg =>
                {
                    return Early::Normal;
                }
                Ok((v, ts, Some(_))) => (Some(v), ts),
                Err(_) => (None, None),
            };
            // a part is never a version: no versioning is decided for it
            return self
                .permit_early_over(session, view, order_ts, p, audit, at, issue, None)
                .await;
        }
        // S6.28 A′ (XO ruling (a), 12 Nov 2026): the view read while the body streamed answers only while its decision is
        // no older than a Dispatch view's lease answer may be (`read_lease::LEASE_TTL`, timed from before its TSO was
        // asked for); a large or slow body discards it and the view is read now, after the body, as before
        let early = early.filter(|e| e.read_at.elapsed() <= early_view_bound());
        let view = match early {
            Some(e) => e.view,
            None => {
                let view = reads
                    .view_for_put(&session.peer, peer_admission, scope, bucket, &self.req.key)
                    .await;
                t.end("cp019.permit_view", view.is_ok());
                view
            }
        };
        let (view, order_ts) = match view {
            // SEAM-06 INV-LK-04: S6.25 slice 1 item 1, the key's writer lock read at this PUT's T (the snapshot its
            // guards and order stamp are decided at): a record the publication guard refuses, or one that does not
            // read, makes the PUT ineligible, so it is answered only after its own publication's in-transaction check
            Ok((
                _,
                _,
                _,
                nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::KeyLock::Refuses(code),
            )) => {
                return Early::Locked(code);
            }
            // SEAM-05 INV-IO-07: S6.21 gap 3e (owner condition 2), a conditional PUT is decided here, at its T, under the
            // key writer's fence (every pending answered write of the key published first, so pending counts as the
            // head): only a key with no head row at all is answered one-sync (its carrier records ExpectAbsent); any head
            // row takes two-sync, whose G3 answers it (412 over a current object, as before)
            Ok((_, _, order, _))
                if self.decides_condition()
                    && order != nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::HeadOrder::Absent =>
            {
                return Early::HeadPresent;
            }
            // S6.22 slice A2: a head stamped before raw TSO ordering is replaced by one two-sync write, never compared
            Ok((
                _,
                _,
                nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::HeadOrder::PreTso,
                _,
            )) => {
                return Early::Normal;
            }
            // SEAM-05 INV-IO-01: one-sync is off for lock-enabled buckets (OL2 D1, nv-stx5 + nv-stx-8c, 10 Nov 2026).
            // Field 64 present in the view at this PUT's T: it is answered only after its own publication, whose G11
            // may refuse it, so a G11 refusal never loses an acknowledged PUT. Absent at T, the bucket had no rule at the
            // PUT's order stamp, and its publication is never re-judged (`RetentionJudgement::DecidedAtStamp`)
            Ok((v, _, _, _)) if !v.bucket_lock().is_empty() => {
                return Early::LockEnabled;
            }
            Ok((v, ts, _, _)) => (Some(v), ts),
            Err(_) => (None, None),
        };
        // S4.32 S5 part 3 (item 1, nv-stx5's slice G MED): a bound write (C3/D2) reads the bucket's versioning again
        // here, at commit time, from the permit view its guards are decided in (the authoritative source this commit
        // consults), never the W1 view's held state: any versioned state (Enabled, Suspended) runs it two-sync, counted
        // as its own reason, so a stale "unversioned" W1 view never acks a versioned write one-sync
        if self.bound_copies
            && let Some(v) = view.as_ref()
            && !unversioned_state(v.bucket_versioning())
        {
            // SEAM-05 INV-IO-01: never an early ack of a bound write into a versioned bucket
            return Early::BoundVersioned;
        }
        // S6.24 slice 1: the answer's versioning is decided here, at T, on the bucket's state in this view; a state this
        // build does not answer one-sync takes two-sync (no view: refused below, never answered)
        let disposition = match view
            .as_ref()
            .map(|v| early_disposition(v.bucket_versioning()))
        {
            Some(None) => return Early::Versioned,
            Some(Some(d)) => Some(d),
            None => None,
        };
        self.permit_early_over(session, view, order_ts, p, audit, at, issue, disposition)
            .await
    }

    /// [`Self::permit_early_with`] past its view read: steps 1-4 over `view`, ordered by its TSO `order_ts`, its commit
    /// time issued from that TSO by `issue`.
    #[allow(
        clippy::too_many_arguments,
        reason = "permit_early_with's own arguments past the view read, which a part reads apart"
    )]
    async fn permit_early_over(
        &mut self,
        session: &ExecSession,
        view: Option<super::bed_authority::ExecView>,
        order_ts: Option<u64>,
        p: &px::FinalValidationPermit,
        audit: px::AuditEvidence,
        at: Instant,
        issue: impl FnOnce(u64) -> i64,
        disposition: Option<nv_stx_object_io::pipeline::versioning::PublishDisposition>,
    ) -> Early {
        // TEST ONLY: the E3b-2 HIGH-2 DENY tests hold the PUT here, between its view read and its issue
        #[cfg(test)]
        super::bench_ack::after_permit_view();
        // SEAM-05 INV-IO-01: S6.21 gap 3e (the SEAM-05 owner's ruling on review M1), the single-holder state is read
        // again here, under the key writer's fence and before the commit time is issued or anything is prepared: a start
        // demoted since admit (`BenchAck::demote_lifted`) answers this conditional PUT two-sync (a cluster stays
        // two-sync), never one-sync against this process's local state alone. A demotion after this point meets a PUT
        // already decided and placed, which the cross-node window orders like any answered one-sync PUT.
        #[cfg(feature = "data-path")]
        if self.decides_condition() && !self.still_single_holder() {
            return Early::Demoted;
        }
        // SEAM-05 INV-IO-01: S6.21 gap 3f(i) A, likewise a dedup bucket's all-miss PUT (the only dedup PUT on this
        // path): its dedup-miss gate is read again here, after the view and before the issue, so a start demoted since
        // `early_eligible` answers it two-sync (a cluster stays two-sync), its held record written plainly
        #[cfg(feature = "data-path")]
        if self.dedup_bucket() && !self.dedup_miss_still_open() {
            return Early::Demoted;
        }
        // E3b-2 HIGH-2 fix: the commit time, from this view's TSO, under the BenchAck lock (the place was taken before
        // the view was read); no TSO, no time
        let committed_at_ns = order_ts.map(issue);
        // PILOT (D9-4): step 6 over the admitted guard digest, as permit_over_reads' unfolded path
        let pilot = view
            .as_ref()
            .map(|v| super::bed_authority::PilotView::new(v, Some(self.guard_digest)));
        let authority = pilot.as_ref().map(|v| v as &dyn ExecAuthority);
        let prepared = match self.prepare(session, authority, p, at) {
            Ok(Some(prepared)) => prepared,
            Ok(None) => return Early::Answer(PutAnswer::Ignored),
            Err(r) => return Early::Answer(PutAnswer::Refused(r)),
        };
        // S6.22 slice A: the order stamp is the permit view's own TSO, so its guards were decided at that same timestamp;
        // E3b-2 HIGH-2: the view was read after the PUT's place was taken, and its commit time was issued from that TSO
        // (`issue`), after every commit time issued before (the process's monotonic clock). A view without one (no
        // TSO) is refused retryable, never stamped from a clock; the caller's slot then releases the place.
        let Some(committed_at_ns) = committed_at_ns else {
            let r = refusal(
                PutCheck::Engine,
                RpcStatus::AuthorityUnavailable,
                NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build(),
                false,
            );
            return Early::Answer(PutAnswer::Refused(self.abandon(r)));
        };
        self.early_answer(prepared, audit, committed_at_ns, disposition)
            .await
    }

    /// The `Completed` of a prepared stream and its background publication (see [`Self::permit_early`]).
    async fn early_answer(
        &mut self,
        prepared: Prepared,
        audit: px::AuditEvidence,
        committed_at_ns: i64,
        disposition: Option<nv_stx_object_io::pipeline::versioning::PublishDisposition>,
    ) -> Early {
        // S6.24 slice 1: a PUT's answer names the version its disposition at T gives it (`x-amz-version-id`, the
        // generation's token, for an Enabled bucket's), none for an Unversioned bucket's; a PUT reaches here only with
        // its view's disposition (a part has none and names no version)
        let (versioned, unversioned) = match (&self.part, disposition) {
            (Some(_), _) => (false, true),
            (None, Some(d)) => answer_versioning(d),
            (None, None) => {
                let r = internal(PutCheck::Engine);
                return Early::Answer(PutAnswer::Refused(self.abandon(r)));
            }
        };
        // ruling A5's pre-ack site: the T1 outbox reserve tier is re-read below, before the carrier's flush (S6.20 E3b-3)
        // the IDs publish_folded draws, drawn here, before the probe and the answer (the T1 event's ID rides the
        // OBJECT_META, E3, and names the event in the answer's carried ref, E3b-2)
        let (Ok(audit_event_id), Ok(outbox_event_id), Ok(handoff_event_id)) = (
            ids::mint::<Storage, AuditEventKind>(&mut self.entropy),
            ids::mint::<Storage, OutboxEventKind>(&mut self.entropy),
            ids::mint::<Storage, OutboxEventKind>(&mut self.entropy),
        ) else {
            let r = internal(PutCheck::Engine);
            return Early::Answer(PutAnswer::Refused(self.abandon(r)));
        };
        // q79 C4: a chained body's first chunk transaction commits its CP-017 handoff under this ID
        let staged_event_id = if self.chain_ids.is_empty() {
            None
        } else {
            match ids::mint::<Storage, OutboxEventKind>(&mut self.entropy) {
                Ok(id) => Some(id),
                Err(_) => {
                    let r = internal(PutCheck::Engine);
                    return Early::Answer(PutAnswer::Refused(self.abandon(r)));
                }
            }
        };
        // S6.20 E3b-2 (B4): a carrier record (the held one-sync record, which will hold this event's MetaAudit) under a
        // settling start (C1) is answered with the T1 carried ref; with no carrier (OBJECT_META off: the bench ceiling)
        // the caller's required:false stays, never a claim. A ref that does not encode refuses the PUT, never a fallback
        let carried = match (self.object_meta, self.deferred.is_some()) {
            (Some(settles), true) => {
                let partition = nv_stx_object_io::pipeline::committed_event::partition_of(
                    self.req.bucket,
                    &self.req.key,
                );
                match carried_evidence(
                    settles,
                    &self.ctx,
                    partition,
                    audit_event_id,
                    self.commit_id,
                ) {
                    Some(e) => Some(e),
                    None => {
                        let r = internal(PutCheck::Audit);
                        return Early::Answer(PutAnswer::Refused(self.abandon(r)));
                    }
                }
            }
            _ => None,
        };
        let evidence = carried.unwrap_or(audit);
        // q87 MP1: a part's answer is its PartStaged at its order stamp (the part generation its publication commits)
        let part_generation = u64::try_from(committed_at_ns).unwrap_or(0);
        // D9: evidence that could never make a valid Completed is refused before anything is answered or published
        // S6.24 slice 1: the answer is versioned by the disposition decided at T (an Unversioned bucket's names no
        // version, as before)
        let (kind, probe) = match &self.part {
            None => (
                TargetKind::Put,
                px::outcome::Kind::Committed(self.committed_outcome(
                    self.req.generation,
                    &prepared.etag,
                    versioned,
                    unversioned,
                )),
            ),
            Some(part) => (
                TargetKind::Part,
                px::outcome::Kind::PartStaged(self.part_outcome(
                    part,
                    part_generation,
                    &prepared.etag,
                )),
            ),
        };
        let probe = px::Completed {
            outcome: Some(px::Outcome { kind: Some(probe) }),
            audit: Some(evidence.clone()),
        };
        if part_generation == 0
            || validate_completed(&probe, kind, self.commit_id.as_bytes()).is_err()
        {
            let r = internal(PutCheck::Audit);
            return Early::Answer(PutAnswer::Refused(self.abandon(r)));
        }
        // S6.20 E3b-3: the T1 reserve again, the last check that can still refuse, IMMEDIATELY BEFORE the carrier's
        // flush (the IDs, the carried ref and the probe are built; nothing of this PUT is durable yet), not counting
        // this PUT's own place. A floor crossed since the check before the place refuses it with
        // `TEL_AUDIT_RESERVE_FULL`: the held record is dropped unwritten, so no OBJECT_META carrier exists for the
        // start's replay to publish and the code's `Effect::None` is true. After a successful flush nothing refuses on
        // the reserve's account (a refusal there would leave a durable carrier that the replay publishes: told
        // nothing happened, and it happened). Unknown never refuses; it only sets `publish_first`, which the caller
        // (`route_put::bench_permit`) reads after this returns, so the answer goes out behind its own publication.
        // The verdict is a point-in-time read, so taking it before rather than after the flush changes no outcome
        // Unknown can have; a flush failure still refuses on its own (below).
        {
            let recheck = self
                .reserve
                .as_ref()
                .map(|c| c.verdict(&self.ctx, self.req.bucket, 1));
            match recheck {
                // SEAM-18 INV-TEL-02: the tier is checked before any side effect, so the PUT is refused rather than acked
                // and nothing of it is performed (no durable carrier, no marker, version or E11 row)
                Some(super::audit_reserve::Verdict::Floor(_)) => {
                    if let Some(c) = self.reserve.clone() {
                        c.kick(&self.ctx, self.req.bucket);
                    }
                    return Early::Answer(PutAnswer::Refused(self.refuse_reserve_full()));
                }
                Some(super::audit_reserve::Verdict::Unknown) => self.publish_first = true,
                Some(super::audit_reserve::Verdict::Below(_)) | None => {}
            }
        }
        // option (A): the OBJECT_META record (object metadata + commit mark), durable before the answer, after
        // every check above that can still refuse; a failed write refuses the PUT, which then has no mark, and a step
        // failing after the write answers the outcome open (the mark is durable: `mark_durable_refused`)
        // (1-sync: the held data record itself carries it, under the data's one fdatasync)
        let marked = if self.deferred.is_some() {
            match self.object_meta_value(
                &prepared.etag,
                prepared.part_checksum.as_deref(),
                committed_at_ns,
                audit_event_id,
            ) {
                Some(meta) => self.flush_deferred(Some(meta)).await,
                None => Err(internal(PutCheck::Engine)),
            }
        } else {
            Ok(())
        };
        if let Err(r) = marked {
            return Early::Answer(PutAnswer::Refused(self.abandon(r)));
        }
        // SEAM-18 INV-TEL-02: a carried ref is answered only after that flush returned Ok: the carrier, with this
        // event's MetaAudit (object_meta_value, the same audit_event_id), is durable before the answer names it
        let audit = evidence;
        let Some(ready) = self.ready.take() else {
            let r = self.after_the_mark(internal(PutCheck::Order));
            return Early::Answer(PutAnswer::Refused(self.abandon(r)));
        };
        // from here metadata may reference the records: the stream's segments are kept whatever the outcome
        self.publish_began = true;
        // a PUT is answered before its publication only in a bucket that is not two-sync: an Unversioned one, whose
        // answer names no version, or (S6.24, single holder, every data-path build) an Enabled one, whose answer names
        // the version ID its disposition at T gives it, the generation's token, which its publication commits (a
        // versioning change makes the bucket two-sync and drains it before it commits, so the state does not move)
        // SEAM-05 INV-IO-01: BENCH CEILING ONLY, deliberately broken: this success precedes Committed (not crash-safe)
        let answered = match &self.part {
            None => {
                let outcome = self.committed_outcome(
                    self.req.generation,
                    &prepared.etag,
                    versioned,
                    unversioned,
                );
                self.worker.committed(outcome, audit).map_err(|_| ())
            }
            Some(part) => {
                let staged = self.part_outcome(part, part_generation, &prepared.etag);
                self.worker.part_staged(staged, audit).map_err(|_| ())
            }
        };
        #[cfg(test)]
        let answered = if FAIL_EARLY_COMMITTED.with(core::cell::Cell::get) {
            Err(())
        } else {
            answered
        };
        let job_part = self.part.as_ref().map(|p| super::bench_ack::JobPart {
            upload_id: p.upload_id,
            part_number: p.part_number,
            checksum_alg: p.wire.checksum_alg,
            checksum: prepared.part_checksum.clone(),
        });
        match answered {
            Ok(c) => {
                self.outcome = Outcome::Resolved;
                Early::Acked(
                    Box::new(c),
                    Box::new(super::bench_ack::Job {
                        ctx: Arc::clone(&self.ctx),
                        put: self.req.clone(),
                        verdict: prepared.verdict,
                        ready,
                        commit_id: self.commit_id,
                        manifest_id: self.manifest_id,
                        etag: prepared.etag,
                        committed_at_ns,
                        // S6.23 A2: an early answer's stamp is always its view's raw TSO (`ordered_at_ns`)
                        tso_ordered: true,
                        placement_generation: self.placement,
                        // R6: an in-process admission (or none); the hold ends with the background publication
                        quota: self.quota,
                        hold: self.quota_hold.take(),
                        audit_event_id,
                        outbox_event_id,
                        handoff_event_id,
                        // q79 C4: a chained body publishes chunked under its admit identities (never in a group)
                        chunks: self.chain_ids.clone(),
                        staged_event_id,
                        part: job_part,
                        complete: None,
                        // S6.24 slice 1: the versioning this PUT was answered under, decided at its T
                        disposition: if self.part.is_some() {
                            None
                        } else {
                            disposition
                        },
                    }),
                )
            }
            // unreachable after the evidence check; nothing was answered and nothing is published (a marked record's
            // mark is durable all the same: the outcome stays open)
            Err(()) => {
                let r = self.after_the_mark(internal(PutCheck::Audit));
                Early::Answer(PutAnswer::Refused(self.abandon(r)))
            }
        }
    }

    /// Test only: this stream's precondition (admission carries none today; the lb refuses a conditional PUT).
    #[cfg(test)]
    pub(crate) fn with_condition(&mut self, c: PutCondition) {
        self.req.conditional = c;
    }
}

/// The SEAM-08 audit evidence of a publication whose T1 `io.object.published` record sits at `at` in the namespace
/// outbox (WP-D0-11 (e)): `required`, with the SEAM-18 T1 `AuditRef` (namespace stream, the outbox partition twice,
/// the event's ID). `None` when the reference cannot be encoded (never a fabricated one: the caller keeps its own).
fn t1_evidence(
    ctx: &RequestContext,
    event: AuditEventId,
    at: nv_stx_metadata::authority::OutboxPosition,
) -> Option<px::AuditEvidence> {
    use nv_stx_telemetry::audit::proto;
    let ns = ctx.scope();
    let r = proto::AuditRef {
        stream: Some(proto::AuditStreamRef {
            scope: Some(proto::TelemetryScope {
                kind: proto::ScopeKind::Namespace as i32,
                tenant_id: ns.tenant.as_bytes().to_vec(),
                namespace_id: ns.namespace.as_bytes().to_vec(),
                ..Default::default()
            }),
            stream_kind: proto::StreamKind::T1 as i32,
            partition: at.partition.to_be_bytes().to_vec(),
        }),
        event_id: event.as_bytes().to_vec(),
        position: Some(proto::audit_ref::Position::Outbox(proto::OutboxPosition {
            partition: u32::from(at.partition),
            commit_order: at.commit_order,
        })),
    };
    let persisted = nv_stx_telemetry::audit::encode_audit_ref(&r).ok()?;
    Some(px::AuditEvidence {
        required: true,
        persisted,
    })
}

/// S6.20 E3b-2: the SEAM-08 audit evidence of a one-sync PUT answered before its publication (option (A)): `required`,
/// with the SEAM-18 T1 *carried* `AuditRef`: event `event` of stream T1 (the PUT's namespace, `partition`, the 2-byte
/// big-endian `committed_event::partition_of(bucket, key)`, where its E11 row will sit) was durably admitted by the
/// fdatasync of commit `commit`'s carrier record. Its outbox position is not assigned yet: a reader resolves it
/// through `PublicationMarker(commit)` (Committed: the event's row in `partition`; absent: Pending, the start's replay
/// publishes it under the same ID; Abandoned: Lost, an integrity alarm). `None` when it cannot be encoded (never a
/// fabricated one: the caller refuses the PUT). The [`super::bench_ack::Settles`] token is the proof that the
/// publication this answer precedes never withdraws its commit (SEAM-05 owner condition C1).
#[cfg(feature = "data-path")]
fn carried_evidence(
    _settles: super::bench_ack::Settles,
    ctx: &RequestContext,
    partition: u16,
    event: AuditEventId,
    commit: CommitId,
) -> Option<px::AuditEvidence> {
    use nv_stx_telemetry::audit::proto;
    let ns = ctx.scope();
    let r = proto::AuditRef {
        stream: Some(proto::AuditStreamRef {
            scope: Some(proto::TelemetryScope {
                kind: proto::ScopeKind::Namespace as i32,
                tenant_id: ns.tenant.as_bytes().to_vec(),
                namespace_id: ns.namespace.as_bytes().to_vec(),
                ..Default::default()
            }),
            stream_kind: proto::StreamKind::T1 as i32,
            partition: partition.to_be_bytes().to_vec(),
        }),
        event_id: event.as_bytes().to_vec(),
        position: Some(proto::audit_ref::Position::Carried(
            proto::CarriedPosition {
                commit_id: commit.as_bytes().to_vec(),
            },
        )),
    };
    // SEAM-18 INV-TEL-02: the codec validates the carried form (T1 only, 2-byte partition, a 16-byte non-zero commit)
    let persisted = nv_stx_telemetry::audit::encode_audit_ref(&r).ok()?;
    Some(px::AuditEvidence {
        required: true,
        persisted,
    })
}
