//! The relay of an authorized `PutObject` or `GetObject` to storage (pilot, goal 1: one S3 PUT and one GET end to end
//! through the real nv-stx-lb and nv-stx-storage). It runs after `from_s3` built the request's authority:
//!
//! 1. the kernel mints the request context from that authority (SEAM-02 §3.13), for the bucket and the exact key as
//!    the request named them (an unresolved target: storage resolves for itself, and its `revalidate` takes no
//!    resolved claim);
//! 2. GET: C2 `ResolveRead` pins the version (a delete marker is `404`, an unreleased version `403`); PUT: the lb kernel
//!    mints the write generation (SEAM-08 INV-RPC-37);
//! 3. the kernel issues the capability for the session's storage worker, over the accepted decision's guard set;
//! 4. [`exec`](super::exec) relays it (`ReserveCredits`, `Dispatch`, the body), and CP-021 renders the success.
//!
//! A `HeadObject` stops after step 2: it is answered from the resolved plan (length, ETag, type, time, version), with
//! no capability and no EXEC. A GET's `Range` resolves against the plan's length into `ReadTarget.range` (`206`, or
//! `416` when unsatisfiable).
//!
//! A GET's body is streamed to the client as storage's windows arrive (D9-4d), behind a head CP-021 renders with the
//! body's `Content-Length`; no whole-object buffer, so no GET size limit. A failure after the head aborts the
//! connection short of that length.
//!
//! Pilot limits: a PUT body is `Content-Length` framed (no `Transfer-Encoding: chunked`).

use std::time::Instant;

use nv_stx_auth::capability::CapKind;
use nv_stx_errors::{ErrorCode, NvStxError, auz, dm, err, ext, io, s3 as s3_codes};
use nv_stx_kernel::authority::capability::{self, HolderFacts, IssueRequest, op as cap_op};
use nv_stx_kernel::authority::{
    AuthenticatedNamespaceAuthority, LocalService, OwnedBucket, RequestParts, mint_request_context,
};
use nv_stx_kernel::ids;
use nv_stx_locks::time::MonotonicClock;
use nv_stx_metadata::lb_adapter::{
    LbReadPlan, LbVerifiedContext, NamespaceAuthorityView, ResolveRead,
};
use nv_stx_rpc::exec::client::ResolvedHead;
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use nv_stx_s3::adapter::{
    BodyValidator, ContentRange, Framing, ParsedRequest, ReceivedDigest, S3Error,
    S3ProtocolAdapter as _, S3Response, SuccessOutcome,
};
use nv_stx_s3::op::{
    Conditions, IfMatch, OperationArgs, PayloadMode, RangeSpec, S3OperationId,
    VerifiedRequestEvidence,
};
use nv_stx_s3::sigv4::SigningKeyProvider;
use nv_stx_types::context::{AccessClass, ObjectTarget};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{InternalGenerationId, InternalGenerationKind, ScopedCapabilityKind};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::processing::ReleaseState;
use nv_stx_types::scope::BucketScope;
use nv_stx_types::version::{PublicVersionId, VersionKind, VersionToken};
use nv_stx_types::{Cbe as _, DomainError, NamespaceScope, PublicVersionSelector};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite, AsyncWriteExt as _};
use zeroize::Zeroizing;

use super::Pipeline;
use super::authz::Decided;
use super::exec::{
    BODY_IDLE, CLIENT_GONE, DispatchParts, ExecClient, ExecFail, ExecPool, GetOut, INLINE_WINDOW,
    Picked, PutMetadata, PutStream,
};
use crate::meta::MetaHeader;
use crate::serve::respond::Entropy;
use crate::session::ExecPeer;

/// SEAM-07 §3.3's body progress deadline: the longest a PUT body may go without a byte (the exec body phase's
/// [`BODY_IDLE`], one value for both ends of the relay).
pub(super) const BODY_PROGRESS: std::time::Duration = BODY_IDLE;
/// The interim response to `Expect: 100-continue` (RFC 9110 §15.2.1), sent once storage has accepted the PUT.
const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

/// S4.6 slice 2: the origin of the `IO_NOT_FOUND` a current delete marker answers; the response adds
/// `x-amz-delete-marker: true` for it, and for no other refusal.
pub(crate) const DELETE_MARKER_ORIGIN: &str = "nv-stx-lb/relay.delete-marker";

/// SEAM-05 `ValidatedChecks` (SEAM-08 permit `validated`): framing complete, declared length == actual length.
pub(super) const VALIDATED_FRAMING_LENGTH: u32 = 0b0011;
/// `STREAM_SIGNATURE`: every aws-chunked chunk signature checked.
const VALIDATED_STREAM_SIGNATURE: u32 = 0b0100;
/// `TRAILER` and `CHECKSUMS`: an aws-chunked `-TRAILER` body's trailer parsed (and, signed, its signature checked) and
/// its checksum equal to the decoded bytes' (SEAM-07 §3.11; validated, not stored: SEAM-03 OD-MD-33 (a)).
const VALIDATED_TRAILER_CHECKSUMS: u32 = 0b1_1000;

/// A PUT body's MD5 (the ETag's input) over the windows the relay has posted, in posting order, hashed off the relay
/// by the lb-wide multi-buffer pool ([`super::md5x`]), side by side with other PUTs' windows. MD5 is serial within one
/// body and was most of the lb's PUT CPU (47 % of lb samples on 64 MiB PUT c32, x86 and arm64 profiles of
/// 7 November 2026). Every decoded byte is in exactly one posted window, so the digest is the one a single hasher over
/// the decoded bytes gives.
struct Md5Lane(super::md5x::Md5Body);

impl Md5Lane {
    fn spawn() -> Self {
        Self(super::md5x::Md5Body::start())
    }

    /// Hands over one posted window; waits while the body has [`super::md5x::BODY_DEPTH`] windows unhashed. `Err`
    /// only when the pool failed while hashing this body.
    async fn push(&mut self, window: Vec<u8>) -> Result<(), S3Error> {
        self.0
            .push(window)
            .await
            .map_err(|_| code(err::ERR_INTERNAL))
    }

    /// The digest of every window pushed. A relay that stops early drops the lane: what is still queued is discarded.
    async fn finish(self) -> Result<[u8; 16], S3Error> {
        self.0.finish().await.map_err(|_| code(err::ERR_INTERNAL))
    }
}

/// One authorized request, as the relay needs it.
#[derive(Clone, Copy)]
pub(crate) struct Relay<'r, 'p> {
    /// The parsed request.
    pub(crate) p: &'r ParsedRequest<'p>,
    /// CP-021's evidence.
    pub(crate) ev: &'r VerifiedRequestEvidence,
    /// The accepted decision and what it was read with.
    pub(crate) decided: &'r Decided,
    /// The authority `from_s3` built.
    pub(crate) authority: &'r AuthenticatedNamespaceAuthority,
    /// The request's META header (its id, deadline, trace).
    pub(crate) header: &'r MetaHeader,
    /// The grant of a request with a body ([`takes_body`]), fetched again after the decision and pinned to the
    /// request's key (`authn::body_grant`): the body validator's key. `None` for an operation with no body.
    pub(crate) key: Option<&'r dyn SigningKeyProvider>,
    /// The connection ends after this response: a head the relay writes itself says `Connection: close`.
    pub(crate) close: bool,
    /// D37 item C (b) step 2: set when storage refused the PutObject before `Accepted` (step 6), so no body byte was
    /// read and no `100 Continue` sent and the request may be decided again ([`super::Pipeline::redecide`]). `None`:
    /// the caller never decides again (a redecided relay, a COPY, a DeleteObjects entry).
    pub(crate) before_accepted: Option<&'r std::sync::atomic::AtomicBool>,
    /// E4b: the key's current version as [`Pipeline::route`] resolved it to pick the holder's session on a multi-target
    /// pool (a GET's is always `Ok`; a DELETE's miss, marker or refusal is answered from it with no dispatch); the
    /// relay uses it and resolves nothing again (one snapshot, so no PUT in between can move the holder).
    /// `None`: the relay resolves as before (a single-target pool keeps B3's unresolved GET).
    pub(crate) resolved: Option<&'r Result<LbReadPlan, crate::meta::MetaError>>,
    /// (S3.5 slice 3b-i) The caller a derived version's sources are authorized for ([`Pipeline::guard_lineage`]).
    /// `None` only where no read is relayed (a DELETE, a DeleteObjects entry); a derived version's read with none is
    /// refused (fail closed).
    pub(crate) caller: Option<super::lineage::Caller<'r>>,
}

/// What a relay produced.
#[derive(Debug)]
pub(crate) enum Relayed {
    /// A response for the connection to frame and write.
    Response(S3Response),
    /// A GET the relay streamed to the connection itself (D9-4d). `head` is the response head it wrote (for the log);
    /// `aborted`, when the body stopped short after the head: the code of why, and the connection must be aborted.
    Streamed {
        /// The response head as rendered (no body).
        head: S3Response,
        /// `Some`: the body stopped short of its `Content-Length`.
        aborted: Option<ErrorCode>,
        /// The body stopped because the client ended its connection ([`CLIENT_GONE`]): a client abort, which the
        /// connection logs at INFO, not a server fault.
        client_gone: bool,
    },
}

/// The operations whose body CP-021's validator reads (a PUT, an UploadPart and a Complete's part list): the pipeline
/// fetches their grant again after the decision (`authn::body_grant`) and pins it in [`Relay::key`].
pub(crate) fn takes_body(op: S3OperationId) -> bool {
    matches!(
        op,
        S3OperationId::PutObject
            | S3OperationId::UploadPart
            | S3OperationId::CompleteMultipartUpload
            | S3OperationId::PutBucketPolicy
            | S3OperationId::PutBucketVersioning
            | S3OperationId::PutObjectTagging
            | S3OperationId::PutObjectLegalHold
            | S3OperationId::PutObjectRetention
            | S3OperationId::PutBucketLimits
            | S3OperationId::PutObjectLockConfiguration
            | S3OperationId::PutFolderSecurity
    )
}

/// The body validator's key: the grant fetched again after the decision and pinned (SEAM-07 §3.9 "Body"), never the
/// grant cache, whose synchronous path is a 500 once the entry aged past 5 s.
///
/// # Errors
/// `ERR_INTERNAL` when the pipeline handed no re-fetched grant ([`takes_body`] and the dispatch disagree).
pub(super) fn body_key<'r>(r: &Relay<'r, '_>) -> Result<&'r dyn SigningKeyProvider, S3Error> {
    r.key.ok_or_else(|| {
        tracing::error!(op = ?r.p.op(), "a request with a body reached the relay without its re-fetched grant");
        code(err::ERR_INTERNAL)
    })
}

/// [`Pipeline::render_put`] through `adapter`.
pub(super) fn render_put_with(
    adapter: &impl nv_stx_s3::adapter::S3ProtocolAdapter,
    committed: &super::exec::Committed,
    request_id: &nv_stx_types::id::RequestId,
) -> S3Response {
    let mut rendered = adapter.render_success(
        SuccessOutcome::PutObject {
            etag: &committed.etag,
            version_id: Some(committed.public_version_id.as_slice()),
        },
        request_id,
    );
    if committed.etag.is_empty() {
        rendered
            .headers
            .retain(|(name, _)| !name.eq_ignore_ascii_case("etag"));
    }
    rendered
}

/// S1.16 (G4 PR-1): the `Retry-After` of a PutObject the reconcile fenced, in milliseconds (the q81 outage hint's
/// value): the client retries a new PUT, which cannot duplicate the fenced one.
const FENCED_RETRY_AFTER_MS: u32 = 1_000;

pub(super) fn code(c: ErrorCode) -> S3Error {
    S3Error::code(c)
}

/// (S6.23 MAJOR-B) A `ResolveRead` refused with `e`, answered as code `c`: the peer's `Retry-After` hint is kept when
/// `c` is the peer's own code (CP-019's held-key `MD_AUTHORITY_UNAVAILABLE` 503 carries one; SEAM-20 §3.20 renders
/// `Retry-After` for it only with a known hint), else as [`code`].
fn resolve_refusal(c: ErrorCode, e: &crate::meta::MetaError) -> S3Error {
    match e.retry_after_for(c) {
        Some(ms) => S3Error::new(NvStxError::builder(c).retry_after(ms).build()),
        None => code(c),
    }
}

/// S3.5 slice 3b-i: the origin of the `EXT_LINEAGE_DENIED` an unresolved GET answers when storage refused its unpinned
/// read of a derived version (storage serves a derived version only to a read that pinned its generation, after the
/// lb's [`Pipeline::guard_lineage`]). No response renders it; [`Pipeline::relay`] reads it and takes the resolved path.
pub(crate) const UNPINNED_LINEAGE_ORIGIN: &str = "nv-stx-lb/relay.unpinned-lineage";

/// The marked refusal [`UNPINNED_LINEAGE_ORIGIN`] names.
fn unpinned_lineage() -> S3Error {
    S3Error::new(
        NvStxError::builder(ext::EXT_LINEAGE_DENIED)
            .origin(UNPINNED_LINEAGE_ORIGIN)
            .build(),
    )
}

/// Whether `e` is [`unpinned_lineage`]: the only refusal [`Pipeline::relay`] answers by resolving and guarding.
fn is_unpinned_lineage(e: &S3Error) -> bool {
    e.error().code() == ext::EXT_LINEAGE_DENIED
        && e.error().origin() == Some(UNPINNED_LINEAGE_ORIGIN)
}

/// B3 (SEAM-20 INV-ERR-06): the code an unresolved GET's refusal renders with. The worker answers an absent key, a
/// foreign key and a current delete marker alike with `IO_NOT_FOUND`; the client gets exactly the concealed miss the
/// lb's own ResolveRead gave a missing key (`ERR_CONCEALED_NOT_FOUND`), so the move changes no response byte.
pub(super) fn unresolved_get_code(c: ErrorCode) -> ErrorCode {
    if c == io::IO_NOT_FOUND {
        err::ERR_CONCEALED_NOT_FOUND
    } else {
        c
    }
}

/// The code a `ResolveRead` refusal renders with: for a `Null` selector, CP-019's `ERR_FEATURE_DISABLED` (a versioned or
/// suspended bucket) is the `S3_OPERATION_UNSUPPORTED` 501 the request got before the null version was served, so the
/// versioned answer is unchanged; every other code, and every code of a `Current` resolve, is as answered.
pub(super) fn null_refusal(version: PublicVersionSelector, c: ErrorCode) -> ErrorCode {
    if version == PublicVersionSelector::Null && c == err::ERR_FEATURE_DISABLED {
        s3_codes::S3_OPERATION_UNSUPPORTED
    } else {
        c
    }
}

pub(super) fn exec_err(e: ExecFail) -> S3Error {
    tracing::warn!(
        err.code = e.code.name(),
        rule = e.rule,
        "a relayed S3 operation failed"
    );
    // D503: a GET lost before storage answered anything keeps that fact (operator-only origin, never rendered), so
    // `relay_pooled` may run it once more elsewhere
    // S1.16 (G4 PR-1): a fenced PUT is the retryable ServiceUnavailable 503 with Retry-After (dependency_unavailable
    // renders Retry-After only with a hint, so it carries one), never SlowDown (throttling)
    if e.rule == super::exec::RECONCILE_FENCED {
        return S3Error::new(
            NvStxError::builder(e.code)
                .retry_after(FENCED_RETRY_AFTER_MS)
                .build(),
        );
    }
    if e.lost_before_answer() {
        return S3Error::new(
            NvStxError::builder(e.code)
                .origin(LOST_BEFORE_ANSWER_ORIGIN)
                .build(),
        );
    }
    // SEAM-20 INV-ERR-13: an unknown outcome after a permit renders with the CommitId that reconciles it
    if let (true, Some(id)) = (e.code == err::ERR_OUTCOME_UNKNOWN, e.commit) {
        return S3Error::new(
            NvStxError::builder(e.code)
                .reconcile(nv_stx_errors::ReconcileRef::Commit {
                    commit_id: u128::from_be_bytes(id),
                })
                .build(),
        );
    }
    // S4.32 S5 (DESIGN §3.6 R1): storage's retry hint (a lone server's refusal carries 5 s) renders as Retry-After;
    // the error registry's kind for the code decides whether it shows (CP-021 writes the header only for a known hint)
    if let Some(ms) = e.retry_after_ms {
        return S3Error::new(NvStxError::builder(e.code).retry_after(ms).build());
    }
    code(e.code)
}

/// D503: the origin of the `ERR_TRANSPORT_LOST` a GET answers when its storage session was lost before storage
/// answered anything of it ([`super::exec::GET_LOST_BEFORE_ANSWER`]). No response renders it; only
/// [`lost_before_answer`] reads it.
pub(crate) const LOST_BEFORE_ANSWER_ORIGIN: &str = "nv-stx-lb/relay.lost-before-answer";

/// D503: whether `e` is a GET lost before storage answered anything (nothing reached the client, no answer byte
/// arrived): the only failure `relay_pooled` runs once more, on another session.
pub(super) fn lost_before_answer(e: &S3Error) -> bool {
    e.error().code() == err::ERR_TRANSPORT_LOST
        && e.error().origin() == Some(LOST_BEFORE_ANSWER_ORIGIN)
}

/// A refused mint: `ScopeMismatch` is the concealed `403` (SEAM-02 INV-DM-18), anything else an internal error.
pub(super) fn domain(e: DomainError) -> S3Error {
    if e == DomainError::ScopeMismatch {
        code(auz::AUZ_DENIED)
    } else {
        tracing::error!(error = ?e, "the kernel refused a request context the decision allowed");
        code(err::ERR_INTERNAL)
    }
}

/// The SEAM-08 envelope scope of the EXEC and resolution calls: the namespace and the authority view the decision was
/// read with, so the claim and the envelope agree (storage's d2).
pub(super) fn envelope_scope(
    s: &NamespaceScope,
    v: &NamespaceAuthorityView,
) -> proto::EnvelopeScope {
    proto::EnvelopeScope {
        tenant: s.tenant.as_bytes().to_vec(),
        namespace: s.namespace.as_bytes().to_vec(),
        profile_id: v.profile_id.as_bytes().to_vec(),
        profile_version: v.profile_version.get(),
        policy_generation: v.policy_generation.get(),
        namespace_epoch: v.namespace_epoch.get(),
        storage_format_version: u32::from(v.storage_format_version.get()),
    }
}

/// The original request, byte-exact (SEAM-08 INV-RPC-20).
pub(super) fn evidence(
    p: &ParsedRequest<'_>,
    ev: &VerifiedRequestEvidence,
) -> px::OriginalRequestEvidence {
    let names: Vec<Vec<u8>> = ev
        .signed_headers
        .iter()
        .map(|n| n.as_bytes().to_vec())
        .collect();
    let values = names
        .iter()
        .map(|n| p.header(n).unwrap_or_default().to_vec())
        .collect();
    let mut scope = p.date().as_bytes().to_vec();
    scope.push(b'/');
    scope.extend_from_slice(p.region().as_str().as_bytes());
    scope.extend_from_slice(b"/s3/aws4_request");
    px::OriginalRequestEvidence {
        method: p.method().to_vec(),
        host: p.authority().to_vec(),
        raw_path: p.raw_path().to_vec(),
        raw_query: p.raw_query().to_vec(),
        signed_header_names: names,
        signed_header_values: values,
        credential_scope: scope,
    }
}

/// The generations the dispatch pins (SEAM-08 §3.8): the decision's view and the bucket's pipeline; the bed has no
/// placement counter (generation 1, as the session's HELLO), and the topology pin is the session's (its HELLO_ACK's, set
/// at dispatch). The binding pin is the bucket's binding-set generation from the decision's own read (S3.3 task 6), or
/// 1, the HELLO's, for a bucket with no head row.
pub(super) fn pins(d: &Decided, config: u64) -> px::PinnedGenerations {
    px::PinnedGenerations {
        bucket_pipeline: d.bucket.pipeline_generation.get(),
        provider_profile: d.view.storage_provider_profile_generation.get(),
        policy: d.view.policy_generation.get(),
        // SEAM-08 INV-RPC-03: storage compares it with its own read and refuses a stale pin (SEAM-16's INV-EXT-22)
        binding: d.binding_set_generation.max(1),
        placement: 1,
        // SEAM-08 INV-RPC-24: a placeholder; `ExecClient::dispatch_routed` pins the topology generation of the session
        // the Dispatch goes on (storage's verified HELLO_ACK)
        topology: nv_stx_types::generation::TopologyGeneration::FIRST.get(),
        configuration: config,
        namespace_epoch: d.view.namespace_epoch.get(),
        lock_policy: None,
        writer_fence: Vec::new(),
    }
}

/// CreateBucket's or DeleteBucket's kind 13 `BucketAdmin` token for the session's storage worker (bucket ops PR2b,
/// PR2c). Issued here, the lb's one issuance site, and only after `from_s3` built `authority` from the accepted decision
/// (the namespace target for a create, the bucket for a delete). `name` is the create's, empty for a delete.
///
/// # Errors
/// `AUZ_CAPABILITY_INVALID` when the kernel refuses (its rule is logged), `ERR_INTERNAL` for an entropy failure.
pub(super) fn issue_bucket(
    ctx: &nv_stx_types::context::RequestContext,
    accepted: &nv_stx_kernel::authority::AcceptedDecision,
    authority: &AuthenticatedNamespaceAuthority,
    name: &[u8],
    peer: &ExecPeer,
) -> Result<(nv_stx_types::id::ScopedCapabilityId, Vec<u8>), S3Error> {
    let capability_id = ids::mint::<ids::Lb, ScopedCapabilityKind>(&mut Entropy::new())
        .map_err(|_| code(err::ERR_INTERNAL))?;
    // SEAM-14 INV-AUZ-68: issued only here, from the kernel-minted context and the accepted decision
    let token = capability::issue_bucket_admin(
        &capability::BucketIssueRequest {
            ctx,
            accepted,
            authority,
            name,
            holder: holder(peer),
            issuer: peer.own,
            // SEAM-14 OD-AUZ-05: never the bed clock, so 0 (XO Q4, 5 November 2026)
            issued_at_ms: 0,
            ttl_ms: None,
        },
        capability_id,
        &peer.cap_key,
    )
    .map_err(|_| code(auz::AUZ_CAPABILITY_INVALID))?;
    Ok((capability_id, token.into_token()))
}

/// The lifetime of every object token [`issue_object`] mints (SEAM-14 §3.15 step 4, from first sight on the worker).
/// Each is dispatched as soon as it is minted, so 5 s is ample; with the worker's per-session first-seen table
/// (`SEEN_ENTRIES`) it sets the new-token rate a session admits (entries ÷ TTL). The kernel's 30 s default stays the
/// ceiling for every other kind.
pub(super) const DATA_TOKEN_TTL_MS: u32 = 5_000;
const _: () =
    assert!(DATA_TOKEN_TTL_MS > 0 && DATA_TOKEN_TTL_MS <= nv_stx_auth::capability::DEFAULT_TTL_MS);

/// One object capability (a kind of the kernel's issue table) for the session's storage worker, over `decided`'s
/// accepted guard set: the lb's one object issuance site, called by the relay and by CopyObject's two sides, each only
/// after `from_s3` built `authority` from that same decision.
///
/// # Errors
/// `AUZ_CAPABILITY_INVALID` when the kernel refuses, `ERR_INTERNAL` for a kind outside the table.
#[allow(
    clippy::too_many_arguments,
    reason = "one issuance's inputs, each from its own source"
)]
pub(super) fn issue_object(
    ctx: &nv_stx_types::context::RequestContext,
    decided: &Decided,
    authority: &AuthenticatedNamespaceAuthority,
    peer: &ExecPeer,
    capability_id: nv_stx_types::id::ScopedCapabilityId,
    (write, read): (
        Option<nv_stx_types::id::InternalGenerationId>,
        Option<nv_stx_types::id::InternalGenerationId>,
    ),
    range: ByteRange,
    kind: CapKind,
) -> Result<capability::IssuedCapability, S3Error> {
    issue_object_io(
        ctx,
        decided,
        authority,
        peer,
        capability_id,
        (write, read),
        range,
        kind,
        None,
    )
}

/// [`put_lock`]'s answer: the token bytes `PutTarget.lock_token` forwards (wiped on drop) and the capability's io bytes.
pub(super) type PutLock = (Option<Zeroizing<Vec<u8>>>, Option<Vec<u8>>);

/// S4.6 slice 3: a whole PutObject's (S5.12 step 2b: or a CreateMultipartUpload's, UploadPart's or
/// CompleteMultipartUpload's) presented writer-lock token `text` (`None`: none), as the lb forwards it in
/// `PutTarget.lock_token` (or the step's target's `lock_token`), and the capability's SEAM-05 `io` bytes naming it: `IoCapabilityFields` (0x0501) with
/// `lock_token_fp` over exactly the forwarded bytes. SEAM-06 §3.8 steps 2-3 (`check_plaintext`, against `cluster` and
/// the endpoint's namespace `scope`) run first; the lb holds no ring and never opens the token (INV-LK-15). No token:
/// `(None, None)`, so the capability's io stays `None`.
///
/// # Errors
/// `LK_TOKEN_INVALID` for every step 2-3 failure, a foreign namespace's or cluster's token included (INV-LK-17).
pub(super) fn put_lock(
    text: Option<&str>,
    cluster: nv_stx_types::id::ClusterId,
    scope: &NamespaceScope,
) -> Result<PutLock, S3Error> {
    let Some(text) = text else {
        return Ok((None, None));
    };
    // SEAM-06 INV-LK-17: one refusal for every cause, before any capability exists
    let checked = nv_stx_locks::token::check_plaintext(text, cluster, scope)
        .map_err(|_| code(nv_stx_errors::lk::LK_TOKEN_INVALID))?;
    let bytes = Zeroizing::new(checked.token().as_bytes().to_vec());
    // the one fingerprint function, over the bytes forwarded (SEAM-14 owner's condition (a), as the lock operations)
    let io = nv_stx_types::io_capability::IoCapabilityFields {
        lock_token_fp: Some(nv_stx_locks::token::lock_token_fp(&bytes)),
    }
    .to_cbe_vec();
    Ok((Some(bytes), Some(io)))
}

/// [`issue_object`] with the SEAM-05 `io` slot (S4.6 slice 3): the encoded `IoCapabilityFields` (0x0501) a whole
/// PutObject's token carries when the request presents a writer-lock token, `None` for every other token. The kernel
/// issuer takes the bytes as they are and binds them under the MAC; storage decodes them.
#[allow(
    clippy::too_many_arguments,
    reason = "one issuance's inputs, each from its own source"
)]
pub(super) fn issue_object_io(
    ctx: &nv_stx_types::context::RequestContext,
    decided: &Decided,
    authority: &AuthenticatedNamespaceAuthority,
    peer: &ExecPeer,
    capability_id: nv_stx_types::id::ScopedCapabilityId,
    (write, read): (
        Option<nv_stx_types::id::InternalGenerationId>,
        Option<nv_stx_types::id::InternalGenerationId>,
    ),
    range: ByteRange,
    kind: CapKind,
    io: Option<&[u8]>,
) -> Result<capability::IssuedCapability, S3Error> {
    // a row is the kind's for this operation: ObjectStage serves a PUT and three multipart steps
    let ops = capability::issue_row(kind, ctx.operation())
        .map(|row| row.ops)
        .ok_or_else(|| code(err::ERR_INTERNAL))?;
    issue_object_ops(
        ctx,
        decided,
        authority,
        peer,
        capability_id,
        (write, read),
        range,
        kind,
        ops,
        io,
    )
}

/// [`issue_object_io`] with the ops named (S4.6 Object Lock slice 2: a PutObjectRetention whose GOVERNANCE bypass the
/// SEAM-14 decision allowed asks for `RETENTION | RETENTION_BYPASS`, the one widening K2 takes); the kernel issuer
/// refuses any other ops than its row's.
#[allow(
    clippy::too_many_arguments,
    reason = "one issuance's inputs, each from its own source"
)]
pub(super) fn issue_object_ops(
    ctx: &nv_stx_types::context::RequestContext,
    decided: &Decided,
    authority: &AuthenticatedNamespaceAuthority,
    peer: &ExecPeer,
    capability_id: nv_stx_types::id::ScopedCapabilityId,
    (write, read): (
        Option<nv_stx_types::id::InternalGenerationId>,
        Option<nv_stx_types::id::InternalGenerationId>,
    ),
    range: ByteRange,
    kind: CapKind,
    ops: nv_stx_auth::capability::CapOps,
    io: Option<&[u8]>,
) -> Result<capability::IssuedCapability, S3Error> {
    // SEAM-14 INV-AUZ-21: issued only here, after `from_s3` built the authority from the accepted decision
    let req = IssueRequest {
        ctx,
        accepted: &decided.accepted,
        authority,
        write_generation: write,
        read_generation: read,
        range,
        kind,
        ops,
        holder: holder(peer),
        issuer: peer.own,
        provider_profile: decided.view.storage_provider_profile_generation,
        plugin_binding: None,
        // SEAM-14 OD-AUZ-05: never the bed clock, so 0 (XO Q4, 5 November 2026)
        issued_at_ms: 0,
        // SEAM-14 INV-AUZ-32: an object token is dispatched at once and storage checks its lifetime only at the
        // Dispatch head (step 4), so a short TTL bounds each session's first-seen table without cutting a stream
        ttl_ms: Some(DATA_TOKEN_TTL_MS),
        io,
    };
    // S4.6 Object Lock slice 2: the bypass bit only with the accepted second decision, which the kernel checks again
    let issued = if ops.contains(nv_stx_auth::capability::CapOps::RETENTION_BYPASS) {
        let Some(bypass) = decided.bypass_governance.as_ref() else {
            return Err(code(auz::AUZ_CAPABILITY_INVALID));
        };
        capability::issue_governance_bypass(&req, bypass, capability_id, &peer.cap_key)
    } else {
        capability::issue(&req, capability_id, &peer.cap_key)
    };
    issued.map_err(|_| code(auz::AUZ_CAPABILITY_INVALID))
}

/// The capability holder: the session's storage worker, as verified at HELLO_ACK (SEAM-14 §3.15, K3).
pub(super) fn holder(peer: &ExecPeer) -> HolderFacts {
    let s = &peer.storage;
    HolderFacts {
        instance: s.instance,
        service: s.admission_ref.service,
        admission: s.admission_ref,
        device_context_digest: nv_stx_auth::capability::device_context_digest(
            &s.node_id,
            &s.device_admission,
            &s.service_key_spki_sha256,
        ),
    }
}

/// E4b: the holder a plan names: page 0's first candidate (a hint from the holder directory, SEAM-03 §3.16).
pub(crate) fn plan_holder(plan: &LbReadPlan) -> Option<nv_stx_types::topology::InstanceRef> {
    plan.pages
        .first()
        .and_then(|p| p.candidates.first())
        .map(|c| c.worker)
}

/// S4.32 S3: how many GETs [`pick_read_holder`] routed past page 0's first candidate (the WARN fires at each power of
/// two, so a down holder's keys log a bounded number of lines).
static READ_FAILOVERS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// S4.32 S3: the session a GET with a resolved plan runs on. Page 0's candidates are walked in order, and the first
/// with a live place the membership routes is taken. A candidate is skipped only on what is known before anything is
/// sent: every place of it lost, or its node routed nothing (Fenced, Removed, not a member). Each candidate is looked
/// at once, and nothing here runs again after a send. With no such candidate, page 0's first candidate exactly as
/// before ([`ExecPool::pick_holder`]: its lost place, whose relay then fails, or `None`, the caller's 503); a plan with
/// no candidate goes to any session. When the first candidate has a live routed place, the pick is the one
/// [`ExecPool::pick_holder`] makes.
pub(crate) fn pick_read_holder<'a>(
    pool: &'a ExecPool,
    plan: &LbReadPlan,
) -> Option<Picked<'a, ExecClient>> {
    let candidates = plan
        .pages
        .first()
        .map_or(&[][..], |p| p.candidates.as_slice());
    for (i, c) in candidates.iter().enumerate() {
        if let Some(picked) = pool.pick_live(|s| s.peer().storage.instance == c.worker) {
            if i > 0 {
                let n = READ_FAILOVERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                if n.is_power_of_two() {
                    tracing::warn!(
                        read_failovers = n,
                        candidate = i,
                        candidates = candidates.len(),
                        storage.instance = %c.worker.id,
                        "S4.32: a GET's first read candidates have no live routed session; served by a later \
                         candidate"
                    );
                }
            }
            return Some(picked);
        }
    }
    pool.pick_holder(plan_holder(plan))
}

/// S4.32 S3b: the session of the next page-0 read candidate, in page-0 order, that this request has not tried
/// (`tried`) and that has a live place the membership routes ([`ExecPool::pick_live`]); `None` when there is none.
/// Each candidate is looked at once per call, and a tried one never.
pub(crate) fn next_read_candidate<'a>(
    pool: &'a ExecPool,
    plan: &LbReadPlan,
    tried: &[nv_stx_types::topology::InstanceRef],
) -> Option<Picked<'a, ExecClient>> {
    plan.pages
        .first()
        .map_or(&[][..], |p| p.candidates.as_slice())
        .iter()
        .filter(|c| !tried.contains(&c.worker))
        .find_map(|c| pool.pick_live(|s| s.peer().storage.instance == c.worker))
}

/// S4.32 S3b: whether a relayed `op` that failed with `e` may go to another read candidate. Only a GET, and only one
/// lost before storage answered anything of it ([`lost_before_answer`]): then nothing reached the client. A failure
/// after the first response byte is never marked so (SEAM-07 INV-S3-19), and a PutObject, a key DELETE or any other
/// operation never advances.
pub(crate) fn may_advance(op: S3OperationId, e: &S3Error) -> bool {
    op == S3OperationId::GetObject && lost_before_answer(e)
}

/// S4.32 S3b: a GET lost before any answer, as [`Pipeline::relay_pooled`] goes on with it. It is built at the GET's
/// first such failure, never on a send that succeeds.
struct LostGet {
    /// The holders the GET was sent to and lost before any answer (a lost hint's holder first), in order: each is sent
    /// one attempt, and the advance never returns to one.
    tried: Vec<nv_stx_types::topology::InstanceRef>,
    /// D503's one same-holder re-pick is spent (once per request).
    repick_spent: bool,
    /// The sends this request has made, the current one included (its `route_attempt` in the log lines).
    attempt: u32,
}

impl<C: MonotonicClock> Pipeline<C> {
    /// E4b (multi-node bed): the session a relayed `op` on `key_bytes` runs on, and the plan it was routed by.
    /// - One storage target: the pool's least-loaded session and no plan (unchanged; B3's GET resolves nothing).
    /// - A GET or key DELETE on several targets: C2 `ResolveRead` first, then the least-loaded session of the plan's
    ///   holder ([`plan_holder`]; S4.32 S3: a GET takes the first candidate with a live routed session,
    ///   [`pick_read_holder`]), with the plan, so the relay resolves nothing again. A holder no session of the pool is
    ///   is 503 (retryable), never another node's miss. A plan with no candidate (an inline or empty version, which any
    ///   storage serves from its own snapshot; a multi-page manifest, page-0 hints only, OD-MD-29) goes to any session,
    ///   as SEAM-03 §3.16 says (E4b-1 review H1). A GET's refused resolution is its answer (as the relay's own resolved
    ///   path); a DELETE's miss, current marker or refusal is carried to the relay, which answers it with no dispatch.
    /// - A multipart step on several targets: target 0 (sticky until the upload names its node, E4b-2).
    /// - Anything else (a PUT, a lock op): the least-loaded session on any target.
    ///
    /// # Errors
    /// The [`S3Error`] the client's response renders.
    pub(crate) async fn route<'a>(
        &self,
        pool: &'a ExecPool,
        r: &Relay<'_, '_>,
        op: S3OperationId,
        key_bytes: &[u8],
    ) -> Result<
        (
            Picked<'a, ExecClient>,
            Option<Result<LbReadPlan, crate::meta::MetaError>>,
        ),
        S3Error,
    > {
        // S6.29-AIS-L1 option C: a single-shot PutObject is placed by the pool (`exec::place`)
        if matches!(op, S3OperationId::PutObject) {
            let ns = *r.authority.scope().namespace.as_bytes();
            let eh = || MetaHeader {
                scope: envelope_scope(r.authority.scope(), &r.decided.view),
                ..r.header.clone()
            };
            return Ok((pool.pick_put(ns, eh).await.map_err(exec_err)?, None));
        }
        // S6.23 M5a (C2): a new upload only on a node that takes new writes; the steps of an upload created before
        // (UploadPart, UploadPartCopy, Complete, Abort) route below as before, to the node that holds it
        if matches!(op, S3OperationId::CreateMultipartUpload) {
            let picked = pool.pick_create().ok_or_else(|| {
                exec_err(super::exec::not_routed(
                    "S6.23 M5a: no storage node the membership routes takes a new upload",
                ))
            })?;
            return Ok((picked, None));
        }
        if pool.targets() <= 1 {
            return Ok((pool.pick(), None));
        }
        // S6.23 M5a (H1): an existing upload's step stays on target 0's node, never repicked onto another (whose answer
        // would be a non-retryable NoSuchUpload): a 503 to retry when the membership routes nothing there
        if super::multipart::operation_code(op).is_some() {
            return Ok((pool.pick_upload_step().map_err(exec_err)?, None));
        }
        let get = match op {
            S3OperationId::GetObject => true,
            S3OperationId::DeleteObject => false,
            _ => return Ok((pool.pick(), None)),
        };
        let scope = *r.authority.scope();
        let eh = MetaHeader {
            scope: envelope_scope(&scope, &r.decided.view),
            ..r.header.clone()
        };
        let plan = if get {
            // the request's own selector (main's `versionId=null`, SEAM-07 INV-S3-32): the relay reuses this plan, so it
            // is resolved exactly as the relay would resolve it
            let selector = self.adapter.normalize(r.p, r.ev)?.version;
            // S3.5 slice 3b-i: a derived version's plan is guarded where the relay takes it (its resolved path, before
            // the conditions and any capability), once per plan, never here as well
            self.resolve_version(r, &eh, scope, key_bytes, selector)
                .await?
        } else {
            match self
                .meta
                .resolve_read(
                    &eh,
                    &Self::resolve_request_of(r, scope, key_bytes, PublicVersionSelector::Current),
                )
                .await
            {
                Ok(plan) if plan.kind != VersionKind::DeleteMarker => plan,
                // E4b-1 review M1: the miss, marker or refusal itself goes to the relay (no second snapshot)
                other => return Ok((pool.pick(), Some(other))),
            }
        };
        // S4.32 S3: a GET walks page 0's candidates before its 503 ([`pick_read_holder`]); a key DELETE keeps page 0's
        // first candidate
        let picked = if get {
            pick_read_holder(pool, &plan)
        } else {
            pool.pick_holder(plan_holder(&plan))
        };
        let Some(picked) = picked else {
            tracing::warn!("E4b: the key's holder is no session of this lb; answered 503");
            return Err(code(nv_stx_errors::dep::DEP_NOT_READY));
        };
        Ok((picked, Some(Ok(plan))))
    }

    /// The C2 `ResolveRead` of the version `version` selects (`Current`, or S4.6 slice 3a: a GET's or HEAD's
    /// `versionId`), in the accepted decision's context.
    fn resolve_request_of(
        r: &Relay<'_, '_>,
        scope: NamespaceScope,
        key_bytes: &[u8],
        version: PublicVersionSelector,
    ) -> ResolveRead {
        Self::resolve_request_for(r.ev, r.decided, scope, key_bytes, version)
    }

    /// [`Self::resolve_request_of`] for the decision `decided` of the request whose evidence is `ev` (a lineage
    /// source's own decision included). (S4.7 task 3, the M1 pin) A decision that resolved `CREATOR OWNER` on what the
    /// head selected (`Decided::evaluated_selection`: a version, or `NoVersion` for a missing key) pins it for `Current`
    /// and `Null`, so CP-019 serves that version (or still answers no such key) or refuses `MD_SELECTION_MOVED`, never
    /// another version under that owner's decision. A named version (`Id`) is pinned by its token and carries none.
    pub(crate) fn resolve_request_for(
        ev: &VerifiedRequestEvidence,
        decided: &Decided,
        scope: NamespaceScope,
        key_bytes: &[u8],
        version: PublicVersionSelector,
    ) -> ResolveRead {
        ResolveRead {
            ctx: LbVerifiedContext {
                endpoint: ev.endpoint,
                endpoint_generation: ev.endpoint_generation,
                scope,
                principal: ev.principal,
                credential: nv_stx_types::principal::CredentialRef {
                    id: ev.credential,
                    generation: ev.credential_generation,
                },
                policy_generation: decided.view.policy_generation,
                guards: decided.accepted.guards().clone(),
            },
            bucket: decided.bucket.bucket,
            key: key_bytes.to_vec(),
            version,
            range: None,
            window_pages: 1,
            // S3.5 slice 3a: this lb guards a lineage version's reads itself ([`Pipeline::guard_lineage`]), and its
            // DELETE needs the plan, so CP-019 plans the version instead of refusing it
            lineage_aware: true,
            expected_selection: decided
                .evaluated_selection
                .filter(|_| !matches!(version, PublicVersionSelector::Id(_))),
        }
    }

    /// C2 `ResolveRead` of the key's current version, refused unless it is a released object version: a miss or a
    /// current delete marker is `404 NoSuchKey`, an unreleased version `403`.
    pub(super) async fn resolve_current(
        &self,
        r: &Relay<'_, '_>,
        eh: &MetaHeader,
        scope: NamespaceScope,
        key_bytes: &[u8],
    ) -> Result<LbReadPlan, S3Error> {
        self.resolve_version(r, eh, scope, key_bytes, PublicVersionSelector::Current)
            .await
    }

    /// [`Self::resolve_current`] of the version `version` selects (S4.6 slice 3a). CP-019 looks a named version up under
    /// this exact key, so a version ID copied from another key, bucket or namespace misses (SEAM-02 INV-DM-06). A miss
    /// renders `404 NoSuchVersion` (the error target knows a version was named). A named delete marker is the same
    /// refusal marked with `x-amz-delete-marker: true`: S3's `405 MethodNotAllowed` needs a §3.23 code that the docs PR
    /// owes, so until then it fails closed as a version with nothing to read.
    pub(super) async fn resolve_version(
        &self,
        r: &Relay<'_, '_>,
        eh: &MetaHeader,
        scope: NamespaceScope,
        key_bytes: &[u8],
        version: PublicVersionSelector,
    ) -> Result<LbReadPlan, S3Error> {
        let resolve = Self::resolve_request_of(r, scope, key_bytes, version);
        let plan = self.meta.resolve_read(eh, &resolve).await.map_err(|e| {
            tracing::debug!(class = e.class(), "ResolveRead refused");
            let c = null_refusal(version, e.resolve_code());
            // SEAM-14 INV-AUZ-29: the decision's generation or a guard moved since it was read, so a cached answer for
            // this credential and bucket is dropped, and the request is refused (never served on the old answer)
            if c == auz::AUZ_POLICY_CHANGED {
                self.policy_cache
                    .evict(&r.ev.credential, &r.decided.bucket.bucket);
            }
            // (#735 follow-up) a missing key is NoSuchKey 404, never a 500: SEAM-03 §3.16 item (f)'s miss code;
            // (S6.23 MAJOR-B) a held key's 503 keeps CP-019's Retry-After hint
            resolve_refusal(c, &e)
        })?;
        if plan.kind == VersionKind::DeleteMarker {
            // SEAM-05 INV-IO-28: a current delete marker has no bytes to pin; NoSuchKey (SEAM-07 §3.19), marked so the
            // response carries `x-amz-delete-marker: true` (S4.6 slice 2)
            return Err(S3Error::new(
                NvStxError::builder(io::IO_NOT_FOUND)
                    .origin(DELETE_MARKER_ORIGIN)
                    .build(),
            ));
        }
        if plan.release_state != ReleaseState::Released {
            // SEAM-07 INV-S3-35: a version not released is never readable
            return Err(code(io::IO_NOT_RELEASED));
        }
        Ok(plan)
    }

    /// Answers one authorized HEAD from the resolved version's plan (length, ETag, type, time, version): no capability,
    /// no EXEC and no bytes, so it needs no storage execution session.
    ///
    /// # Errors
    /// The [`S3Error`] the client's response renders.
    pub(crate) async fn head(&self, r: Relay<'_, '_>) -> Result<S3Response, S3Error> {
        let normalized = self.adapter.normalize(r.p, r.ev)?;
        let scope = *r.authority.scope();
        let eh = MetaHeader {
            scope: envelope_scope(&scope, &r.decided.view),
            ..r.header.clone()
        };
        let Some(key_bytes) = r.p.key() else {
            return Err(code(err::ERR_INTERNAL));
        };
        // SEAM-05 INV-IO-29: a HEAD discloses only what the resolved, released version's plan holds
        let plan = self
            .resolve_version(&r, &eh, scope, key_bytes, normalized.version)
            .await?;
        // S3.5 slice 3b-i: a HEAD is answered from the plan alone, so storage's check never sees it: the lb's guard runs
        self.guard_lineage(&r, &plan).await?;
        precondition(&normalized.conditions, &plan)?;
        let version = version_header(&plan, normalized.version);
        // LbReadPlan 15: the resolved version's stored user metadata
        let meta = pairs(plan.user_metadata.iter().map(|e| (&e.name, &e.value)));
        Ok(self.adapter.render_success(
            SuccessOutcome::HeadObject {
                etag: &plan.etag,
                content_type: &plan.content_type,
                last_modified_ms: plan.last_modified_ms.get(),
                version_id: version.as_deref().map(str::as_bytes),
                user_metadata: &meta,
                // LbReadPlan 16 (S4.6): x-amz-tagging-count of a tagged version
                tag_count: tag_count(&plan),
                content_length: plan.logical_length,
            },
            &r.header.request_id,
        ))
    }

    /// Answers one authorized GetObjectTagging (S4.6, pilot) from the current version's resolution, like a HEAD: no
    /// capability, no EXEC and no bytes. The version must exist and be released (a miss or a current delete marker is
    /// `404 NoSuchKey`); its tag set is the plan's field 16, read from the version's ObjectTags row in the plan's
    /// snapshot (empty for an untagged version).
    ///
    /// # Errors
    /// The [`S3Error`] the client's response renders.
    pub(crate) async fn tagging(&self, r: Relay<'_, '_>) -> Result<S3Response, S3Error> {
        let scope = *r.authority.scope();
        let eh = MetaHeader {
            scope: envelope_scope(&scope, &r.decided.view),
            ..r.header.clone()
        };
        let Some(key_bytes) = r.p.key() else {
            return Err(code(err::ERR_INTERNAL));
        };
        // SEAM-05 INV-IO-29: the answer discloses only what the resolved, released version's plan holds (its version)
        let plan = self.resolve_current(&r, &eh, scope, key_bytes).await?;
        // S3.5 slice 3b-i (3a review MED): a derived version's tags are read from the plan alone, so they are guarded
        self.guard_lineage(&r, &plan).await?;
        let version = plan.public_version.map(|v| v.to_string());
        let tags = pairs(plan.tags.iter().map(|t| (&t.key, &t.value)));
        Ok(self.adapter.render_success(
            SuccessOutcome::GetObjectTagging {
                version_id: version.as_deref().map(str::as_bytes),
                tags: &tags,
            },
            &r.header.request_id,
        ))
    }

    /// Relays one authorized GET, PUT or key DELETE; `body` is the connection, positioned after the request head. A PUT
    /// that sent `Expect: 100-continue` gets `100 Continue` on it once storage has accepted the PUT, before any body byte
    /// is read.
    ///
    /// # Errors
    /// The [`S3Error`] the client's response renders.
    pub(crate) async fn relay<R: AsyncBufRead + AsyncWrite + Unpin>(
        &self,
        exec: &ExecClient,
        r: Relay<'_, '_>,
        body: &mut R,
    ) -> Result<Relayed, S3Error> {
        // SEAM-07 INV-S3-22: (#735 review MED-3) only a GET, a PUT or a key DELETE is relayed; a HEAD is `head`'s.
        // Every other operation is refused here, by name, never taken for another (a LIST would reach the PUT path)
        // pilot multipart (row L): the four steps are relayed too, then `multipart` takes them
        if !matches!(
            r.p.op(),
            S3OperationId::GetObject | S3OperationId::PutObject | S3OperationId::DeleteObject
        ) && super::multipart::operation_code(r.p.op()).is_none()
        {
            tracing::error!(op = ?r.p.op(), "an operation that is not relayed reached the relay");
            return Err(code(err::ERR_INTERNAL));
        }
        let normalized = self.adapter.normalize(r.p, r.ev)?;
        let Some(key_bytes) = r.p.key() else {
            return Err(code(err::ERR_INTERNAL));
        };
        match self
            .relay_normalized(exec, r, normalized, key_bytes, body)
            .await
        {
            // S3.5 slice 3b-i (SEAM-16 INV-EXT-27): the current version is a derived one, which storage reads only
            // pinned. Nothing reached the client: it is resolved (C2) and taken by the resolved path, whose guard decides
            // its sources before any capability. Only an unresolved GET of the current version is marked, once
            Err(e) if is_unpinned_lineage(&e) => {
                let scope = *r.authority.scope();
                let eh = MetaHeader {
                    scope: envelope_scope(&scope, &r.decided.view),
                    ..r.header.clone()
                };
                let resolved = Ok(self.resolve_current(&r, &eh, scope, key_bytes).await?);
                let r = Relay {
                    resolved: Some(&resolved),
                    ..r
                };
                let normalized = self.adapter.normalize(r.p, r.ev)?;
                let answered = self
                    .relay_normalized(exec, r, normalized, key_bytes, body)
                    .await;
                // a pinned read is never marked; should one be, it is the plain refusal, never a second attempt
                answered.map_err(|e| {
                    if is_unpinned_lineage(&e) {
                        code(ext::EXT_LINEAGE_DENIED)
                    } else {
                        e
                    }
                })
            }
            other => other,
        }
    }

    /// E4b: [`Self::relay`] on the session [`Self::route`] picks from `pool` (one session for the whole relay, D9-4c),
    /// with the plan it was routed by.
    ///
    /// S4.32 S3b: a GET lost before storage answered anything of it ([`may_advance`]) goes to the next page-0 read
    /// candidate it has not tried ([`next_read_candidate`]), at most one attempt per candidate (the hint's attempt
    /// counts) and none once the request's deadline has passed. Only when no other candidate qualifies does it take
    /// D503's one same-holder re-pick, once per request. Nothing is sent again after the first response byte.
    ///
    /// # Errors
    /// The [`S3Error`] the client's response renders.
    pub(crate) async fn relay_pooled<R: AsyncBufRead + AsyncWrite + Unpin>(
        &self,
        pool: &ExecPool,
        r: Relay<'_, '_>,
        body: &mut R,
    ) -> Result<Relayed, S3Error> {
        let Some(key_bytes) = r.p.key() else {
            return Err(code(err::ERR_INTERNAL));
        };
        // E4 (a): a GET on several targets goes first to the node its key's hint names, on the B3 path (that node
        // resolves the version itself); a node that holds none of the version's records refuses before Accepted
        // (SOURCE_MOVED, or no allocation for the namespace: both ERR_NOT_AVAILABLE, nothing written), and the hint is
        // dropped and the GET routed by ResolveRead below. A GET has no body, so it may be dispatched again.
        // S4.7 task 3 (the M1 pin): a pinned GET never takes the unresolved hint path; it is routed by its pinned plan
        let hint = (pool.targets() > 1
            && r.p.op() == S3OperationId::GetObject
            && r.decided.evaluated_selection.is_none())
        .then(|| {
            super::holder_hint::slot(r.authority.scope(), &r.decided.bucket.bucket, key_bytes)
        });
        // D503 (XO bound: one transport-loss retry per request): set when the hinted node's session was lost and the
        // GET fell back to ResolveRead, so that fallback is this request's one retry and the re-pick below never runs.
        // S4.32 S3b (design owner nv-stx7: one attempt per page-0 candidate, deadline-bounded): it names the hinted
        // holder, whose attempt is that holder's one; a fallback routed to another holder is an advance instead, and
        // the one same-holder re-pick stays unspent
        let mut lost_hint: Option<nv_stx_types::topology::InstanceRef> = None;
        if let Some(slot) = &hint
            && let Some(holder) = self.holder_hints.get(slot)
        {
            match pool.holder_places(&holder) {
                // the hinted node is no session of this lb any more
                (_, 0) => self.holder_hints.forget(slot),
                // D503: the hinted node has no live session (it is down, or being re-established): the hint is skipped
                // and the GET routed by ResolveRead, never sent to a dead session
                (0, _) => tracing::warn!(
                    storage.instance = %holder.id,
                    reason = "the hinted node has no live session",
                    route_attempt = 1u32,
                    "D503: a GET's holder hint was skipped; routed by ResolveRead"
                ),
                _ => match pool.pick_holder(Some(holder)) {
                    Some(exec) => match self.relay(&exec, r, body).await {
                        Err(e) if e.error().code() == err::ERR_NOT_AVAILABLE => {
                            tracing::debug!(
                                "E4: the key's holder hint did not hold; routed by ResolveRead"
                            );
                            self.holder_hints.forget(slot);
                        }
                        // D503: the hinted node's session was lost before storage answered anything of the GET:
                        // as a hint that did not hold (nothing reached the client, so it may be routed once more)
                        Err(e) if lost_before_answer(&e) => {
                            tracing::warn!(
                                storage.instance = %holder.id,
                                reason = "transport lost before any answer",
                                route_attempt = 1u32,
                                "D503: the holder hint's node was lost; the hint is dropped and the GET routed by \
                                 ResolveRead"
                            );
                            self.holder_hints.forget(slot);
                            lost_hint = Some(holder);
                        }
                        done => return done,
                    },
                    None => self.holder_hints.forget(slot),
                },
            }
        }
        let (mut exec, plan) = self.route(pool, &r, r.p.op(), key_bytes).await?;
        // S4.32 S3: the hint names the holder the GET was routed to (page 0's first candidate unless it was skipped)
        if let (Some(slot), Some(Ok(p))) = (hint, &plan)
            && plan_holder(p).is_some()
        {
            // S4.32 S3b: the walk came back to the hinted holder its lost attempt was sent to: the next candidate not
            // tried takes the GET instead, when one qualifies (else the hinted holder again, D503's one retry)
            if let Some(lost) = lost_hint
                && exec.peer().storage.instance == lost
                && let Some(next) = next_read_candidate(pool, p, &[lost])
            {
                tracing::warn!(
                    storage.instance = %lost.id,
                    next.instance = %next.peer().storage.instance.id,
                    reason = "transport lost before any answer",
                    route_attempt = 2u32,
                    "S4.32 S3b: a GET lost on its hinted holder before any answer advances to the next read candidate"
                );
                exec = next;
            }
            self.holder_hints.put(slot, exec.peer().storage.instance);
        }
        // E4 (a): a PutObject answered 2xx hints its key to the node that stored it (`HolderHints::seed_put`)
        let seed = (pool.targets() > 1 && r.p.op() == S3OperationId::PutObject).then(|| {
            (
                super::holder_hint::slot(r.authority.scope(), &r.decided.bucket.bucket, key_bytes),
                exec.peer().storage.instance,
            )
        });
        let r = Relay {
            resolved: plan.as_ref(),
            ..r
        };
        // S4.32 S3b: what a GET lost before any answer goes on with, built only on its first such failure
        let mut lost_get: Option<LostGet> = None;
        let answered = loop {
            let e = match self.relay(&exec, r, &mut *body).await {
                // S4.32 S3b, D503: only a GET lost before storage answered anything of it is sent again; nothing
                // reached the client. After the first response byte a failure is the answer (SEAM-07 INV-S3-19)
                Err(e) if may_advance(r.p.op(), &e) => e,
                other => break other,
            };
            let failed = exec.peer().storage.instance;
            // the plan a GET advances along: one that names a holder (a plan with no candidate, or no plan, keeps
            // D503's any-session retry)
            let named = plan
                .as_ref()
                .and_then(|p| p.as_ref().ok())
                .filter(|p| plan_holder(p).is_some());
            let state = lost_get.get_or_insert_with(|| LostGet {
                tried: lost_hint.into_iter().collect(),
                // D503: after a lost hint, a GET routed back to the hinted holder (no other candidate qualified), or
                // by a plan naming no holder, was the request's one retry, as before S3b
                repick_spent: lost_hint.is_some_and(|h| named.is_none() || h == failed),
                attempt: u32::from(lost_hint.is_some()).saturating_add(1),
            });
            // S4.32 S3b: the GET advances to the next page-0 read candidate it has not tried that has a live place the
            // membership routes: one attempt per candidate, each inside the request's own deadline
            if let Some(p) = named {
                if !state.tried.contains(&failed) {
                    state.tried.push(failed);
                }
                if !r.header.deadline.expired(std::time::Instant::now())
                    && let Some(next) = next_read_candidate(pool, p, &state.tried)
                {
                    state.attempt = state.attempt.saturating_add(1);
                    tracing::warn!(
                        storage.instance = %failed.id,
                        next.instance = %next.peer().storage.instance.id,
                        reason = "transport lost before any answer",
                        route_attempt = state.attempt,
                        "S4.32 S3b: a GET lost before any answer advances to the next read candidate"
                    );
                    // the hint names the holder the GET is now sent to
                    if let Some(slot) = hint {
                        self.holder_hints.put(slot, next.peer().storage.instance);
                    }
                    exec = next;
                    continue;
                }
            }
            // D503: no other candidate qualifies. The GET runs once more, on another live session (the holder's
            // other places, or for a plan with no holder any node's), once per request and never after an answer
            // byte; with none, the failure is the answer
            if state.repick_spent {
                break Err(e);
            }
            state.repick_spent = true;
            // S4.32 S3: the holder the GET was sent to; the one retry stays on that holder's other places
            let holder = named.map(|_| failed);
            match pool.repick_get(holder, &exec) {
                Some(again) => {
                    state.attempt = state.attempt.saturating_add(1);
                    tracing::warn!(
                        storage.instance = %failed.id,
                        retry.instance = %again.peer().storage.instance.id,
                        holder_named = holder.is_some(),
                        reason = "transport lost before any answer",
                        route_attempt = state.attempt,
                        "D503: a GET's session was lost before any answer; it runs once on another live session"
                    );
                    exec = again;
                }
                None => break Err(e),
            }
        };
        if let Some((slot, holder)) = seed {
            self.holder_hints.seed_put(slot, holder, &answered);
        }
        answered
    }

    /// [`Self::relay`] past normalization: `normalized` is the operation relayed and `key_bytes` its key. A
    /// DeleteObjects entry comes here directly, as the key DELETE CP-021 normalized it to
    /// (`delete::normalize_entry`), so every key DELETE takes this one path.
    ///
    /// # Errors
    /// The [`S3Error`] the client's response (or the entry's `<Error>`) renders.
    pub(crate) async fn relay_normalized<R: AsyncBufRead + AsyncWrite + Unpin>(
        &self,
        exec: &ExecClient,
        r: Relay<'_, '_>,
        mut normalized: nv_stx_s3::op::NormalizedOperation,
        key_bytes: &[u8],
        body: &mut R,
    ) -> Result<Relayed, S3Error> {
        // pilot multipart (row L): the four steps share this setup, then `multipart` takes them
        let multipart = super::multipart::operation_code(normalized.op);
        // SEAM-07 INV-S3-22: by the normalized operation, never another taken for it
        let (get, delete) = match normalized.op {
            S3OperationId::GetObject => (true, false),
            S3OperationId::PutObject => (false, false),
            S3OperationId::DeleteObject => (false, true),
            _ if multipart.is_some() => (false, false),
            other => {
                tracing::error!(op = ?other, "an operation that is not relayed reached the relay");
                return Err(code(err::ERR_INTERNAL));
            }
        };
        let peer = exec.peer();
        // checked below against the version this GET pins, then never sent (the v1 wire has no conditions)
        let conditions = core::mem::take(&mut normalized.conditions);
        let scope = *r.authority.scope();
        let eh = MetaHeader {
            scope: envelope_scope(&scope, &r.decided.view),
            ..r.header.clone()
        };
        let key = ObjectKey::from_wire_bytes(key_bytes).map_err(|_| code(err::ERR_INTERNAL))?;
        let bucket = r.decided.bucket.clone();
        let requested = match &normalized.args {
            OperationArgs::GetObject(g) => g.range,
            _ => None,
        };
        let op =
            nv_stx_s3::wire::encode_operation(&normalized).map_err(|_| code(err::ERR_INTERNAL))?;
        // SEAM-02 INV-DM-09: the context comes from the authority alone; the request only narrows it
        let local = LocalService {
            issuer: peer.own_admission.service,
            admission: peer.own_admission,
        };
        let ctx = mint_request_context(
            r.authority,
            &local,
            RequestParts {
                request_id: r.header.request_id,
                target_scope: scope,
                // SEAM-14 INV-AUZ-31: the context's operation is the step's, and storage binds the target to it
                operation: match (get, delete, multipart) {
                    (true, _, _) => cap_op::GET_OBJECT,
                    (_, true, _) => cap_op::DELETE_OBJECT,
                    (_, _, Some(m)) => m,
                    _ => cap_op::PUT_OBJECT,
                },
                access: match (get, delete) {
                    (true, _) => AccessClass::Read,
                    (_, true) => AccessClass::Delete,
                    _ => AccessClass::Write,
                },
                bucket: Some(OwnedBucket {
                    scope: BucketScope {
                        ns: scope,
                        bucket: bucket.bucket,
                    },
                    context: bucket.clone(),
                }),
                object: Some(ObjectTarget::Unresolved {
                    key: key.clone(),
                    // S4.6 slice 3a: the version the request names (`versionId=null` included: CP-019 resolves `Null`
                    // to the key's null version and the token binds the generation it named, SEAM-07 INV-S3-32), so
                    // the kernel's resolution check (SEAM-02 0.33, `with_resolved`) holds the bound generation to it;
                    // the kernel's `read_from_unresolved` binds a named version's resolved generation under the
                    // same selector
                    selector: normalized.version,
                }),
                authorized_range: None,
                writer: None,
                placement: None,
                deadline: r.header.deadline,
            },
        )
        .map_err(domain)?;
        let mut entropy = Entropy::new();
        let capability_id = ids::mint::<ids::Lb, ScopedCapabilityKind>(&mut entropy)
            .map_err(|_| code(err::ERR_INTERNAL))?;
        let claim = ctx.to_claim().to_cbe_vec();
        let mut parts = DispatchParts {
            op,
            context: claim,
            capability: Zeroizing::new(Vec::new()),
            capability_id: *capability_id.as_bytes(),
            evidence: evidence(r.p, r.ev),
            pins: pins(r.decided, r.header.config_generation.get()),
            // SEAM-14 INV-AUZ-68: the accepted decision's guard set, exactly as accepted; storage checks the token's
            // guard digest over these bytes
            policy_guards: r.decided.accepted.guard_bytes().to_vec(),
            digest_alg: nv_stx_rpc::exec::DIGEST_SHA256,
        };
        let issue_with = |write: Option<nv_stx_types::id::InternalGenerationId>,
                          read: Option<nv_stx_types::id::InternalGenerationId>,
                          range: ByteRange,
                          kind: CapKind| {
            issue_object(
                &ctx,
                r.decided,
                r.authority,
                peer,
                capability_id,
                (write, read),
                range,
                kind,
            )
        };
        if multipart.is_some() {
            // S5.12 step 2b: a step's issuance with the SEAM-05 io slot, which names a lock holder's token (put_lock)
            let issue_io = |write: Option<nv_stx_types::id::InternalGenerationId>,
                            read: Option<nv_stx_types::id::InternalGenerationId>,
                            range: ByteRange,
                            kind: CapKind,
                            io: Option<&[u8]>| {
                issue_object_io(
                    &ctx,
                    r.decided,
                    r.authority,
                    peer,
                    capability_id,
                    (write, read),
                    range,
                    kind,
                    io,
                )
            };
            let m = super::multipart::Step {
                exec,
                r: &r,
                eh: &eh,
                normalized: &normalized,
                if_none_match_any: conditions.if_none_match_any,
                bucket: bucket.bucket,
                key: key_bytes,
                issue: &issue_io,
            };
            return self
                .multipart(m, parts, &mut entropy, body)
                .await
                .map(Relayed::Response);
        }
        if delete && normalized.version != PublicVersionSelector::Current {
            // S4.6 slice 3c (SEAM-05 §3.19 "Permanent version deletion"): a DELETE naming a version removes exactly it.
            // An older storage would run it as a key DELETE (a marker, or a conflict), so it goes only to one that
            // negotiated bit 22; otherwise 501 before any read, never a key DELETE in its place
            if !exec.negotiated(nv_stx_rpc::features::Feature::EXEC_DELETE_VERSION) {
                return Err(code(err::ERR_FEATURE_NOT_INSTALLED));
            }
            let selected = normalized.version;
            // SEAM-05 INV-IO-29: resolved (C2) under this exact key before a delete capability exists; a version CP-019
            // does not find is 404 NoSuchVersion (the error target knows a version was named). A delete marker is a
            // version too, and removable
            let resolve = Self::resolve_request_of(&r, scope, key_bytes, selected);
            let plan = self.meta.resolve_read(&eh, &resolve).await.map_err(|e| {
                tracing::debug!(class = e.class(), "ResolveRead refused");
                let c = e.resolve_code();
                // SEAM-14 INV-AUZ-29: as `resolve_version`
                if c == auz::AUZ_POLICY_CHANGED {
                    self.policy_cache
                        .evict(&r.ev.credential, &r.decided.bucket.bucket);
                }
                resolve_refusal(c, &e)
            })?;
            let version_id = match selected {
                PublicVersionSelector::Id(t) => PublicVersionId::Versioned(t),
                _ => PublicVersionId::Null,
            }
            .to_string();
            // SEAM-14 INV-AUZ-68: the token binds the generation just resolved for the named version (K1: `Id(t)` only
            // `t`'s own); storage removes that version only while it still exists, as named, under this key
            let range = ByteRange::new(0, 0).ok_or_else(|| code(err::ERR_INTERNAL))?;
            // S4.6 (SEAM-06 §3.14.2): `DELETE | RETENTION_BYPASS` only with the accepted second decision, which the
            // kernel issuer checks again; storage lifts a GOVERNANCE retention only for that bit
            let ops = if r.decided.bypass_governance.is_some() {
                nv_stx_auth::capability::CapOps::DELETE
                    .with(nv_stx_auth::capability::CapOps::RETENTION_BYPASS)
            } else {
                nv_stx_auth::capability::CapOps::DELETE
            };
            let token = issue_object_ops(
                &ctx,
                r.decided,
                r.authority,
                peer,
                capability_id,
                (None, Some(plan.generation)),
                range,
                CapKind::ObjectDelete,
                ops,
                None,
            )?;
            parts.capability = Zeroizing::new(token.into_token());
            let target = px::DeleteTarget {
                bucket: bucket.bucket.as_bytes().to_vec(),
                key: key_bytes.to_vec(),
                generation: plan.generation.as_bytes().to_vec(),
            };
            return match exec.delete(&eh, parts, target).await {
                // a version's kind never changes, so the resolved plan says whether it was a delete marker
                Ok(None) => Ok(Relayed::Response(self.adapter.render_success(
                    SuccessOutcome::DeleteVersion {
                        version_id: version_id.as_bytes(),
                        delete_marker: plan.kind == VersionKind::DeleteMarker,
                    },
                    &r.header.request_id,
                ))),
                // a storage that negotiated bit 22 never writes a marker for a version DELETE
                Ok(Some(_)) => {
                    tracing::error!("a version DELETE was answered with a delete marker");
                    Err(code(err::ERR_INTERNAL))
                }
                // removed by a concurrent DELETE, or not a version the client can see: NoSuchVersion
                Err(e) if e.code == io::IO_NOT_FOUND => Err(code(err::ERR_CONCEALED_NOT_FOUND)),
                Err(e) => Err(exec_err(e)),
            };
        }
        if delete {
            // SEAM-05 INV-IO-29: the version is resolved (C2) before a delete capability exists
            let resolve =
                Self::resolve_request_of(&r, scope, key_bytes, PublicVersionSelector::Current);
            let deleted = || {
                Relayed::Response(
                    self.adapter
                        .render_success(SuccessOutcome::DeleteObject, &r.header.request_id),
                )
            };
            // E4b: the plan the session was routed by, when there is one (never a second snapshot)
            let resolved = match r.resolved {
                Some(routed) => routed.clone(),
                None => self.meta.resolve_read(&eh, &resolve).await,
            };
            let current = match resolved {
                // a current marker has no object to remove; storage refuses a key DELETE on a versioned bucket
                Ok(plan) if plan.kind == VersionKind::DeleteMarker => None,
                Ok(plan) => Some(plan.generation),
                // XO ruling R2 (SEAM-07 §3.19): a DELETE of a key with no current version answers 204 after
                // authentication and authorization
                Err(e) if e.is_not_found() => None,
                Err(e) => {
                    tracing::debug!(class = e.class(), "ResolveRead refused");
                    // (#735 follow-up) a missing key is NoSuchKey 404, never a 500: SEAM-03 §3.16 item (f)'s miss code
                    return Err(resolve_refusal(e.resolve_code(), &e));
                }
            };
            // SEAM-14 OD-AUZ-34: (XO ruling R2) the token binds the generation just resolved; storage commits only
            // while it is still current, on an unversioned bucket. S6.23 D2-3 (shape A): with no current version (a
            // miss or a current marker) the DELETE is still dispatched, blind: an unresolved ObjectDelete token and an
            // empty generation, which storage admits only to withdraw the key's given-up one-sync records, never to
            // touch a head; it answers IO_NOT_FOUND, the 204 below, whether or not it withdrew anything. The
            // authorization above (s3:DeleteObject on the key) ran first, as for a resolved DELETE
            let range = ByteRange::new(0, 0).ok_or_else(|| code(err::ERR_INTERNAL))?;
            let token = issue_with(None, current, range, CapKind::ObjectDelete)?;
            parts.capability = Zeroizing::new(token.into_token());
            let target = px::DeleteTarget {
                bucket: bucket.bucket.as_bytes().to_vec(),
                key: key_bytes.to_vec(),
                generation: current.map(|g| g.as_bytes().to_vec()).unwrap_or_default(),
            };
            return match exec.delete(&eh, parts, target).await {
                Ok(None) => Ok(deleted()),
                // S4.6 slice 2: the provider made a delete marker current; the exec machine checked its version is
                // text of the SEAM-02 form, so it is rendered, never raw bytes of another form
                Ok(Some(version_id)) => Ok(Relayed::Response(self.adapter.render_success(
                    SuccessOutcome::DeleteMarker {
                        version_id: &version_id,
                    },
                    &r.header.request_id,
                ))),
                // removed between the resolution and the commit: the key is gone, as the client asked
                Err(e) if e.code == io::IO_NOT_FOUND => Ok(deleted()),
                Err(e) => Err(exec_err(e)),
            };
        }
        // B3: one metadata snapshot per GET. Unless If-Match lists more than one tag (or one too long for the wire), the
        // lb resolves nothing: the worker resolves the current version once, in the snapshot it admits from, checks
        // the range and If-Match against it and confirms the head the response is rendered from. A named version (S4.6
        // slice 3a) is never the unresolved current one: the lb resolves it under this key and pins its generation
        let selected = normalized.version;
        let unresolved_if_match = match &conditions.if_match {
            _ if selected != PublicVersionSelector::Current => None,
            // S4.7 task 3 (the M1 pin): a decision that resolved CREATOR OWNER on the version the head selected is
            // read only through a ResolveRead pinned to that generation (the resolved path below), never the worker's
            // own unresolved selection, which could be a version another writer put since
            _ if r.decided.evaluated_selection.is_some() => None,
            None | Some(IfMatch::Any) => Some(Vec::new()),
            Some(IfMatch::Tags(t)) => match t.as_slice() {
                [one] if one.len() <= nv_stx_rpc::exec::MAX_ETAG => Some(one.clone()),
                _ => None,
            },
        };
        // WP RDMA R1 (development-only; SEAM-07 OD-S3-24/29): a cuObject GET (a signed `x-amz-rdma-token`, admitted by
        // CP-021 only signed and only with a provider, `with_cuobject_get`) has its descriptor parsed before any read; a
        // malformed one, or one with no provider, never reaches a transfer. Its bytes go into the client's region, never
        // inline over the connection (a transport the client did not ask for). S5.13 (XO GO, 12 November 2026): it takes
        // the unresolved read below too, so it pays no C2 `ResolveRead` (r4b block A: 5.87 ms of an 11 ms 1 MiB GET at
        // c1); the region is checked against the length the worker confirms, before any byte
        let direct = match nv_stx_cp_021_s3::adapter::cuobject_token(r.p).filter(|_| get) {
            None => None,
            Some(t) => {
                let Some(w) = self.direct.clone() else {
                    return Err(code(s3_codes::S3_CUOBJECT_NOT_QUALIFIED));
                };
                let d = nv_stx_transport::cuobject::Descriptor::parse(t)
                    .map_err(|_| code(err::ERR_MALFORMED_MESSAGE))?;
                Some((w, d))
            }
        };
        // S4.6 slice 2 (XO): in an Enabled or Suspended bucket the current version may be a delete marker, whose GET is
        // 404 with `x-amz-delete-marker: true`; storage answers a marker exactly as an absent key (SEAM-20 INV-ERR-06),
        // so the lb resolves first there (one C2 read, versioned buckets only) and `resolve_current` refuses a marker. A
        // GET routed by its holder's plan (E4b) was resolved by `route` already, which refuses a marker the same way
        let versioned_bucket = r
            .decided
            .bucket_versioning
            .is_some_and(|v| v != nv_stx_metadata::records::policy_state::Versioning::Unversioned);
        if get && versioned_bucket && unresolved_if_match.is_some() && r.resolved.is_none() {
            let current = self.resolve_current(&r, &eh, scope, key_bytes).await?;
            // S3.5 slice 3b-i: storage refuses an unpinned read of a derived version, so it is read pinned: `relay`
            // resolves it again and the resolved path guards it
            if current.lineage_ref.is_some() {
                return Err(unpinned_lineage());
            }
        }
        // E4b: a GET routed by its holder's plan (a multi-target pool) takes the resolved path with that plan
        let unresolved_if_match = unresolved_if_match.filter(|_| r.resolved.is_none());
        // SEAM-07 INV-S3-32: a GET of `versionId=null` (or of a named version) takes the resolved path below, never this
        // unresolved one (`unresolved_if_match` is `None` unless the selector is `Current`): CP-019 names the generation,
        // which the capability binds before any read
        if let (true, Some(if_match)) = (get, unresolved_if_match) {
            // SEAM-14 INV-AUZ-68: an ObjectRead GET of Current binds no generation and the whole range; storage pins
            // the generation it resolves and serves only bytes of it (XO GO, SEAM-02 row: conditions (1)-(4))
            let all = ByteRange::new(0, u64::MAX).ok_or_else(|| code(err::ERR_INTERNAL))?;
            // R4: the GET's capability is the child span `lb.capability`, as the PUT's (bed_spans)
            let timer = crate::spans::Timer::start();
            let token = issue_with(None, None, all, CapKind::ObjectRead);
            timer.end("lb.capability", token.is_ok());
            let token = token?;
            parts.capability = Zeroizing::new(token.into_token());
            let target = px::ReadTarget {
                bucket: bucket.bucket.as_bytes().to_vec(),
                key: key_bytes.to_vec(),
                // empty: the current version, unresolved
                generation: Vec::new(),
                range: None,
                range_spec: requested.map(|s| match s {
                    RangeSpec::FromTo(first, last) => px::RangeSpec {
                        first: Some(first),
                        last: Some(last),
                        suffix_len: None,
                    },
                    RangeSpec::From(first) => px::RangeSpec {
                        first: Some(first),
                        last: None,
                        suffix_len: None,
                    },
                    RangeSpec::Suffix(n) => px::RangeSpec {
                        first: None,
                        last: None,
                        suffix_len: Some(n),
                    },
                }),
                if_match,
            };
            let mut rendered: Option<(S3Response, u64)> = None;
            let adapter = &self.adapter;
            let request_id = &r.header.request_id;
            let close = r.close;
            // S5.13: a cuObject GET's region, checked in `render`; `short` records that it was too small
            let region = direct.as_ref().map(|(_, d)| d.clone());
            let mut short = false;
            // the head the worker confirms is the one rendered: its generation, length, ETag, type, time, version
            // and the bytes it serves (SEAM-08 HeadConfirm 3-8), so headers and body come from one snapshot
            let mut render = |hc: &px::HeadConfirm| -> Option<Vec<u8>> {
                let (first, end) = hc
                    .served
                    .map_or((0, hc.length), |s| (s.start, s.end_exclusive));
                let len = end.checked_sub(first)?;
                // S5.13 (SEAM-07 §3.20 "Ranges"): the bytes served must fit the client's region, else 416 before any
                // byte is written there (the stream is refused at `Accepted`)
                if region.as_ref().is_some_and(|d| !d.holds(0, len)) {
                    short = true;
                    return None;
                }
                // a commit time ResolveRead would refuse to answer (ERR_INTERNAL) is never rendered either
                if hc.last_modified_ms == 0 {
                    return None;
                }
                let version = if hc.public_version.is_empty() {
                    None
                } else {
                    let g = <[u8; 16]>::try_from(hc.public_version.as_slice())
                        .ok()
                        .and_then(|b| InternalGenerationId::from_bytes(b).ok())?;
                    Some(PublicVersionId::Versioned(VersionToken::of(g)).to_string())
                };
                // HeadConfirm 9: the version's stored user metadata, from the same snapshot as the bytes
                let meta = pairs(hc.user_metadata.iter().map(|e| (&e.name, &e.value)));
                let head = adapter.render_success(
                    SuccessOutcome::GetObjectHead {
                        etag: &hc.etag,
                        content_type: hc.content_type.as_bytes(),
                        last_modified_ms: hc.last_modified_ms,
                        version_id: version.as_deref().map(str::as_bytes),
                        // `None` for no Range header: the whole object, 200
                        range: requested.map(|_| ContentRange {
                            first,
                            last: end.saturating_sub(1),
                            total: hc.length,
                        }),
                        user_metadata: &meta,
                        // HeadConfirm 10 (S4.6): the version's stored tag count, from the same snapshot
                        tag_count: hc.tag_count,
                        content_length: len,
                    },
                    request_id,
                );
                // CP-021 refused the head (SEAM-07 INV-S3-19): nothing reaches the client, the stream is refused
                if !(200..300).contains(&head.status) {
                    return None;
                }
                // a cuObject GET's head reaches the client only after its last RDMA write (`direct_reply`)
                let framed = if region.is_some() {
                    Vec::new()
                } else {
                    super::render::frame(&head, true, close)
                };
                rendered = Some((head, len));
                Some(framed)
            };
            let emit_at = Instant::now();
            let (result, started, written) = match direct {
                None => {
                    let mut out = GetOut::pending(&mut *body);
                    let result = exec
                        .get_unresolved(&eh, parts, target, &mut render, &mut out)
                        .await;
                    (result, out.started(), None)
                }
                // nothing of a cuObject GET is on the connection before its reply, so any failure still renders
                Some((writer, region)) => {
                    let mut sink = super::direct::DirectSink::new(writer, region);
                    let mut out = GetOut::pending(&mut sink);
                    let result = exec
                        .get_unresolved(&eh, parts, target, &mut render, &mut out)
                        .await;
                    drop(out);
                    (result, false, Some(sink.written()))
                }
            };
            if short {
                return Err(code(dm::DM_RANGE_INVALID));
            }
            return match (result, rendered) {
                (Ok(()), Some((head, len))) => match written {
                    None => {
                        self.stage.meters.emit.record(len, emit_at.elapsed());
                        Ok(Relayed::Streamed {
                            head,
                            aborted: None,
                            client_gone: false,
                        })
                    }
                    Some(written) if written == len => {
                        direct_reply(head, written, r.close, body).await
                    }
                    Some(_) => Err(code(err::ERR_INTERNAL)),
                },
                (Ok(()), None) => Err(code(err::ERR_INTERNAL)),
                // nothing on the connection yet: the worker's refusal renders as a resolved GET's would (a miss and a
                // current delete marker are the one concealed NoSuchKey, IO_NOT_FOUND; 412; 416; 403 unreleased)
                // S3.5 slice 3b-i: storage refused an unpinned read of a derived version before anything reached the
                // client; `relay` resolves it, guards its sources and reads it pinned
                (Err(e), _) if !started && e.code == ext::EXT_LINEAGE_DENIED => {
                    Err(unpinned_lineage())
                }
                (Err(e), _) if !started => {
                    // SEAM-14 INV-AUZ-29: the worker found the decision's policy or a guard moved since it was read;
                    // the cached answer for this credential and bucket is dropped, and the request refused
                    if e.code == auz::AUZ_STALE_GENERATION || e.code == dm::DM_STALE_GENERATION {
                        self.policy_cache
                            .evict(&r.ev.credential, &r.decided.bucket.bucket);
                    }
                    let c = unresolved_get_code(e.code);
                    Err(exec_err(ExecFail { code: c, ..e }))
                }
                (Err(e), rendered) => {
                    let client_gone = log_stopped_after_head(&crate::status_count::COUNTS, &e);
                    let Some((head, _)) = rendered else {
                        return Err(code(err::ERR_INTERNAL));
                    };
                    Ok(Relayed::Streamed {
                        head,
                        aborted: Some(e.code),
                        client_gone,
                    })
                }
            };
        }
        if get {
            // SEAM-05 INV-IO-29: the version is resolved (C2) before a read capability exists. A cuObject GET comes here
            // only with a named version, an If-Match the wire cannot carry, or a holder's plan (E4b); its descriptor
            // was parsed above
            // E4b: the plan the session was routed by, when there is one (never a second snapshot)
            let plan = match r.resolved {
                Some(Ok(plan)) => plan.clone(),
                _ => {
                    self.resolve_version(&r, &eh, scope, key_bytes, selected)
                        .await?
                }
            };
            // S3.5 slice 3b-i (SEAM-16 INV-EXT-27): before the conditions, the zero-length answer and any capability;
            // every plan a GET reads pinned passes here, the one a route resolved included
            self.guard_lineage(&r, &plan).await?;
            precondition(&conditions, &plan)?;
            let total = plan.logical_length;
            if let Some(answered) =
                empty_object(&self.adapter, &plan, requested, &r.header.request_id)
            {
                return answered.map(Relayed::Response);
            }
            // Per SEAM-07 §3.11, one range resolves against the pinned version's length; unsatisfiable is 416 before
            // any transfer
            let (first, last) = match requested {
                None => (0, total.saturating_sub(1)),
                Some(spec) => spec
                    .resolve(total)
                    .ok_or_else(|| code(dm::DM_RANGE_INVALID))?,
            };
            let version = version_header(&plan, selected);
            let end = last.checked_add(1).ok_or_else(|| code(err::ERR_INTERNAL))?;
            let len = end.saturating_sub(first);
            // the bytes read must fit the client's region, else 416 before any transfer (the SEAM-07 §3.20 "Ranges" row)
            if direct.as_ref().is_some_and(|(_, d)| !d.holds(0, len)) {
                return Err(code(dm::DM_RANGE_INVALID));
            }
            // the capability and the target name exactly the bytes read (storage verifies the target inside the token)
            let range = ByteRange::new(first, end).ok_or_else(|| code(err::ERR_INTERNAL))?;
            let timer = crate::spans::Timer::start();
            let token = issue_with(None, Some(plan.generation), range, CapKind::ObjectRead);
            timer.end("lb.capability", token.is_ok());
            let token = token?;
            parts.capability = Zeroizing::new(token.into_token());
            let target = px::ReadTarget {
                bucket: bucket.bucket.as_bytes().to_vec(),
                key: key_bytes.to_vec(),
                generation: plan.generation.as_bytes().to_vec(),
                range: Some(px::ByteRange {
                    start: first,
                    end_exclusive: end,
                }),
                ..px::ReadTarget::default()
            };
            // the worker's HeadConfirm pins the generation, the whole length and (B3: storage now reports it) the
            // stored ETag, the same bytes ResolveRead answered
            let head = ResolvedHead {
                internal_generation: plan.generation.as_bytes().to_vec(),
                length: total,
                etag: plan.etag.clone(),
            };
            // D9-4d: the head is rendered now, with the Content-Length of exactly the bytes the target reads, and
            // reaches the client only with the first checked window
            let meta = pairs(plan.user_metadata.iter().map(|e| (&e.name, &e.value)));
            let rendered = self.adapter.render_success(
                SuccessOutcome::GetObjectHead {
                    etag: &plan.etag,
                    content_type: &plan.content_type,
                    last_modified_ms: plan.last_modified_ms.get(),
                    version_id: version.as_deref().map(str::as_bytes),
                    // `None` for no Range header: the whole object, 200
                    range: requested.map(|_| ContentRange { first, last, total }),
                    user_metadata: &meta,
                    tag_count: tag_count(&plan),
                    content_length: len,
                },
                &r.header.request_id,
            );
            if !(200..300).contains(&rendered.status) {
                // CP-021 refused the head (SEAM-07 INV-S3-19: a range that is not the bytes read): before any byte
                return Ok(Relayed::Response(rendered));
            }
            if let Some(region) = direct {
                let read = DirectRead {
                    target,
                    head,
                    first,
                    len,
                };
                return direct_get(exec, &eh, parts, read, region, rendered, r.close, body).await;
            }
            let framed = super::render::frame(&rendered, true, r.close);
            let emit_at = Instant::now();
            let mut out = GetOut::new(body, framed);
            return match exec
                .get(&eh, parts, target, head, first, len, &mut out)
                .await
            {
                Ok(()) => {
                    self.stage.meters.emit.record(len, emit_at.elapsed());
                    Ok(Relayed::Streamed {
                        head: rendered,
                        aborted: None,
                        client_gone: false,
                    })
                }
                // nothing on the connection yet: the error renders as before streaming
                Err(e) if !out.started() => Err(exec_err(e)),
                Err(e) => {
                    let client_gone = log_stopped_after_head(&crate::status_count::COUNTS, &e);
                    Ok(Relayed::Streamed {
                        head: rendered,
                        aborted: Some(e.code),
                        client_gone,
                    })
                }
            };
        }
        // PUT
        // RDMA R3 (development-only; the SEAM-07 §3.20 dev row): a cuObject PutObject's body comes out of the client's
        // region, `x-amz-decoded-content-length` bytes the precheck bounded by it; there is no wire body
        let direct_put = match nv_stx_cp_021_s3::adapter::cuobject_token(r.p) {
            Some(t) if normalized.op == S3OperationId::PutObject => {
                let Some(reader) = self.direct_read.clone() else {
                    return Err(code(s3_codes::S3_CUOBJECT_NOT_QUALIFIED));
                };
                let region = nv_stx_transport::cuobject::Descriptor::parse(t)
                    .map_err(|_| code(err::ERR_MALFORMED_MESSAGE))?;
                let OperationArgs::PutObject(p) = &normalized.args else {
                    return Err(code(err::ERR_INTERNAL));
                };
                if !region.holds(0, p.content_length) {
                    return Err(code(dm::DM_RANGE_INVALID));
                }
                Some((reader, region, p.content_length, p.content_md5))
            }
            _ => None,
        };
        let declared = match &direct_put {
            Some((_, _, n, _)) => *n,
            None => declared_len(r.p, r.ev)?,
        };
        // S4.6 slice 3: the holder's own PutObject under its lock. A signed x-nv-stx-lock-token (CP-021 admits it on a
        // whole PutObject and, S5.12 step 2b, the multipart steps, which `multipart` serves) passes SEAM-06 §3.8 steps 2-3 against this endpoint's namespace first, every failure the
        // one LK_TOKEN_INVALID (INV-LK-17); the lb holds no ring (INV-LK-15), so it never opens it. The capability's
        // io slot (SEAM-05) then names its lock_token_fp, the one fingerprint function over the bytes forwarded in
        // PutTarget.lock_token. A PUT with no token keeps io None
        let presented = match normalized.op {
            S3OperationId::PutObject => nv_stx_cp_021_s3::adapter::put_lock_token(r.p)?,
            _ => None,
        };
        let (lock_token, io_fields) = put_lock(presented.as_deref(), self.cluster, &scope)?;
        let generation = ids::mint::<ids::Lb, InternalGenerationKind>(&mut entropy)
            .map_err(|_| code(err::ERR_INTERNAL))?;
        let range = ByteRange::new(0, declared).ok_or_else(|| code(err::ERR_INTERNAL))?;
        // D37 item C: the PUT's own steps are child spans (bed_spans): the capability, the body, the finish
        let timer = crate::spans::Timer::start();
        let token = issue_object_io(
            &ctx,
            r.decided,
            r.authority,
            peer,
            capability_id,
            (Some(generation), None),
            range,
            CapKind::ObjectStage,
            io_fields.as_deref(),
        );
        timer.end("lb.capability", token.is_ok());
        let token = token?;
        parts.capability = Zeroizing::new(token.into_token());
        let wire = match direct_put {
            // RDMA R3: a direct PUT has no wire body; its permit digest is the SHA-256 `pull_direct` computes over the
            // region, never CRC-32C
            Some(_) => None,
            None => {
                // Rule (SEAM-08 §3.14 rule 14, bit 18): one decision feeds both the validator's digest and the
                // dispatch's alg. CRC-32C only on a session that negotiated bit 18 and for evidence the worker will
                // accept (unsigned payload, no SHA-256 checksum); every other PUT keeps the SHA-256 the client's
                // signature binds. (q143 PR 3) A bucket that requires the whole SHA-256 always gets SHA-256
                let crc32c = super::whole_sha::put_permit_digest(
                    exec.permit_crc32c(),
                    nv_stx_rpc::exec::crc32c_digest_eligible(&parts.evidence),
                    r.decided.bucket_requires_whole_sha256,
                ) == nv_stx_rpc::exec::DIGEST_CRC32C;
                let validator = if crc32c {
                    parts.digest_alg = nv_stx_rpc::exec::DIGEST_CRC32C;
                    self.adapter
                        .body_validator_crc32c(r.p, r.ev, body_key(&r)?)?
                } else {
                    self.adapter.body_validator(r.p, r.ev, body_key(&r)?)?
                };
                tracing::debug!(
                    digest_alg = if crc32c { "crc32c" } else { "sha256" },
                    "put: the permit digest"
                );
                Some((validator, body_left(&r)?))
            }
        };
        // the client's Content-Type and x-amz-meta-*, as CP-021 parsed and bounded them (PutTarget fields 5 and 6)
        let metadata = match &normalized.args {
            // S4.6: and the x-amz-tagging set (PutTarget field 7); normalize already refused a set outside the rule
            OperationArgs::PutObject(p) => {
                PutMetadata::from_args(p).with_tags(nv_stx_cp_021_s3::tagging::put_tagging(r.p)?)
            }
            _ => PutMetadata::default(),
        }
        // S4.6 slice 3: PutTarget field 8, the bytes the io slot's fingerprint names (empty: no token)
        .with_lock_token(lock_token)
        // S3 If-None-Match: PutTarget field 11, from the conditions taken off the operation before it was encoded
        .with_if_none_match(conditions.if_none_match_any);
        // S2.7 (SEAM-16 OD-EXT-04 (a)): a PutObject's put.admit, before its Dispatch, its 100 Continue and its first body
        // byte; a refusal is the final answer and storage sees nothing of the PUT
        if normalized.op == S3OperationId::PutObject {
            super::put_admit::admit(self.gate.as_ref(), &ctx, &metadata)
                .await
                .map_err(code)?;
        }
        // S4.7 folder ACL slice B: a PutObject decided under a folder carries the selection its decision was made on
        // (`Decided::evaluated_selection`: the version the head selected, or none); storage publishes only while the
        // head still selects it. No folder: no pin, the PutTarget byte-identical to before
        let pin = r
            .decided
            .evaluated_selection
            .filter(|_| normalized.op == S3OperationId::PutObject);
        // q143 PR 3 (nv-stx5's condition 5): a bucket that requires the whole SHA-256 never gets a CRC-32C permit; a PUT
        // that would leave with one is refused here, before anything is sent
        super::whole_sha::whole_sha256_held(
            r.decided.bucket_requires_whole_sha256,
            parts.digest_alg,
        )
        .map_err(code)?;
        let begun = exec
            .begin_put(
                &eh,
                parts,
                bucket.bucket.as_bytes().to_vec(),
                key_bytes.to_vec(),
                declared,
                *generation.as_bytes(),
                metadata,
                pin,
            )
            .await;
        let mut put = match begun {
            Ok(put) => put,
            Err(e) => {
                // SEAM-14 INV-AUZ-29: storage step 6 found a guard pair or the policy generation moved (#1159), or (D36,
                // #1166 review MED-1) admission found the decision's view stale (a namespace epoch or profile moved,
                // DM_STALE_GENERATION, as the GET path above treats it): the cached answers for this bucket go, and the
                // caller may decide once more (nothing was read or sent)
                if e.code == auz::AUZ_STALE_GENERATION || e.code == dm::DM_STALE_GENERATION {
                    self.policy_cache
                        .evict(&r.ev.credential, &r.decided.bucket.bucket);
                    if let Some(flag) = r.before_accepted {
                        flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                return Err(exec_err(e));
            }
        };
        let Some((validator, left)) = wire else {
            let Some((reader, region, _, content_md5)) = direct_put else {
                return Err(code(err::ERR_INTERNAL));
            };
            // the owner's rule: a hex payload hash and a Content-MD5 are checked over the bytes read, before the permit
            let expected = match r.ev.payload {
                PayloadMode::SignedSha256(h) => Some(h),
                _ => None,
            };
            let (md5, sha256) = Self::pull_direct(
                reader.as_ref(),
                &region,
                declared,
                expected,
                content_md5,
                Sink::Put(&mut put),
            )
            .await?;
            // S1.16: boxed, so the relay future holds no reconcile inline (clippy large_futures)
            let committed = Box::pin(put.finish(
                peer,
                md5,
                ReceivedDigest::sha256(sha256),
                VALIDATED_FRAMING_LENGTH,
                self.exec.as_ref(),
            ))
            .await
            .map_err(exec_err)?;
            let mut rendered = self.render_put(&committed, &r.header.request_id);
            rendered
                .headers
                .push(("x-amz-rdma-reply", super::direct::reply(declared)));
            return Ok(Relayed::Response(rendered));
        };
        Self::send_continue(&r, body).await?;
        let timer = crate::spans::Timer::start();
        let pumped = self
            .pump(&r, body, validator, left, declared, Sink::Put(&mut put))
            .await;
        timer.end("lb.body", pumped.is_ok());
        let (md5, sha256, validated) = pumped?;
        let timer = crate::spans::Timer::start();
        // S1.16: boxed, so the relay future holds no reconcile inline (clippy large_futures)
        let committed =
            Box::pin(put.finish(peer, md5, sha256, validated, self.exec.as_ref())).await;
        timer.end("exec.finish", committed.is_ok());
        let committed = committed.map_err(exec_err)?;
        Ok(Relayed::Response(
            self.render_put(&committed, &r.header.request_id),
        ))
    }

    /// A PutObject's 200 from `committed`. S1.16 (G4 PR-1, a SEAM-07 point chosen in note r3 §3.2): a reconciled commit
    /// whose version is gone carries no ETag, and it renders with NO `ETag` header and no `x-amz-version-id`, never an
    /// empty `ETag: ""` (some SDKs compare the ETag with Content-MD5). The commit happened, so it is still a success.
    pub(super) fn render_put(
        &self,
        committed: &super::exec::Committed,
        request_id: &nv_stx_types::id::RequestId,
    ) -> S3Response {
        render_put_with(&self.adapter, committed, request_id)
    }

    /// RDMA R3 (development-only; the SEAM-07 §3.20 dev row): a cuObject PutObject's body, read out of the client's
    /// region through `reader`, exactly `declared` bytes from offset 0 in reads of at most [`INLINE_WINDOW`] bytes,
    /// each into `sink` (the precheck bounded `declared` by the region). Returns the bytes' MD5 and SHA-256. A hex
    /// `x-amz-content-sha256` (`expected`) that differs from them is `S3_CONTENT_SHA256_MISMATCH`, decided before the
    /// caller asks for a permit, so the object is never published; so is a Content-MD5 (`expected_md5`) that differs,
    /// `S3_CONTENT_MD5_MISMATCH` (`400 BadDigest`). A failed or short read fails the request; the
    /// provider's drop fence (SEAM-16 OD-EXT-39 (a)) covers a read dropped with the request.
    ///
    /// # Errors
    /// The read's failure, the payload-hash or Content-MD5 mismatch, or the sink's error.
    pub(super) async fn pull_direct(
        reader: &dyn nv_stx_transport::cuobject::DirectClientReader,
        region: &nv_stx_transport::cuobject::Descriptor,
        declared: u64,
        expected: Option<[u8; 32]>,
        expected_md5: Option<[u8; 16]>,
        mut sink: Sink<'_>,
    ) -> Result<([u8; 16], [u8; 32]), S3Error> {
        // the cuObject body is pulled window by window by this one task, so it hashes serially here, never through
        // the multi-buffer pool ([`super::md5x`]) the connection relay uses
        use md5::{Digest as _, Md5};
        let mut md5 = Md5::new();
        let mut sha = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
        let window = u64::try_from(INLINE_WINDOW).map_err(|_| code(err::ERR_INTERNAL))?;
        // RDMA R4 instrument (XO, 8 November 2026): the request's reads and the bytes they returned, against the body
        // length, so an on-card window can set the lb's own count beside the SF's vport_rdma counter
        let span = tracing::debug_span!(
            "lb.cuobject_pull",
            f.declared = declared,
            f.rdma_reads = tracing::field::Empty,
            f.rdma_bytes = tracing::field::Empty
        );
        let (mut reads, mut pulled) = (0u64, 0u64);
        let mut off = 0u64;
        while off < declared {
            let n = u32::try_from(declared.saturating_sub(off).min(window))
                .map_err(|_| code(err::ERR_INTERNAL))?;
            let bytes = reader.read(region, off, n).await.map_err(|e| {
                tracing::warn!(error = ?e, "a cuObject PUT's RDMA read failed; the PUT is refused");
                code(err::ERR_TRANSPORT_LOST)
            })?;
            reads = reads.saturating_add(1);
            pulled = pulled.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
            if u64::try_from(bytes.len()).ok() != Some(u64::from(n)) {
                return Err(code(err::ERR_TRANSPORT_LOST));
            }
            md5.update(&bytes);
            sha.update(&bytes);
            sink.take(&bytes).await?;
            off = off.saturating_add(u64::from(n));
        }
        span.record("f.rdma_reads", reads);
        span.record("f.rdma_bytes", pulled);
        if pulled == declared {
            tracing::debug!(parent: &span, f.declared = declared, f.rdma_reads = reads, f.rdma_bytes = pulled,
                "a cuObject PUT's body pulled");
        } else {
            tracing::warn!(parent: &span, f.declared = declared, f.rdma_reads = reads, f.rdma_bytes = pulled,
                "a cuObject PUT pulled a byte count other than its body length");
        }
        let md5: [u8; 16] = md5.finalize().into();
        let sha: [u8; 32] = sha
            .finish()
            .as_ref()
            .try_into()
            .map_err(|_| code(err::ERR_INTERNAL))?;
        if expected.is_some_and(|e| e != sha) {
            return Err(code(s3_codes::S3_CONTENT_SHA256_MISMATCH));
        }
        if expected_md5.is_some_and(|e| e != md5) {
            return Err(code(s3_codes::S3_CONTENT_MD5_MISMATCH));
        }
        Ok((md5, sha))
    }

    /// Answers `Expect: 100-continue` with the interim `100 Continue` (RFC 9110 §15.2.1) when the request sent it.
    /// Per SEAM-07 INV-S3-09 a client that waits for it (botocore: every SDK PUT and UploadPart) otherwise never sends
    /// the body and the request ends in a timeout. Call it only after authentication, authorization and storage's
    /// `Accepted` (SEAM-07 §3.2 step 7): every refusal before that is the final response with no 100, and a request whose
    /// body was not read to its end never keeps its connection (`Pipeline::answer`), so the unsent body is never read as
    /// the next head.
    ///
    /// # Errors
    /// `S3_BODY_PROGRESS_TIMEOUT` or `S3_INCOMPLETE_BODY` when the connection does not take the write.
    pub(super) async fn send_continue<R: AsyncWrite + Unpin>(
        r: &Relay<'_, '_>,
        body: &mut R,
    ) -> Result<(), S3Error> {
        if r.p.expect_continue() {
            tokio::time::timeout(BODY_PROGRESS, async {
                body.write_all(CONTINUE).await?;
                body.flush().await
            })
            .await
            .map_err(|_| code(s3_codes::S3_BODY_PROGRESS_TIMEOUT))?
            .map_err(|_| code(s3_codes::S3_INCOMPLETE_BODY))?;
        }
        Ok(())
    }

    /// Reads a body through `validator` (SigV4 payload hash, aws-chunked, its checksum trailer, MD5) into `sink`, one
    /// window at a time, and checks its decoded length is `declared`. `left`: the wire bytes of a `Content-Length`
    /// body, or `None` for an HTTP-chunked one ([`body_left`]), read until the validator reports its framed end.
    /// Returns the decoded body's MD5, SHA-256 and the permit's `validated` bits.
    ///
    /// # Errors
    /// The [`S3Error`] of a stalled, short or invalid body, or of the sink.
    pub(super) async fn pump<R: AsyncBufRead + Unpin>(
        &self,
        r: &Relay<'_, '_>,
        body: &mut R,
        mut validator: Box<dyn BodyValidator>,
        mut left: Option<u64>,
        declared: u64,
        mut sink: Sink<'_>,
    ) -> Result<([u8; 16], ReceivedDigest, u32), S3Error> {
        let body_at = Instant::now();
        let mut md5 = Md5Lane::spawn();
        let mut window = Vec::with_capacity(INLINE_WINDOW);
        let mut out = vec![0u8; INLINE_WINDOW];
        while left.map_or(!validator.is_done(), |l| l > 0) {
            // SEAM-07 INV-S3-07: a stalled body is bounded (review H1): each read waits at most the body progress
            // deadline, and the PUT's stream is then cancelled as it drops. D9-4e: a body that keeps progressing has no
            // total limit (SEAM-20 §3.13), so the request's head deadline no longer cuts it
            let chunk = tokio::time::timeout(BODY_PROGRESS, body.fill_buf())
                .await
                .map_err(|_| code(s3_codes::S3_BODY_PROGRESS_TIMEOUT))?
                .map_err(|_| code(s3_codes::S3_INCOMPLETE_BODY))?;
            if chunk.is_empty() {
                return Err(code(s3_codes::S3_INCOMPLETE_BODY));
            }
            let take = left.map_or(chunk.len(), |l| {
                usize::try_from(l).map_or(chunk.len(), |l| l.min(chunk.len()))
            });
            let wire = chunk.get(..take).unwrap_or_default();
            // the decoded bytes of `wire`, one validator call at a time (it may stop short of the input)
            let mut used = 0usize;
            while used < wire.len() {
                let room = INLINE_WINDOW.saturating_sub(window.len());
                let slots = out.get_mut(..room).unwrap_or_default();
                let fed = validator.feed(wire.get(used..).unwrap_or_default(), slots)?;
                let produced = slots.get(..fed.produced).unwrap_or_default();
                window.extend_from_slice(produced);
                used = used.saturating_add(fed.consumed);
                if window.len() >= INLINE_WINDOW {
                    sink.take(&window).await?;
                    md5.push(core::mem::replace(
                        &mut window,
                        Vec::with_capacity(INLINE_WINDOW),
                    ))
                    .await?;
                }
                if fed.consumed == 0 && fed.produced == 0 {
                    break;
                }
            }
            body.consume(used);
            left = left.map(|l| l.saturating_sub(u64::try_from(used).unwrap_or(u64::MAX)));
            if used == 0 {
                return Err(code(s3_codes::S3_INCOMPLETE_BODY));
            }
        }
        let fin = validator.finish()?;
        if fin.decoded_length != declared {
            return Err(code(s3_codes::S3_INCOMPLETE_BODY));
        }
        self.stage.meters.ingest.record(declared, body_at.elapsed());
        if !window.is_empty() {
            sink.take(&window).await?;
            md5.push(window).await?;
        }
        // SEAM-07 INV-S3-20: the permit states only what the validator checked
        let validated = match r.ev.payload {
            PayloadMode::Streaming {
                chunk_signed,
                trailer,
            } => {
                let mut v = VALIDATED_FRAMING_LENGTH;
                if chunk_signed {
                    v |= VALIDATED_STREAM_SIGNATURE;
                }
                if trailer {
                    v |= VALIDATED_TRAILER_CHECKSUMS;
                }
                v
            }
            _ => VALIDATED_FRAMING_LENGTH,
        };
        let md5 = md5.finish().await?;
        if let Sink::Put(put) = &mut sink {
            // the matched trailer checksum, for the permit (storage keeps a part's) and UploadPart's answer
            put.checksum = fin.checksum;
        }
        Ok((md5, fin.received_digest, validated))
    }
}

/// A PUT's or a part's body bound (#819): a `Content-Length` body is read to that length; an HTTP-chunked one
/// (botocore's aws-chunked trailer PUT: no Content-Length; SEAM-07 §3.6.1) is `None`, read until the validator reports
/// its framed end. CP-021 builds a validator for one only in a streaming payload mode, and the connection closes after
/// it (`Pipeline::answer`).
///
/// # Errors
/// `S3_MISSING_CONTENT_LENGTH` for any other framing.
pub(super) fn body_left(r: &Relay<'_, '_>) -> Result<Option<u64>, S3Error> {
    match r.p.framing() {
        Framing::Length(n) => Ok(Some(n)),
        Framing::Chunked if matches!(r.ev.payload, PayloadMode::Streaming { .. }) => Ok(None),
        _ => Err(code(s3_codes::S3_MISSING_CONTENT_LENGTH)),
    }
}

/// Where [`Pipeline::pump`] puts the decoded body.
pub(super) enum Sink<'a> {
    /// A PUT's or a part's stream to storage, one window per post.
    Put(&'a mut PutStream),
    /// A control body the lb reads itself, at most `max` bytes (over it: `S3_CONTROL_TOO_LARGE`).
    Buf(&'a mut Vec<u8>, usize),
}

/// The read a cuObject direct GET serves: the target, the resolved head and the bytes `[first, first + len)`.
struct DirectRead {
    target: px::ReadTarget,
    head: ResolvedHead,
    first: u64,
    len: u64,
}

/// WP RDMA R1 (development-only, [`super::direct`]): the GET's windows, checked as for any GET, go into the client's
/// region through the provider; only once every byte is written does the head reach the client, with
/// `Content-Length: 0` and `x-amz-rdma-reply`. Any failure renders an ordinary error (nothing is on the connection
/// yet), and the transport never changes after a partial RDMA (SEAM-07 §3.20).
#[allow(
    clippy::too_many_arguments,
    reason = "the dispatch's parts, the read, the client's region and writer, and the rendered head"
)]
async fn direct_get<W: AsyncWrite + Unpin>(
    exec: &ExecClient,
    eh: &MetaHeader,
    parts: DispatchParts,
    read: DirectRead,
    (writer, region): (
        std::sync::Arc<dyn nv_stx_transport::cuobject::DirectClientWriter>,
        nv_stx_transport::cuobject::Descriptor,
    ),
    rendered: S3Response,
    close: bool,
    body: &mut W,
) -> Result<Relayed, S3Error> {
    let mut sink = super::direct::DirectSink::new(writer, region);
    let mut out = GetOut::new(&mut sink, Vec::new());
    exec.get(
        eh,
        parts,
        read.target,
        read.head,
        read.first,
        read.len,
        &mut out,
    )
    .await
    .map_err(exec_err)?;
    drop(out);
    if sink.written() != read.len {
        return Err(code(err::ERR_INTERNAL));
    }
    direct_reply(rendered, sink.written(), close, body).await
}

/// A cuObject GET's reply once its `written` bytes are in the client's region (WP RDMA R1): the rendered head with
/// `Content-Length: 0` and `x-amz-rdma-reply`, and no body on the connection.
async fn direct_reply<W: AsyncWrite + Unpin>(
    mut rendered: S3Response,
    written: u64,
    close: bool,
    body: &mut W,
) -> Result<Relayed, S3Error> {
    for (name, value) in &mut rendered.headers {
        if name.eq_ignore_ascii_case("Content-Length") {
            *value = "0".to_owned();
        }
    }
    rendered
        .headers
        .push(("x-amz-rdma-reply", super::direct::reply(written)));
    let framed = super::render::frame(&rendered, true, close);
    // R4: the reply after the last RDMA write is the child span `lb.reply_head` (bed_spans)
    let timer = crate::spans::Timer::start();
    let replied = body.write_all(&framed).await.and(body.flush().await);
    timer.end("lb.reply_head", replied.is_ok());
    replied.map_err(|_| code(err::ERR_TRANSPORT_LOST))?;
    Ok(Relayed::Streamed {
        head: rendered,
        aborted: None,
        client_gone: false,
    })
}

impl Sink<'_> {
    async fn take(&mut self, window: &[u8]) -> Result<(), S3Error> {
        match self {
            Sink::Put(put) => put.post(window).await.map_err(exec_err),
            Sink::Buf(buf, max) => {
                if buf.len().saturating_add(window.len()) > *max {
                    return Err(code(s3_codes::S3_CONTROL_TOO_LARGE));
                }
                buf.extend_from_slice(window);
                Ok(())
            }
        }
    }
}

/// A GET of an empty object (a folder marker, an empty file of `aws s3 sync`), answered from the resolved plan alone,
/// as a HEAD is: there is no byte to read, so no capability and no transfer. `None` for a version with bytes.
/// - No Range: `200` with the stored ETag, type, time and version, and an empty body (`Content-Length: 0`).
/// - A Range: no byte exists for it to name, so it is unsatisfiable, `416` (`DM_RANGE_INVALID`), as on S3.
pub(super) fn empty_object(
    adapter: &nv_stx_cp_021_s3::adapter::Cp021Adapter,
    plan: &LbReadPlan,
    requested: Option<nv_stx_s3::op::RangeSpec>,
    request_id: &nv_stx_types::id::RequestId,
) -> Option<Result<S3Response, S3Error>> {
    if plan.logical_length != 0 {
        return None;
    }
    if requested.is_some() {
        return Some(Err(code(dm::DM_RANGE_INVALID)));
    }
    let version = plan.public_version.map(|v| v.to_string());
    let meta = pairs(plan.user_metadata.iter().map(|e| (&e.name, &e.value)));
    Some(Ok(adapter.render_success(
        SuccessOutcome::GetObject {
            etag: &plan.etag,
            content_type: &plan.content_type,
            last_modified_ms: plan.last_modified_ms.get(),
            version_id: version.as_deref().map(str::as_bytes),
            range: None,
            user_metadata: &meta,
            tag_count: tag_count(plan),
            body: Vec::new(),
        },
        request_id,
    )))
}

/// `LbReadPlan` field 16's tag count (S4.6), at most 10 by the plan's shape check: what `x-amz-tagging-count` renders.
fn tag_count(plan: &LbReadPlan) -> u32 {
    u32::try_from(plan.tags.len()).unwrap_or(u32::MAX)
}

/// The `x-amz-version-id` of a resolved read: the version's own ID, or (S4.6 slice 3a) `null` for a null version the
/// request named, as S3 answers `versionId=null`. A current null version read without a `versionId` names none.
fn version_header(plan: &LbReadPlan, selected: PublicVersionSelector) -> Option<String> {
    match plan.public_version {
        Some(v) => Some(v.to_string()),
        None if selected != PublicVersionSelector::Current => {
            Some(nv_stx_types::version::PublicVersionId::Null.to_string())
        }
        None => None,
    }
}

/// Stored `(name, value)` pairs as the borrowed slices [`SuccessOutcome`]'s `user_metadata` takes.
fn pairs<'a>(
    entries: impl Iterator<Item = (&'a Vec<u8>, &'a Vec<u8>)>,
) -> Vec<(&'a [u8], &'a [u8])> {
    entries.map(|(n, v)| (n.as_slice(), v.as_slice())).collect()
}

/// SEAM-07 §3.11: a GET's or HEAD's `If-Match` against the version it resolved. The read that follows is pinned to
/// that version's generation, so the answer is about the bytes served; a mismatch is `412 PreconditionFailed` before
/// any capability or transfer.
fn precondition(c: &Conditions, plan: &LbReadPlan) -> Result<(), S3Error> {
    match &c.if_match {
        Some(m) if !m.matches(&plan.etag) => Err(code(io::IO_PRECONDITION_FAILED)),
        _ => Ok(()),
    }
}

/// A PUT's decoded length: `x-amz-decoded-content-length` for aws-chunked, else `Content-Length`.
pub(super) fn declared_len(
    p: &ParsedRequest<'_>,
    ev: &VerifiedRequestEvidence,
) -> Result<u64, S3Error> {
    let parse = |v: &[u8]| {
        core::str::from_utf8(v)
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
    };
    match (ev.payload, p.framing()) {
        (PayloadMode::Streaming { .. }, _) => p
            .header(b"x-amz-decoded-content-length")
            .and_then(parse)
            .ok_or_else(|| code(s3_codes::S3_MISSING_CONTENT_LENGTH)),
        (_, Framing::Length(n)) => Ok(n),
        _ => Err(code(s3_codes::S3_MISSING_CONTENT_LENGTH)),
    }
}

/// The message of a streamed GET that stopped after its head (the connection is then aborted).
const STOPPED_AFTER_HEAD: &str = "a streamed GET stopped after its head; the connection is aborted";

/// Logs a streamed GET that stopped after its head. A client that ended its connection during the body
/// ([`CLIENT_GONE`]: DLIO drops its prefetched GETs at an epoch end) is not a server fault: INFO, counted in `counts`'
/// `client_aborts` so the status summary line still shows the number (XO, 12 November 2026). Any other stop (storage's
/// side lost, a client that stalled past the idle bound) stays a WARN. Returns whether it was a client abort.
fn log_stopped_after_head(counts: &crate::status_count::StatusCounts, e: &ExecFail) -> bool {
    let client_gone = e.code == err::ERR_TRANSPORT_LOST && e.rule == CLIENT_GONE;
    if client_gone {
        counts.note_client_abort();
        tracing::info!(
            err.code = e.code.name(),
            rule = e.rule,
            "{STOPPED_AFTER_HEAD}"
        );
    } else {
        tracing::warn!(
            err.code = e.code.name(),
            rule = e.rule,
            "{STOPPED_AFTER_HEAD}"
        );
    }
    client_gone
}

#[cfg(all(test, not(feature = "bed-file-identity")))]
mod stopped_after_head_tests {
    use super::*;
    use crate::log::capture::{logged, one_record};
    use crate::status_count::StatusCounts;

    fn level_of(counts: &StatusCounts, e: &ExecFail) -> serde_json::Value {
        let (_, lines) = logged(|| log_stopped_after_head(counts, e));
        one_record(&lines, STOPPED_AFTER_HEAD)["sev"].clone()
    }

    /// ALLOW: a client that ended its connection during the body is logged at INFO and counted as a client abort.
    /// DENY: storage's side lost (same code, another rule) and a client stalled past the idle bound stay WARN and are
    /// not counted.
    #[test]
    fn a_client_abort_is_info_and_counted_and_any_other_stop_stays_a_warn() {
        let counts = StatusCounts::new();
        let gone = ExecFail {
            code: err::ERR_TRANSPORT_LOST,
            rule: CLIENT_GONE,
            commit: None,
            retry_after_ms: None,
        };
        assert_eq!(level_of(&counts, &gone), "INFO");
        assert_eq!(counts.snapshot().client_aborts, 1);
        for other in [
            ExecFail {
                code: err::ERR_TRANSPORT_LOST,
                rule: "storage's session ended during the GET",
                commit: None,
                retry_after_ms: None,
            },
            ExecFail {
                code: err::ERR_DEADLINE_EXCEEDED,
                rule: "the client took no GET body bytes within the idle bound",
                commit: None,
                retry_after_ms: None,
            },
        ] {
            assert_eq!(level_of(&counts, &other), "WARN", "{}", other.rule);
        }
        assert_eq!(
            counts.snapshot().client_aborts,
            1,
            "only the client abort counts"
        );
    }
}

#[cfg(test)]
mod md5_lane_tests {
    use super::*;
    use md5::{Digest as _, Md5};

    /// One hasher over `bytes`, the relay's digest before the lane.
    fn one_shot(bytes: &[u8]) -> [u8; 16] {
        let mut h = Md5::new();
        h.update(bytes);
        h.finalize().into()
    }

    #[test]
    fn the_lane_digests_the_posted_windows_as_one_hasher_over_the_body() {
        // full windows, a short last window, more windows than the lane holds, and no window at all
        let body: Vec<u8> = (0..(INLINE_WINDOW * (super::super::md5x::BODY_DEPTH + 3) + 4321))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        for len in [0, 1, INLINE_WINDOW, body.len()] {
            let part = body.get(..len).unwrap_or_default();
            let got = crate::session::harness::rt().block_on(async {
                let mut lane = Md5Lane::spawn();
                for w in part.chunks(INLINE_WINDOW) {
                    lane.push(w.to_vec()).await.expect("push");
                }
                lane.finish().await.expect("finish")
            });
            assert_eq!(got, one_shot(part), "body of {len} bytes");
        }
        // RFC 1321 A.5: MD5("") (the empty body's ETag input)
        assert_eq!(
            one_shot(b"")
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
    }
}

#[cfg(test)]
mod e4b_route_tests {
    use super::plan_holder;
    use nv_stx_metadata::lb_adapter::wire;

    /// E4b: a GET or key DELETE on a multi-target pool runs on page 0's first candidate. ALLOW: the golden plan's
    /// candidate is the holder. DENY: a plan with no candidate (or no page) names no holder, so `route` answers 503 and
    /// never picks another node's session.
    #[test]
    fn e4b_the_holder_is_page_zeros_first_candidate_and_none_without_one() {
        let mut plan =
            wire::decode_lb_read_plan(&super::super::double::md_golden("lb-read-plan"), 4)
                .expect("the golden plan");
        let first = plan
            .pages
            .first()
            .and_then(|p| p.candidates.first())
            .map(|c| c.worker)
            .expect("the golden plan names a holder");
        assert_eq!(plan_holder(&plan), Some(first));
        if let Some(p) = plan.pages.first_mut() {
            p.candidates.clear();
        }
        assert_eq!(plan_holder(&plan), None, "no candidate: no holder");
        plan.pages.clear();
        assert_eq!(plan_holder(&plan), None, "no page: no holder");
    }
}
