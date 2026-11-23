//! Same-namespace CopyObject (S1.13, WP-D0-13 task 4; SEAM-07 §3.16): a read of the source and a write of the
//! destination, each authorized, minted, issued and relayed as its own operation, through the paths a GET and a PUT
//! take. No record is shared between the two (no reuse pin exists yet, SEAM-05 INV-IO-13): the destination is a fresh
//! version with its own generation, written by the storage PUT path and its publication gates (§3.16 "COPY passes the
//! destination PUT gates").
//!
//! 1. CP-021's `copy_object_args` checked the source's form before any lookup (the op gate).
//! 2. Both buckets resolve inside the request's own namespace (the SNI binding's): a source in another namespace is
//!    never named, so it is not found (SEAM-07 INV-S3-16, "No native cross-namespace copy").
//! 3. Two decisions: `s3:GetObject` on the source key, `s3:PutObject` on the destination key, each read, decided and
//!    accepted on its own (SEAM-14 §3.10; MVP §7 L528 "evaluated separately"), and two authorities. (S4.7) The source
//!    decision carries the folder ACL layer as a GetObject's does; its deny refuses the copy before anything moves.
//!    (S4.7 folder ACL slice B) The destination decision carries it as a PutObject's does (`FILE_ADD_FILE` on the
//!    parent for a new key, `FILE_WRITE_DATA` on the object for an overwrite), and its write is pinned to the
//!    selection decided on (SEAM-08 `PutTarget.expected_head`); on `IO_SELECTION_MOVED` the destination is decided
//!    and written once more, then refused 503.
//! 4. The source's current version is resolved (C2), its bytes read under an `ObjectRead` token for that generation.
//!    (S4.7 task 3, the M1 pin) A source decision that resolved `CREATOR OWNER` pins the generation it compared into
//!    that ResolveRead; on `MD_SELECTION_MOVED` the source is decided and resolved once more, then refused 503.
//! 5. The destination is written under an `ObjectStage` token and a fresh lb-minted generation, then committed with
//!    the permit over the bytes read (their MD5 and SHA-256).
//!
//! Encryption (S4.10d, nv-stx5's SEAM-05 ruling of 22 November 2026): a CopyObject into an encrypted bucket re-seals.
//! The source is read through the GET path (storage opens it under the source's key; the plaintext is in lb memory
//! only for the copy, bounded by [`COPY_LIMIT`]), and the destination is written through the same `begin_put` and
//! windows as a client PutObject, so storage's PUT seals it under the destination bucket's BEP and security domain
//! (`route_put` → `cp011::sealer_for`, from the bucket context storage re-derives from its own authority). The
//! source's records are never touched: no rewrap and no shared record. An encrypted source into an unencrypted
//! destination, any UploadPartCopy touching an encrypted bucket, and a compressed destination stay refused
//! ([`refuse_encrypted`]).
//!
//! Pilot limits: the bytes are gathered whole, so a source over [`COPY_LIMIT`] is refused (`501`); CopyObject's own
//! limit (5 GiB, OD-S3-20) is above it.

use md5::{Digest as _, Md5};
use nv_stx_auth::capability::CapKind;
use nv_stx_cp_021_s3::adapter::{CopySource, PartCopy};
use nv_stx_cp_021_s3::ingest::IngestHasher;
use nv_stx_errors::{dep, err, io, s3 as s3_codes};
use nv_stx_kernel::authority::capability::op as cap_op;
use nv_stx_kernel::authority::{
    AuthenticatedNamespaceAuthority, LocalService, OwnedBucket, RequestParts, mint_request_context,
};
use nv_stx_kernel::ids;
use nv_stx_locks::time::{MonotonicClock, QualifiedNow};
use nv_stx_metadata::lb_adapter::LbReadPlan;
use nv_stx_rpc::exec::client::ResolvedHead;
use nv_stx_rpc::proto::exec as px;
use nv_stx_s3::adapter::{
    ParsedRequest, S3Error, S3ProtocolAdapter as _, S3Response, SuccessOutcome,
};
use nv_stx_s3::op::{
    BodyPlan, Conditions, GetArgs, NormalizedOperation, OperationArgs, PartArgs, PutArgs,
    RangeSpec, S3OperationId, VerifiedRequestEvidence,
};
use nv_stx_s3::sigv4::EndpointBindingRef;
use nv_stx_types::context::{
    AccessClass, EncryptionSummary, ObjectTarget, OperationCode, RequestContext,
};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{
    InternalGenerationId, InternalGenerationKind, RequestKind, ScopedCapabilityKind,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::BucketScope;
use nv_stx_types::{Cbe as _, PublicVersionSelector};
use zeroize::Zeroizing;

use super::authn::GrantFacts;
use super::authz::{self, Decided};
use super::exec::{DispatchParts, ExecClient, GetOut, INLINE_WINDOW, PutMetadata};
use super::lineage::Caller;
use super::relay::{
    Relay, VALIDATED_FRAMING_LENGTH, domain, envelope_scope, evidence, exec_err, issue_object, pins,
};
use super::{Pipeline, Stage};

/// The largest source a pilot copy gathers whole (the GET's former whole-object bound; a GET now streams).
pub(crate) const COPY_LIMIT: u64 = 256 * 1024 * 1024;

/// q79 C7 (nv-stx's SEAM-05 ruling Q5, 13 November 2026): the largest UploadPartCopy, one manifest page of records (16
/// records of the storage engine's 4 MiB). A larger part copy stays an explicit `ERR_UNSUPPORTED` (`501`) before any
/// transfer, never a part staged as leaf pages, until a slice of its own carries copied parts over one page.
pub(crate) const PART_COPY_LIMIT: u64 = 16 * 4 * 1024 * 1024;

/// Whether an UploadPartCopy of `len` bytes is within the pilot's limits ([`COPY_LIMIT`], [`PART_COPY_LIMIT`]).
pub(crate) const fn part_copy_fits(len: u64) -> bool {
    len <= PART_COPY_LIMIT
}

// the part limit is the tighter one, so a part within it is within the gathering limit too
const _: () = assert!(PART_COPY_LIMIT <= COPY_LIMIT);
use crate::meta::MetaHeader;
use crate::serve::respond::Entropy;

/// One CopyObject past authentication.
pub(super) struct Copy<'a, 'p> {
    /// The parsed request (the destination is its bucket and key).
    pub(super) p: &'a ParsedRequest<'p>,
    /// The endpoint the request arrived on.
    pub(super) endpoint: &'a EndpointBindingRef,
    /// CP-021's evidence.
    pub(super) ev: &'a VerifiedRequestEvidence,
    /// The verified grant's binding.
    pub(super) grant: GrantFacts,
    /// The verified grant's restriction.
    pub(super) restriction: Option<&'a nv_stx_s3::sigv4::CredentialRestrictionView>,
    /// The request's META header.
    pub(super) header: &'a MetaHeader,
    /// The source CP-021 parsed at the op gate.
    pub(super) source: &'a CopySource,
    /// The request's qualified time, read once at the head (step 4). The response's `LastModified` is its upper
    /// bound: the clock is never read again after the commit, so a clock that loses sync mid-request cannot turn a
    /// committed copy into a 500 (P8 review M1).
    pub(super) now: QualifiedNow,
}

/// One side of a copy: its decision and the authority built from it.
struct Side {
    decided: Decided,
    authority: AuthenticatedNamespaceAuthority,
}

type Failed = (S3Error, Stage);

fn at(stage: Stage) -> impl Fn(S3Error) -> Failed {
    move |e| (e, stage)
}

fn internal(stage: Stage) -> Failed {
    (S3Error::code(err::ERR_INTERNAL), stage)
}

/// Which copy a [`refuse_encrypted`] check is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CopyOp {
    /// CopyObject: a whole-object PUT of the destination.
    Object,
    /// UploadPartCopy: an UploadPart of the destination upload.
    Part,
}

/// The profile pairs a copy does not serve, refused `ERR_UNSUPPORTED` (501 NotImplemented, `Stage::Relay`) after both
/// decisions and before the source is resolved, read or written (SEAM-05 INV-IO-09; SEAM-07 §3.16).
///
/// - ALLOWED (S4.10d, nv-stx5's SEAM-05 ruling Q1-Q3 of 22 November 2026): a CopyObject whose destination is
///   encrypted and whose source is encrypted or `none`. Its write is a plain PutObject that storage seals under the
///   destination bucket's BEP (module doc); a destination whose sealer is missing or refuses fails that PUT with an
///   explicit error and writes nothing (`route_put`, `cp011::sealer_for`). A copy between two raw buckets, and a copy
///   out of a compressed bucket (it reads decoded bytes and writes them as any PUT), are served as before.
/// - REFUSED: a CopyObject from an encrypted source into an unencrypted destination; an UploadPartCopy with either side
///   encrypted; any copy into a compressed bucket (S4.8 task 3).
fn refuse_encrypted(op: CopyOp, src: &Side, dst: &Side) -> Result<(), Failed> {
    let encrypted = |s: &Side| !matches!(s.decided.bucket.encryption.mode, EncryptionSummary::None);
    let refused = || Err((S3Error::code(err::ERR_UNSUPPORTED), Stage::Relay));
    // SEAM-05 INV-IO-09: the copy path does not compress its write; a compressed destination stays refused until the
    // slice that serves a compressed copy (S4.8 task 3)
    if !matches!(
        dst.decided.bucket.compression,
        nv_stx_types::profile::Selection::None
    ) {
        return refused();
    }
    match op {
        // SEAM-05 INV-IO-09: an UploadPartCopy touching an encrypted bucket stays refused until the multipart-into-
        // encrypted slice (storage refuses an UploadPart into an encrypted bucket, `cp011::sealer_for`)
        CopyOp::Part if encrypted(src) || encrypted(dst) => refused(),
        // SEAM-05 INV-IO-09: an encrypted source into an unencrypted destination stays refused (interim rule, nv-stx5's
        // ruling Q3): a sealed object's plaintext is never written raw until a later slice decides that case
        CopyOp::Object if encrypted(src) && !encrypted(dst) => refused(),
        _ => Ok(()),
    }
}

/// A copy response's `LastModified`: the upper bound of the head's qualified time, in Unix milliseconds. An instant
/// before the epoch (the head's SigV4 skew check refuses it first) renders as 0, never as an error after the commit.
fn last_modified_ms(now: &QualifiedNow) -> u64 {
    u64::try_from(now.upper().as_millis()).unwrap_or(0)
}

/// S1.16 (G4 PR-2, PR-1 review MED-1): a CopyObjectResult always carries its `<ETag>`, so a copy whose commit was
/// reconciled `committed` after its version was superseded or deleted (an empty ETag, note r3 §3.2) is answered
/// `ERR_OUTCOME_UNKNOWN`: never an empty `<ETag></ETag>`, and never a guessed one.
fn copy_etag(committed: &super::exec::Committed) -> Result<(), S3Error> {
    if !committed.etag.is_empty() {
        return Ok(());
    }
    tracing::warn!("a reconciled copy has no ETag to render; its outcome is reported unknown");
    // SEAM-20 INV-ERR-13: an unknown outcome names what reconciles it, the copy's CommitId
    let e = match <[u8; 16]>::try_from(committed.commit_id.as_slice()) {
        Ok(id) => nv_stx_errors::NvStxError::builder(err::ERR_OUTCOME_UNKNOWN)
            .reconcile(nv_stx_errors::ReconcileRef::Commit {
                commit_id: u128::from_be_bytes(id),
            })
            .build(),
        Err(_) => nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build(),
    };
    Err(S3Error::new(e))
}

impl<C: MonotonicClock> Pipeline<C> {
    /// One decision and its authority, for `op` on `bucket`/`key` in the request's namespace (mod.rs steps 6-7).
    async fn copy_side(
        &self,
        c: &Copy<'_, '_>,
        op: S3OperationId,
        bucket: &[u8],
        key: &[u8],
    ) -> Result<Side, Failed> {
        // S4.7 (SEAM-14 §3.10 L3; pilot HIGH): the source side is a read of the source key, so the folder ACL layer
        // (FILE_READ_DATA) applies to it as to a GetObject, with the source key's own chain and nearest descriptor
        // under the same fail-closed rules; a Windows deny refuses the whole copy before anything is read or written.
        // (S4.7 folder ACL slice B) The CopyObject destination (PutObject) is decided as a PutObject is: FILE_ADD_FILE on
        // its parent for a new key, FILE_WRITE_DATA on the object for an overwrite, and its write pinned to the
        // selection decided on. An UploadPartCopy's part write (UploadPart) is decided as a PutObject of its key (the
        // multipart ruling of the SEAM-14 owner; #2666 review L3), unpinned: a part publishes nothing
        let access = match op {
            S3OperationId::GetObject => Some(authz::WindowsAccess::Read),
            S3OperationId::PutObject | S3OperationId::UploadPart => Some(authz::WindowsAccess::Put),
            _ => None,
        };
        // S4.7 task 3: the source read reads the source key's current version (`copy_read`), so its owner is that one's;
        // the destination write replaces its key's current version, so its owner is that one's
        let (chain, too_long) = if access.is_some() {
            authz::folder_ask_of(key, Ok::<_, core::convert::Infallible>(None))
        } else {
            (authz::FolderAsk::default(), false)
        };
        let parts = authz::DecideParts {
            endpoint: c.endpoint,
            cluster: self.cluster,
            op,
            key: Some(key),
            evidence: c.ev,
            grant: c.grant,
            restriction: c.restriction,
            version_selected: false,
            bypass_requested: false,
            windows: access.map(|access| authz::WindowsInputs {
                ask: &chain,
                too_long,
                // a pre-epoch bound (never on a qualified clock) is 0, so no mapping is ever valid at it
                lower_ms: u64::try_from(c.now.lower().as_millis()).unwrap_or(0),
                upper_ms: u64::try_from(c.now.upper().as_millis()).unwrap_or(0),
                access,
            }),
        };
        // SEAM-14 INV-AUZ-21: each side is read, decided and accepted on its own, in the endpoint's namespace
        let decided =
            match authz::read_policy_state(&self.meta, c.header, c.ev, bucket, Some(key), &chain)
                .await
            {
                Ok(answer) => authz::decide(&parts, &answer),
                Err(code) => Err(code),
            }
            .map_err(|code| (S3Error::code(code), Stage::Authz))?;
        let authority = AuthenticatedNamespaceAuthority::from_s3(&decided.input, &decided.accepted)
            .map_err(|r| {
                let code = authz::authority_code(r);
                let stage = if code == dep::DEP_NOT_READY {
                    Stage::Authorized
                } else {
                    Stage::Authz
                };
                (S3Error::code(code), stage)
            })?;
        Ok(Side { decided, authority })
    }

    /// One CopyObject: both decisions, then the read and the write on one EXEC session (S6.23 M5a: the write on another
    /// node's session only when the membership takes new writes off the read session's node).
    ///
    /// # Errors
    /// The [`S3Error`] the client's response renders, with the stage it failed at.
    pub(super) async fn copy(&self, c: Copy<'_, '_>) -> Result<S3Response, Failed> {
        let (Some(dst_bucket), Some(dst_key)) = (c.p.bucket(), c.p.key()) else {
            tracing::error!("a CopyObject without a destination passed parse_head");
            return Err(internal(Stage::Authz));
        };
        // SEAM-07 INV-S3-16: source read and destination write are authorized separately, both decided before any
        // byte moves
        let src = self
            .copy_side(
                &c,
                S3OperationId::GetObject,
                &c.source.bucket,
                &c.source.key,
            )
            .await?;
        let dst = self
            .copy_side(&c, S3OperationId::PutObject, dst_bucket, dst_key)
            .await?;
        refuse_encrypted(CopyOp::Object, &src, &dst)?;
        // the source version, pinned from metadata alone (a miss is NoSuchKey with no EXEC session, as a HEAD's)
        let (src, plan) = self.pinned_source(&c, src).await?;
        refuse_encrypted(CopyOp::Object, &src, &dst)?;
        // the pilot gathers the source whole: one over the limit is 501 (CopyObject's own 5 GiB, OD-S3-20, is above it)
        if plan.logical_length > COPY_LIMIT {
            return Err((S3Error::code(err::ERR_UNSUPPORTED), Stage::Relay));
        }
        let Some(pool) = self.exec.as_ref() else {
            // SEAM-07 INV-S3-22: no EXEC client is the explicit not-ready 503, never a fake success
            return Err((S3Error::code(dep::DEP_NOT_READY), Stage::Authorized));
        };
        let exec = copy_session(pool, &plan).map_err(at(Stage::Relay))?;
        // S6.23 M5a (C2): the destination is a new write, so it is written only where a PutObject could be (the read
        // session's node, unless the membership takes new writes off it), else the same retryable 503
        let elsewhere = pool
            .pick_copy_writer(&exec)
            .map_err(|e| (exec_err(e), Stage::Relay))?;
        let writer: &ExecClient = elsewhere.as_deref().unwrap_or(&exec);
        let bytes = self
            .copy_read(&exec, &c, &src, &plan, (0, plan.logical_length))
            .await
            .map_err(at(Stage::Relay))?;
        // the COPY metadata directive (SEAM-07 §3.16, the only one served) gives the destination the source version's
        // Content-Type and user metadata, read from the same pinned plan as its bytes; S4.6: and, under the default COPY
        // tagging directive (the only one served), the source version's tag set
        // (S4.7 folder ACL slice B: built again for a second, re-decided write)
        let metadata =
            || PutMetadata::from_stored(&plan.content_type, &plan.user_metadata, &plan.tags);
        let committed = match self
            .copy_write(writer, &c, &dst, (dst_bucket, dst_key), &bytes, metadata())
            .await
        {
            // S4.7 folder ACL slice B (nv-stx's SEAM-05 ruling of 16 November 2026): storage's W6 transaction found the
            // destination's head moved off the selection its decision was made on (nothing published). The bytes are
            // held, so the destination is decided once more on a fresh read and written once more, pinned anew (a new
            // generation); a refusal there, or a second move (503 by its kind, never 412), is the answer
            Err(e)
                if dst.decided.evaluated_selection.is_some()
                    && e.error().code() == io::IO_SELECTION_MOVED =>
            {
                // SEAM-18 INV-TEL-10: the code only, never the key, principal or generation
                tracing::info!(
                    err.code = io::IO_SELECTION_MOVED.name(),
                    "a pinned copy destination found the head moved; decided and written once more"
                );
                let again =
                    Box::pin(self.copy_side(&c, S3OperationId::PutObject, dst_bucket, dst_key))
                        .await?;
                refuse_encrypted(CopyOp::Object, &src, &again)?;
                Box::pin(self.copy_write(
                    writer,
                    &c,
                    &again,
                    (dst_bucket, dst_key),
                    &bytes,
                    metadata(),
                ))
                .await
                .map_err(at(Stage::Relay))?
            }
            other => other.map_err(at(Stage::Relay))?,
        };
        // S1.16 (G4 PR-2, PR-1 review MED-1): a reconciled copy whose version is gone has no ETag to render
        copy_etag(&committed).map_err(at(Stage::Relay))?;
        // the head's qualified time (`Copy::now`); the stored time is storage's, at most this request's duration apart
        let now = last_modified_ms(&c.now);
        let version = (!committed.public_version_id.is_empty())
            .then_some(committed.public_version_id.as_slice());
        Ok(self.adapter.render_success(
            SuccessOutcome::CopyObject {
                etag: &committed.etag,
                last_modified_ms: now,
                version_id: version,
            },
            &c.header.request_id,
        ))
    }

    /// One UploadPartCopy (S4.6, pilot): both decisions (`s3:GetObject` on the source, the upload's `s3:PutObject` on
    /// the destination), then the source's range (or all of it) read and written as the part, on one EXEC session.
    ///
    /// # Errors
    /// The [`S3Error`] the client's response renders, with the stage it failed at.
    pub(super) async fn part_copy(
        &self,
        c: Copy<'_, '_>,
        pc: &PartCopy,
    ) -> Result<S3Response, Failed> {
        let (Some(dst_bucket), Some(dst_key)) = (c.p.bucket(), c.p.key()) else {
            tracing::error!("an UploadPartCopy without a destination passed parse_head");
            return Err(internal(Stage::Authz));
        };
        // SEAM-07 INV-S3-16: source read and part write are authorized separately, both decided before any byte moves
        let src = self
            .copy_side(
                &c,
                S3OperationId::GetObject,
                &c.source.bucket,
                &c.source.key,
            )
            .await?;
        let dst = self
            .copy_side(&c, S3OperationId::UploadPart, dst_bucket, dst_key)
            .await?;
        refuse_encrypted(CopyOp::Part, &src, &dst)?;
        let (src, plan) = self.pinned_source(&c, src).await?;
        refuse_encrypted(CopyOp::Part, &src, &dst)?;
        let total = plan.logical_length;
        // per SEAM-07 §3.11, the source condition is checked against the version pinned, before any transfer
        if pc.if_match.as_ref().is_some_and(|m| !m.matches(&plan.etag)) {
            return Err((S3Error::code(io::IO_PRECONDITION_FAILED), Stage::Relay));
        }
        // per SEAM-07 §3.11, the range resolves against the pinned version's length, refused before any transfer
        let (first, end) = match pc.range {
            None => (0, total),
            Some((first, last)) if last < total => (first, last.saturating_add(1)),
            // 400 InvalidArgument, as AWS answers (and MinIO, bar a first byte past the end), not a GET's 416
            Some(_) => {
                return Err((
                    S3Error::code(s3_codes::S3_COPY_SOURCE_RANGE_INVALID),
                    Stage::Relay,
                ));
            }
        };
        // the pilot gathers the part whole: one over the limit is 501 (S3's own part limit, 5 GiB, is above it); q79 C7:
        // a part copy over one page of records stays 501 (nv-stx's ruling Q5)
        if !part_copy_fits(end.saturating_sub(first)) {
            return Err((S3Error::code(err::ERR_UNSUPPORTED), Stage::Relay));
        }
        let Some(pool) = self.exec.as_ref() else {
            // SEAM-07 INV-S3-22: no EXEC client is the explicit not-ready 503, never a fake success
            return Err((S3Error::code(dep::DEP_NOT_READY), Stage::Authorized));
        };
        let exec = copy_session(pool, &plan).map_err(at(Stage::Relay))?;
        let bytes = self
            .copy_read(&exec, &c, &src, &plan, (first, end))
            .await
            .map_err(at(Stage::Relay))?;
        // E4b (E4b-1 review H2): the part is staged where the upload is (target 0 on a multi-target pool, as every other
        // multipart step), whichever node held the source; one target writes on the session it read on
        let upload = pool
            .pick_upload_writer()
            .transpose()
            .map_err(|e| (exec_err(e), Stage::Relay))?;
        let writer: &ExecClient = upload.as_deref().unwrap_or(&exec);
        let etag = self
            .copy_part_write(writer, &c, &dst, dst_bucket, dst_key, pc, &bytes)
            .await
            .map_err(at(Stage::Relay))?;
        // the head's qualified time (`Copy::now`), as CopyObject's
        let now = last_modified_ms(&c.now);
        Ok(self.adapter.render_success(
            SuccessOutcome::UploadPartCopy {
                etag: &etag,
                last_modified_ms: now,
            },
            &c.header.request_id,
        ))
    }

    /// The request context of one side: from that side's authority alone, for its bucket and key (SEAM-02 INV-DM-09),
    /// under the request id and deadline of `header`, the side's own envelope header.
    fn copy_context(
        header: &MetaHeader,
        side: &Side,
        exec: &ExecClient,
        key: &ObjectKey,
        operation: OperationCode,
    ) -> Result<std::sync::Arc<RequestContext>, S3Error> {
        let read = operation == cap_op::GET_OBJECT;
        let peer = exec.peer();
        let scope = *side.authority.scope();
        let bucket = side.decided.bucket.clone();
        mint_request_context(
            &side.authority,
            &LocalService {
                issuer: peer.own_admission.service,
                admission: peer.own_admission,
            },
            RequestParts {
                request_id: header.request_id,
                target_scope: scope,
                // SEAM-14 INV-AUZ-31: the context's operation is the side's (GET, PUT or UploadPart)
                operation,
                access: if read {
                    AccessClass::Read
                } else {
                    AccessClass::Write
                },
                bucket: Some(OwnedBucket {
                    scope: BucketScope {
                        ns: scope,
                        bucket: bucket.bucket,
                    },
                    context: bucket,
                }),
                object: Some(ObjectTarget::Unresolved {
                    key: key.clone(),
                    selector: PublicVersionSelector::Current,
                }),
                authorized_range: None,
                writer: None,
                placement: None,
                deadline: header.deadline,
            },
        )
        .map_err(domain)
    }

    /// The dispatch parts of one side, its operation and its capability.
    #[allow(
        clippy::too_many_arguments,
        reason = "one issuance's inputs, each from its own source"
    )]
    fn copy_parts(
        c: &Copy<'_, '_>,
        side: &Side,
        exec: &ExecClient,
        ctx: &RequestContext,
        op: &NormalizedOperation,
        kind: CapKind,
        generation: (Option<InternalGenerationId>, Option<InternalGenerationId>),
        range: ByteRange,
    ) -> Result<DispatchParts, S3Error> {
        let peer = exec.peer();
        let encoded =
            nv_stx_s3::wire::encode_operation(op).map_err(|_| S3Error::code(err::ERR_INTERNAL))?;
        let capability_id = ids::mint::<ids::Lb, ScopedCapabilityKind>(&mut Entropy::new())
            .map_err(|_| S3Error::code(err::ERR_INTERNAL))?;
        // this side's authority was built by `from_s3` from its own accepted decision (`copy_side`)
        let token = issue_object(
            ctx,
            &side.decided,
            &side.authority,
            peer,
            capability_id,
            generation,
            range,
            kind,
        )?;
        Ok(DispatchParts {
            op: encoded,
            context: ctx.to_claim().to_cbe_vec(),
            capability: Zeroizing::new(token.into_token()),
            capability_id: *capability_id.as_bytes(),
            evidence: evidence(c.p, c.ev),
            pins: pins(&side.decided, c.header.config_generation.get()),
            // SEAM-14 INV-AUZ-68: this side's accepted guard set, exactly as accepted
            policy_guards: side.decided.accepted.guard_bytes().to_vec(),
            digest_alg: nv_stx_rpc::exec::DIGEST_SHA256,
        })
    }

    /// (S4.7 task 3, the M1 pin) [`Self::copy_source_plan`] under `src`'s decision; when that decision resolved
    /// `CREATOR OWNER` on the source's current version and CP-019 found the head moved since (`MD_SELECTION_MOVED`,
    /// nothing served), the source side is read, decided and resolved once more (never an unpinned read), and a second
    /// move is the answer (SlowDown 503 by its kind). Returns the side the plan was resolved under.
    async fn pinned_source(
        &self,
        c: &Copy<'_, '_>,
        src: Side,
    ) -> Result<(Side, LbReadPlan), Failed> {
        match self.copy_source_plan(c, &src).await {
            Err(e)
                if src.decided.evaluated_selection.is_some()
                    && e.error().code() == nv_stx_errors::md::MD_SELECTION_MOVED =>
            {
                // SEAM-18 INV-TEL-10: the code only, never the key, principal or generation
                tracing::info!(
                    err.code = nv_stx_errors::md::MD_SELECTION_MOVED.name(),
                    "a pinned copy source found the version moved; decided and resolved once more"
                );
                let again = Box::pin(self.copy_side(
                    c,
                    S3OperationId::GetObject,
                    &c.source.bucket,
                    &c.source.key,
                ))
                .await?;
                let plan = Box::pin(self.copy_source_plan(c, &again))
                    .await
                    .map_err(at(Stage::Relay))?;
                Ok((again, plan))
            }
            other => other.map(|p| (src, p)).map_err(at(Stage::Relay)),
        }
    }

    /// The source's current version (C2), refused unless it is a released object version (the caller bounds what it
    /// reads of it by [`COPY_LIMIT`]).
    async fn copy_source_plan(&self, c: &Copy<'_, '_>, src: &Side) -> Result<LbReadPlan, S3Error> {
        let scope = *src.authority.scope();
        let eh = MetaHeader {
            scope: envelope_scope(&scope, &src.decided.view),
            ..c.header.clone()
        };
        let r = Relay {
            p: c.p,
            ev: c.ev,
            decided: &src.decided,
            authority: &src.authority,
            header: c.header,
            key: None,
            // the relay writes no response head for a copy
            close: false,
            before_accepted: None,
            resolved: None,
            // S3.5 slice 3b-i: the copy's caller, whose rights a derived source's sources are decided on
            caller: Some(Caller::new(c.endpoint, c.grant, c.restriction, &c.now)),
        };
        // Per SEAM-05 INV-IO-29 (§3.16 "a quarantined/pending source cannot be a COPY source"), a released object version,
        // else NoSuchKey or 403, before a read capability exists
        let plan = self.resolve_current(&r, &eh, scope, &c.source.key).await?;
        // S3.5 slice 3b-i (SEAM-16 INV-EXT-27): a derived source is guarded before any read, the zero-length source (no
        // read at all) included; CopyObject and UploadPartCopy both take this path
        self.guard_lineage(&r, &plan).await?;
        Ok(plan)
    }

    /// The bytes `[first, end)` of the source's pinned version, gathered whole (SEAM-05 INV-IO-28: one pinned
    /// generation); the caller checked the range lies within the version and within [`COPY_LIMIT`].
    async fn copy_read(
        &self,
        exec: &ExecClient,
        c: &Copy<'_, '_>,
        src: &Side,
        plan: &LbReadPlan,
        (first, end): (u64, u64),
    ) -> Result<Vec<u8>, S3Error> {
        let key = ObjectKey::from_wire_bytes(&c.source.key)
            .map_err(|_| S3Error::code(err::ERR_INTERNAL))?;
        let total = plan.logical_length;
        if end > total || first > end {
            return Err(S3Error::code(err::ERR_INTERNAL));
        }
        let len = end.saturating_sub(first);
        if len == 0 {
            return Ok(Vec::new());
        }
        // the whole version is read with no range, as a GET of it; a part's range as a GET with that range
        let spec = (len != total).then(|| RangeSpec::FromTo(first, end.saturating_sub(1)));
        // Per SEAM-08 §3.9, ReserveCredits and Dispatch are idempotent on (request_id, route_attempt), so the source read
        // is a delegated request of its own: a request id the lb mints for it, never the client's, which the
        // destination write carries (the bed showed the write's reservation declined when both shared it). The
        // trace stays the client request's
        let read_id = ids::mint::<ids::Lb, RequestKind>(&mut Entropy::new())
            .map_err(|_| S3Error::code(err::ERR_INTERNAL))?;
        tracing::debug!(
            req = %c.header.request_id.to_text(),
            read = %read_id.to_text(),
            "copy: the source read's request"
        );
        let scope = *src.authority.scope();
        let eh = MetaHeader {
            request_id: read_id,
            scope: envelope_scope(&scope, &src.decided.view),
            ..c.header.clone()
        };
        let ctx = Self::copy_context(&eh, src, exec, &key, cap_op::GET_OBJECT)?;
        let bucket = String::from_utf8(c.source.bucket.clone())
            .map_err(|_| S3Error::code(err::ERR_INTERNAL))?;
        let op = NormalizedOperation {
            op: S3OperationId::GetObject,
            request_id: read_id,
            evidence: c.ev.clone(),
            bucket,
            key,
            version: PublicVersionSelector::Current,
            args: OperationArgs::GetObject(GetArgs { range: spec }),
            body: BodyPlan::None,
            required_capabilities: Vec::new(),
            conditions: Conditions::default(),
        };
        // the capability and the target name exactly the bytes read (storage verifies the target inside the token)
        let range = ByteRange::new(first, end).ok_or_else(|| S3Error::code(err::ERR_INTERNAL))?;
        let parts = Self::copy_parts(
            c,
            src,
            exec,
            &ctx,
            &op,
            CapKind::ObjectRead,
            (None, Some(plan.generation)),
            range,
        )?;
        let target = px::ReadTarget {
            bucket: src.decided.bucket.bucket.as_bytes().to_vec(),
            key: c.source.key.clone(),
            generation: plan.generation.as_bytes().to_vec(),
            range: Some(px::ByteRange {
                start: first,
                end_exclusive: end,
            }),
            ..px::ReadTarget::default()
        };
        // B3: storage's HeadConfirm carries the stored ETag, the same bytes ResolveRead answered
        let head = ResolvedHead {
            internal_generation: plan.generation.as_bytes().to_vec(),
            length: total,
            etag: plan.etag.clone(),
        };
        // the source's bytes are buffered (no response head): they become the destination's body, never the client's
        let mut bytes = Vec::new();
        let mut out = GetOut::new(&mut bytes, Vec::new());
        exec.get(&eh, parts, target, head, first, len, &mut out)
            .await
            .map_err(exec_err)?;
        if u64::try_from(bytes.len()).ok() != Some(len) {
            tracing::error!("a copy source read returned another length than its pinned version's");
            return Err(S3Error::code(io::IO_INTEGRITY_FAILURE));
        }
        Ok(bytes)
    }

    /// The destination, written through the storage PUT path with a fresh generation and committed with the permit
    /// over exactly `bytes`.
    async fn copy_write(
        &self,
        exec: &ExecClient,
        c: &Copy<'_, '_>,
        dst: &Side,
        (bucket_name, key_bytes): (&[u8], &[u8]),
        bytes: &[u8],
        metadata: PutMetadata,
    ) -> Result<super::exec::Committed, S3Error> {
        let peer = exec.peer();
        let key =
            ObjectKey::from_wire_bytes(key_bytes).map_err(|_| S3Error::code(err::ERR_INTERNAL))?;
        let scope = *dst.authority.scope();
        let eh = MetaHeader {
            scope: envelope_scope(&scope, &dst.decided.view),
            ..c.header.clone()
        };
        let len = u64::try_from(bytes.len()).map_err(|_| S3Error::code(err::ERR_INTERNAL))?;
        let ctx = Self::copy_context(&eh, dst, exec, &key, cap_op::PUT_OBJECT)?;
        let bucket = String::from_utf8(bucket_name.to_vec())
            .map_err(|_| S3Error::code(err::ERR_INTERNAL))?;
        let op = NormalizedOperation {
            op: S3OperationId::PutObject,
            request_id: c.header.request_id,
            evidence: c.ev.clone(),
            bucket,
            key,
            version: PublicVersionSelector::Current,
            args: OperationArgs::PutObject(PutArgs {
                content_length: len,
                content_md5: None,
                content_type: None,
                user_metadata: Vec::new(),
            }),
            body: BodyPlan::Relay {
                declared_length: len,
            },
            required_capabilities: Vec::new(),
            conditions: Conditions::default(),
        };
        // SEAM-08 INV-RPC-37: the lb kernel mints the destination's generation with its token, never reused from the
        // source (SEAM-05 INV-IO-03)
        let generation = ids::mint::<ids::Lb, InternalGenerationKind>(&mut Entropy::new())
            .map_err(|_| S3Error::code(err::ERR_INTERNAL))?;
        let range = ByteRange::new(0, len).ok_or_else(|| S3Error::code(err::ERR_INTERNAL))?;
        let parts = Self::copy_parts(
            c,
            dst,
            exec,
            &ctx,
            &op,
            CapKind::ObjectStage,
            (Some(generation), None),
            range,
        )?;
        // S4.7 folder ACL slice B: the destination decided under a folder is written pinned to its selection
        let mut put = exec
            .begin_put(
                &eh,
                parts,
                dst.decided.bucket.bucket.as_bytes().to_vec(),
                key_bytes.to_vec(),
                len,
                *generation.as_bytes(),
                metadata,
                dst.decided.evaluated_selection,
            )
            .await
            .map_err(exec_err)?;
        let mut md5 = Md5::new();
        let mut sha = IngestHasher::new(false);
        for window in bytes.chunks(INLINE_WINDOW) {
            md5.update(window);
            sha.absorb(window);
            put.post(window).await.map_err(exec_err)?;
        }
        let (digest, hashed) = sha.finish();
        let Some(sha256) = digest.sha256() else {
            return Err(S3Error::code(err::ERR_INTERNAL));
        };
        if hashed != len {
            return Err(S3Error::code(err::ERR_INTERNAL));
        }
        let md5: [u8; 16] = <[u8; 16]>::try_from(md5.finalize().as_slice())
            .map_err(|_| S3Error::code(err::ERR_INTERNAL))?;
        // SEAM-05 INV-IO-19: the permit carries the length and digest of exactly the bytes posted; storage matches its own
        // S1.16: an uncertain ending after the permit is reconciled through the pool, as a PutObject's (boxed: no
        // reconcile held inline in the copy's future)
        Box::pin(put.finish(
            peer,
            md5,
            nv_stx_s3::adapter::ReceivedDigest::sha256(sha256),
            VALIDATED_FRAMING_LENGTH,
            self.exec.as_ref(),
        ))
        .await
        .map_err(exec_err)
    }

    /// An UploadPartCopy's part, written through the UploadPart path (a `PartTarget` streamed as a PUT is, with a
    /// fresh generation) and staged with the permit over exactly `bytes`; the staged part's ETag.
    #[allow(
        clippy::too_many_arguments,
        reason = "one part write's inputs, each from its own source"
    )]
    async fn copy_part_write(
        &self,
        exec: &ExecClient,
        c: &Copy<'_, '_>,
        dst: &Side,
        bucket_name: &[u8],
        key_bytes: &[u8],
        pc: &PartCopy,
        bytes: &[u8],
    ) -> Result<Vec<u8>, S3Error> {
        let peer = exec.peer();
        let key =
            ObjectKey::from_wire_bytes(key_bytes).map_err(|_| S3Error::code(err::ERR_INTERNAL))?;
        let scope = *dst.authority.scope();
        let eh = MetaHeader {
            scope: envelope_scope(&scope, &dst.decided.view),
            ..c.header.clone()
        };
        let len = u64::try_from(bytes.len()).map_err(|_| S3Error::code(err::ERR_INTERNAL))?;
        let ctx = Self::copy_context(&eh, dst, exec, &key, cap_op::UPLOAD_PART)?;
        let bucket = String::from_utf8(bucket_name.to_vec())
            .map_err(|_| S3Error::code(err::ERR_INTERNAL))?;
        let op = NormalizedOperation {
            op: S3OperationId::UploadPart,
            request_id: c.header.request_id,
            evidence: c.ev.clone(),
            bucket,
            key,
            version: PublicVersionSelector::Current,
            args: OperationArgs::UploadPart(PartArgs {
                part_number: pc.part_number,
                content_length: len,
                content_md5: None,
            }),
            body: BodyPlan::Relay {
                declared_length: len,
            },
            required_capabilities: Vec::new(),
            conditions: Conditions::default(),
        };
        // SEAM-14 INV-AUZ-64: a fresh generation for the step, as every UploadPart's
        let generation = ids::mint::<ids::Lb, InternalGenerationKind>(&mut Entropy::new())
            .map_err(|_| S3Error::code(err::ERR_INTERNAL))?;
        let range = ByteRange::new(0, len).ok_or_else(|| S3Error::code(err::ERR_INTERNAL))?;
        let parts = Self::copy_parts(
            c,
            dst,
            exec,
            &ctx,
            &op,
            CapKind::ObjectStage,
            (Some(generation), None),
            range,
        )?;
        let target = px::PartTarget {
            bucket: dst.decided.bucket.bucket.as_bytes().to_vec(),
            key: key_bytes.to_vec(),
            upload_id: pc.upload.as_bytes().to_vec(),
            part_number: u32::from(pc.part_number),
            declared_len: Some(len),
            generation: generation.as_bytes().to_vec(),
            // a copied part carries no trailer checksum; storage refuses one other than the upload's
            checksum_alg: px::CHECKSUM_ALG_NONE,
            // S5.12 step 2b: CP-021 refuses a lock token on UploadPartCopy (owed), so none rides here
            lock_token: Vec::new(),
        };
        let mut put = exec
            .begin_part(&eh, parts, target)
            .await
            .map_err(exec_err)?;
        let mut md5 = Md5::new();
        let mut sha = IngestHasher::new(false);
        for window in bytes.chunks(INLINE_WINDOW) {
            md5.update(window);
            sha.absorb(window);
            put.post(window).await.map_err(exec_err)?;
        }
        let (digest, hashed) = sha.finish();
        let Some(sha256) = digest.sha256() else {
            return Err(S3Error::code(err::ERR_INTERNAL));
        };
        if hashed != len {
            return Err(S3Error::code(err::ERR_INTERNAL));
        }
        let md5: [u8; 16] = <[u8; 16]>::try_from(md5.finalize().as_slice())
            .map_err(|_| S3Error::code(err::ERR_INTERNAL))?;
        // SEAM-05 INV-IO-19: the permit carries the length and digest of exactly the bytes posted
        put.finish_part(
            peer,
            md5,
            nv_stx_s3::adapter::ReceivedDigest::sha256(sha256),
            VALIDATED_FRAMING_LENGTH,
        )
        .await
        .map_err(exec_err)
    }
}

/// E4b: a COPY's read session. One storage target: the least-loaded. Several: the source plan's holder (it reads the
/// source's bytes, and any node may write a CopyObject's destination: single copy), 503 (retryable) when no session of
/// the pool is it.
fn copy_session<'a>(
    pool: &'a super::exec::ExecPool,
    plan: &nv_stx_metadata::lb_adapter::LbReadPlan,
) -> Result<super::exec::Picked<'a, super::exec::ExecClient>, S3Error> {
    // a source with no candidate (inline, empty, or a multi-page manifest's page-0 hints) is read on any session (the
    // read plan's candidates are hints, never authority; E4b-1 review H1); a named holder no session of the pool is, 503
    if pool.targets() <= 1 {
        return Ok(pool.pick());
    }
    pool.pick_holder(super::relay::plan_holder(plan))
        .ok_or_else(|| S3Error::code(dep::DEP_NOT_READY))
}

/// P8 review M1 (nv-stx2): a copy's `LastModified` is the head's qualified time, never a second clock read after the
/// commit. The pipeline harness's copies stop before EXEC (no storage writes there), so the rule is held here on the
/// time source itself.
#[cfg(test)]
mod m1_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

    use nv_stx_locks::time::{QualifiedNow, TimeEvidenceId, UnixMillis};
    use nv_stx_types::generation::TimePolicyGeneration;
    use nv_stx_types::id::NodeId;

    use super::last_modified_ms;

    fn at(lower: i64, upper: i64) -> QualifiedNow {
        QualifiedNow::new(
            UnixMillis::from_millis(lower),
            UnixMillis::from_millis(upper),
            TimePolicyGeneration::new(1).unwrap(),
            TimeEvidenceId::new(1).unwrap(),
            NodeId::from_bytes([0x3B; 16]).unwrap(),
        )
        .unwrap()
    }

    /// ALLOW: the head's interval gives the response's `LastModified`, its upper bound, with no error path left after
    /// the commit (an instant before the epoch, which the head's skew check refuses first, renders as 0).
    #[test]
    fn m1_last_modified_is_the_heads_upper_bound() {
        assert_eq!(
            last_modified_ms(&at(1_800_000_000_000, 1_800_000_000_041)),
            1_800_000_000_041
        );
        assert_eq!(last_modified_ms(&at(-5, -1)), 0);
    }

    /// DENY: no copy path reads the pipeline's clock again: a clock that loses sync between the head and the commit
    /// can no longer turn a committed CopyObject or UploadPartCopy into a 500. The oracle is this file's own text.
    #[test]
    fn m1_no_copy_path_rereads_the_clock() {
        let src = include_str!("copy.rs");
        let (code, _tests) = src
            .split_once("#[cfg(test)]\nmod m1_tests")
            .expect("harness: this module follows the code");
        for needle in [
            "self.clock",
            "HeadClock::now",
            "BedClock::now",
            "SyncedClock",
        ] {
            assert!(
                !code.contains(needle),
                "copy.rs reads the clock: `{needle}`"
            );
        }
        assert_eq!(
            code.matches("last_modified_ms(&c.now)").count(),
            2,
            "CopyObject and UploadPartCopy both render the head's time"
        );
    }

    /// CT-S3-33 (unit part), S1.16 G4 PR-2 (PR-1 review MED-1). DENY: a reconciled copy with an empty ETag is
    /// `ERR_OUTCOME_UNKNOWN` (500 InternalError), never a CopyObjectResult with an empty `<ETag>`. ALLOW: a copy with its
    /// ETag renders as before.
    #[test]
    fn ct_s3_33_a_reconciled_copy_with_no_etag_is_outcome_unknown() {
        use super::super::exec::Committed;
        let gone = Committed {
            etag: Vec::new(),
            public_version_id: Vec::new(),
            commit_id: vec![0xC7; 16],
        };
        let e = super::copy_etag(&gone).expect_err("DENY: no empty <ETag>");
        assert_eq!(e.error().code(), nv_stx_errors::err::ERR_OUTCOME_UNKNOWN);
        assert_eq!(
            e.error().reconcile(),
            Some(&nv_stx_errors::ReconcileRef::Commit {
                commit_id: u128::from_be_bytes([0xC7; 16])
            })
        );
        let s3 =
            nv_stx_errors::map::s3::to_s3(e.error(), nv_stx_errors::map::s3::S3Resource::Object);
        assert_eq!(s3.http, 500);
        let kept = Committed {
            etag: b"\"e\"".to_vec(),
            public_version_id: Vec::new(),
            commit_id: vec![0xC7; 16],
        };
        assert!(super::copy_etag(&kept).is_ok());
    }
}

#[cfg(test)]
mod q79_c7_part_copy {
    use super::{PART_COPY_LIMIT, part_copy_fits};

    /// q79 C7 DENY (nv-stx's ruling Q5): an UploadPartCopy over one page of records (16 x 4 MiB) is refused before any
    /// transfer, now that UploadPart itself takes parts over 16 records; one page exactly still copies.
    #[test]
    fn a_part_copy_over_one_page_of_records_stays_refused() {
        assert_eq!(PART_COPY_LIMIT, 64 << 20);
        assert!(part_copy_fits(64 << 20));
        assert!(part_copy_fits(1));
        assert!(!part_copy_fits((64 << 20) + 1));
        assert!(!part_copy_fits(256 << 20));
    }
}
