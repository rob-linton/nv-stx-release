//! CreateBucket past authentication (bucket ops PR2b, XO ruling of 6 November 2026): `aws s3api create-bucket`.
//!
//! 1. The namespace decision ([`super::authz::decide_namespace`], one `ReadPolicyState` naming no bucket), then
//!    `s3:CreateBucket` on the `Namespace` target, accepted by the kernel
//!    ([`super::authz::NamespaceDecided::accept_create`]): only the namespace owner is allowed (SEAM-14 OD-AUZ-30).
//! 2. The body (at most 1,024 bytes, already bounded by CP-021's `create_bucket_args`) through CP-021's body validator,
//!    so a signed payload hash is checked, then `create_bucket_config` (a location constraint other than the endpoint's
//!    region is refused).
//! 3. The kernel mints the context (operation `CreateBucket`, access `Admin`, no bucket, no object) and issues one
//!    kind 13 `BucketAdmin` token for the session's storage worker, naming the bucket exactly as signed.
//! 4. One unary EXEC `Dispatch` with the `Bucket` target (SEAM-08 0.15); storage re-verifies, mints the `BucketId` and
//!    commits the bucket in one CP-019 transaction. A taken name is storage's `MD_BUCKET_OWNED` (409
//!    BucketAlreadyOwnedByYou) or `MD_BUCKET_EXISTS` (409 BucketAlreadyExists).
//! 5. CP-021 renders `200` with `Location: /{bucket}`.

use nv_stx_cp_021_s3::bucket::{
    DefaultRetention, ObjectLockConfiguration, RetentionMode, RetentionPeriod,
};
use nv_stx_errors::{err, s3 as s3_codes};
use nv_stx_kernel::authority::capability::op as cap_op;
use nv_stx_kernel::authority::{
    AcceptedDecision, AuthenticatedNamespaceAuthority, LocalService, OwnedBucket, RequestParts,
    mint_request_context,
};
use nv_stx_locks::time::MonotonicClock;
use nv_stx_rpc::exec::{
    BUCKET_OPERATION_CREATE, BUCKET_OPERATION_CREATE_GRANT, BUCKET_OPERATION_DELETE,
    BUCKET_OPERATION_DELETE_POLICY, BUCKET_OPERATION_GET_LIMITS, BUCKET_OPERATION_GET_LOCK_CONFIG,
    BUCKET_OPERATION_PUT_LIMITS, BUCKET_OPERATION_PUT_LOCK_CONFIG, BUCKET_OPERATION_PUT_POLICY,
    BUCKET_OPERATION_PUT_VERSIONING, BUCKET_OPERATION_REVOKE_GRANT,
};
use nv_stx_rpc::proto::exec as px;
use nv_stx_s3::adapter::{
    Framing, ParsedRequest, S3Error, S3ProtocolAdapter as _, S3Response, SuccessOutcome,
};
use nv_stx_s3::op::VerifiedRequestEvidence;
use nv_stx_s3::sigv4::SigningRegion;
use nv_stx_types::Cbe as _;
use nv_stx_types::context::AccessClass;
use nv_stx_types::scope::BucketScope;
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _};
use zeroize::Zeroizing;

use super::Pipeline;
use super::authz::{self, Decided, NamespaceDecided};
use super::exec::{DispatchParts, ExecClient};
use super::relay::{
    BODY_PROGRESS, domain, envelope_scope, evidence, exec_err, issue_bucket, pins as decided_pins,
};
use crate::meta::MetaHeader;

/// What one CreateBucket carries past its namespace decision.
pub(super) struct Create<'r, 'p> {
    /// The parsed request.
    pub(super) p: &'r ParsedRequest<'p>,
    /// The verified request.
    pub(super) ev: &'r VerifiedRequestEvidence,
    /// The namespace decision (action `s3:CreateBucket`).
    pub(super) decided: &'r NamespaceDecided,
    /// The kernel's acceptance of the namespace-target decision ([`NamespaceDecided::accept_create`]).
    pub(super) accepted: &'r AcceptedDecision,
    /// The request's META header (its scope is replaced by the decision's).
    pub(super) header: &'r MetaHeader,
    /// The endpoint's signing region (the only location constraint accepted).
    pub(super) region: &'r SigningRegion,
}

fn internal(what: &str) -> S3Error {
    tracing::error!(what, "a CreateBucket cannot be formed");
    S3Error::code(err::ERR_INTERNAL)
}

/// S4.6 Object Lock slice 2 (SEAM-08 co-owner ruling, lane nv-stx-8c, 10 November 2026): an Object Lock request
/// (`needed`: a lock-enabled CreateBucket, or bucket op 8/9) goes only on a session whose storage negotiated feature
/// bit 23 `exec.object-lock-config`; on any other the lb answers 501 NotImplemented itself and dispatches nothing.
fn object_lock_negotiated(exec: &ExecClient, needed: bool) -> Result<(), S3Error> {
    // SEAM-08 INV-RPC-05: never sent to a storage that did not offer the bit
    if needed && !exec.negotiated(nv_stx_rpc::features::Feature::EXEC_OBJECT_LOCK_CONFIG) {
        tracing::debug!(
            "exec: an Object Lock request on a session without bit 23; 501, nothing dispatched"
        );
        return Err(S3Error::code(err::ERR_FEATURE_NOT_INSTALLED));
    }
    Ok(())
}

/// The generations a create pins (SEAM-08 §3.8): the decision's view, and generation 1 for the bucket pipeline the
/// bucket will be created at; the bed has no placement or binding counters (generation 1, as the HELLO); the topology
/// pin is the session's.
fn pins(d: &NamespaceDecided, config: u64) -> px::PinnedGenerations {
    px::PinnedGenerations {
        bucket_pipeline: 1,
        provider_profile: d.view.storage_provider_profile_generation.get(),
        policy: d.view.policy_generation.get(),
        binding: 1,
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

/// Reads and validates a whole control body: CreateBucket's `CreateBucketConfiguration` (CP-021 bounded it at 1,024
/// bytes) or DeleteObjects' `Delete` (bounded at 8 MiB by `delete_objects_args`).
pub(super) async fn read_body<R: AsyncBufRead + Unpin>(
    p: &ParsedRequest<'_>,
    header: &MetaHeader,
    validator: Box<dyn nv_stx_s3::adapter::BodyValidator>,
    body: &mut R,
) -> Result<Vec<u8>, S3Error> {
    let mut validator = validator;
    let mut left = match p.framing() {
        Framing::None => 0,
        Framing::Length(n) => n,
        // CP-021's create_bucket_args refused every other framing
        _ => return Err(S3Error::code(s3_codes::S3_MISSING_CONTENT_LENGTH)),
    };
    let mut decoded = Vec::new();
    let mut out = [0u8; 1024];
    while left > 0 {
        // SEAM-07 INV-S3-07: a stalled body is bounded by the body progress deadline and the request's own
        let wait = header
            .deadline
            .remaining(std::time::Instant::now())
            .unwrap_or_default()
            .min(BODY_PROGRESS);
        let chunk = tokio::time::timeout(wait, body.fill_buf())
            .await
            .map_err(|_| S3Error::code(s3_codes::S3_BODY_PROGRESS_TIMEOUT))?
            .map_err(|_| S3Error::code(s3_codes::S3_INCOMPLETE_BODY))?;
        if chunk.is_empty() {
            return Err(S3Error::code(s3_codes::S3_INCOMPLETE_BODY));
        }
        let take = usize::try_from(left).map_or(chunk.len(), |l| l.min(chunk.len()));
        let wire = chunk.get(..take).unwrap_or_default();
        let mut used = 0usize;
        while used < wire.len() {
            let fed = validator.feed(wire.get(used..).unwrap_or_default(), &mut out)?;
            decoded.extend_from_slice(out.get(..fed.produced).unwrap_or_default());
            used = used.saturating_add(fed.consumed);
            if fed.consumed == 0 && fed.produced == 0 {
                break;
            }
        }
        body.consume(used);
        left = left.saturating_sub(u64::try_from(used).unwrap_or(u64::MAX));
        if used == 0 {
            return Err(S3Error::code(s3_codes::S3_INCOMPLETE_BODY));
        }
    }
    // SEAM-07 INV-S3-20: the framing, the length and the signed payload hash validated before the body counts
    let fin = validator.finish()?;
    if fin.decoded_length != u64::try_from(decoded.len()).unwrap_or(u64::MAX) {
        return Err(S3Error::code(s3_codes::S3_INCOMPLETE_BODY));
    }
    Ok(decoded)
}

impl<C: MonotonicClock> Pipeline<C> {
    /// One CreateBucket answer, in the endpoint's namespace.
    ///
    /// # Errors
    /// [`S3Error`]: the decision's refusal (403 for anyone but the namespace owner), the body's, the kernel's, or
    /// storage's (409 for a taken name).
    pub(super) async fn create_bucket<R: AsyncBufRead + Unpin>(
        &self,
        exec: &ExecClient,
        c: Create<'_, '_>,
        body: &mut R,
    ) -> Result<S3Response, S3Error> {
        let Some(name) = c.p.bucket() else {
            return Err(internal(
                "a CreateBucket without a bucket passed parse_head",
            ));
        };
        let accepted = c.accepted;
        let validator = self.adapter.body_validator(c.p, c.ev, &self.keys)?;
        let config = read_body(c.p, c.header, validator, body).await?;
        nv_stx_cp_021_s3::bucket::create_bucket_config(&config, c.region)?;
        let authority = AuthenticatedNamespaceAuthority::from_s3(&c.decided.input, accepted)
            .map_err(|r| S3Error::code(authz::authority_code(r)))?;
        let peer = exec.peer();
        let scope = *authority.scope();
        let eh = MetaHeader {
            scope: envelope_scope(&scope, &c.decided.view),
            ..c.header.clone()
        };
        let local = LocalService {
            issuer: peer.own_admission.service,
            admission: peer.own_admission,
        };
        // SEAM-02 INV-DM-09: the context comes from the authority alone; a create names no bucket and no object
        let ctx = mint_request_context(
            &authority,
            &local,
            RequestParts {
                request_id: c.header.request_id,
                target_scope: scope,
                operation: cap_op::CREATE_BUCKET,
                access: AccessClass::Admin,
                bucket: None,
                object: None,
                authorized_range: None,
                writer: None,
                placement: None,
                deadline: c.header.deadline,
            },
        )
        .map_err(domain)?;
        // S4.6 Object Lock slice 2: `x-amz-bucket-object-lock-enabled: true` (CP-021's head check, already passed, read
        // again here: it is pure) is BucketTarget.object_lock_enabled (tag 7; SEAM-08 co-owner ruling, lane nv-stx-8c,
        // 10 November 2026); storage creates the bucket lock-enabled and versioning Enabled in the create's transaction,
        // or refuses it (no provider 501, unavailable 503), never a plain bucket
        let object_lock_enabled = nv_stx_cp_021_s3::bucket::create_bucket_args(c.p)?.object_lock;
        // SEAM-08 INV-RPC-05: only a storage that negotiated bit 23 reads the flag (an older one would create a plain
        // bucket), so without it the lb answers 501 itself and dispatches nothing
        object_lock_negotiated(exec, object_lock_enabled)?;
        let (capability_id, token) = issue_bucket(&ctx, accepted, &authority, name, peer)?;
        let parts = DispatchParts {
            // a Bucket target's op is its S3OperationId, big-endian (SEAM-08 0.15)
            op: BUCKET_OPERATION_CREATE.to_be_bytes().to_vec(),
            context: ctx.to_claim().to_cbe_vec(),
            capability: Zeroizing::new(token),
            capability_id: *capability_id.as_bytes(),
            evidence: evidence(c.p, c.ev),
            pins: pins(c.decided, c.header.config_generation.get()),
            // SEAM-14 INV-AUZ-68: the accepted decision's guard set, exactly as accepted
            policy_guards: accepted.guard_bytes().to_vec(),
            digest_alg: nv_stx_rpc::exec::DIGEST_SHA256,
        };
        let target = px::BucketTarget {
            op: px::BUCKET_OP_CREATE,
            name: name.to_vec(),
            bucket: Vec::new(),
            document: Vec::new(),
            release_digest: Vec::new(),
            grant_id: Vec::new(),
            object_lock_enabled,
            expected_generation: 0,
            grant_delete: false,
            grant_source_bucket: Vec::new(),
            grant_grantee: Vec::new(),
        };
        exec.bucket(&eh, parts, target).await.map_err(exec_err)?;
        Ok(self.adapter.render_success(
            SuccessOutcome::CreateBucket { bucket: name },
            &c.header.request_id,
        ))
    }

    /// One DeleteBucket answer (bucket ops PR2c), after the bucket decision (`s3:DeleteBucket` on the `Bucket` target,
    /// the bucket's owner only) and `from_s3`. The kernel mints the context naming the decided bucket and issues one
    /// kind 13 `Delete` token; storage re-verifies it and runs CP-019's delete (`Active` → `Deleting`, name freed).
    /// Objects or uploads in the bucket are storage's `MD_BUCKET_NOT_EMPTY` (409 BucketNotEmpty).
    ///
    /// # Errors
    /// [`S3Error`]: the kernel's refusal or storage's (409 for a non-empty bucket, 404 for one no longer there).
    pub(super) async fn delete_bucket(
        &self,
        exec: &ExecClient,
        d: Delete<'_, '_>,
    ) -> Result<S3Response, S3Error> {
        self.bucket_write(exec, d, BucketWrite::Delete).await
    }

    /// One write to an existing, decided bucket: DeleteBucket, or (WP-D0-17 PR-2) PutBucketPolicy with its validated
    /// document or DeleteBucketPolicy. The kernel mints the context naming the decided bucket and issues one kind 13
    /// token of the write's operation; storage re-verifies it and runs CP-019's transaction.
    ///
    /// # Errors
    /// [`S3Error`]: the kernel's refusal or storage's (409 for a non-empty bucket, 404 for one no longer there).
    pub(super) async fn bucket_write(
        &self,
        exec: &ExecClient,
        d: Delete<'_, '_>,
        write: BucketWrite,
    ) -> Result<S3Response, S3Error> {
        // a create's grant argument and a revoke's (WP-D2-05 task 2 PR-2); empty for every other write
        let (mut release_digest, mut grant_id) = (Vec::new(), Vec::new());
        // S4.25: whether a create's grant also names nvstx:mutation.delete; false for every other write
        let mut grant_delete = false;
        // (S3.9 1b) a create's resolved source bucket and grantee (BucketTarget tags 10 and 11); empty otherwise
        let (mut grant_source_bucket, mut grant_grantee) = (Vec::new(), Vec::new());
        // the limits generation a PutBucketLimits' If-Match named (SEAM-21 slice 1); 0 for every other write
        let mut expected_generation = 0;
        // `Err`: rendered from what storage answered (a minted grant, a limits view or a limits generation)
        let (operation, wire_op, target_op, document, outcome) = match write {
            BucketWrite::Delete => (
                cap_op::DELETE_BUCKET,
                BUCKET_OPERATION_DELETE,
                px::BUCKET_OP_DELETE,
                Vec::new(),
                Ok(SuccessOutcome::DeleteBucket),
            ),
            BucketWrite::PutPolicy(doc) => (
                cap_op::PUT_BUCKET_POLICY,
                BUCKET_OPERATION_PUT_POLICY,
                px::BUCKET_OP_PUT_POLICY,
                doc,
                Ok(SuccessOutcome::PutBucketPolicy),
            ),
            BucketWrite::DeletePolicy => (
                cap_op::DELETE_BUCKET_POLICY,
                BUCKET_OPERATION_DELETE_POLICY,
                px::BUCKET_OP_DELETE_POLICY,
                Vec::new(),
                Ok(SuccessOutcome::DeleteBucketPolicy),
            ),
            // S4.6 slice 1: the one-byte state; storage's version-lifecycle provider decides it
            BucketWrite::PutVersioning(status) => (
                cap_op::PUT_BUCKET_VERSIONING,
                BUCKET_OPERATION_PUT_VERSIONING,
                px::BUCKET_OP_PUT_VERSIONING,
                vec![status.wire()],
                Ok(SuccessOutcome::PutBucketVersioning),
            ),
            // S4.6 Object Lock slice 2: the configuration CP-021 parsed, in its wire form; storage's provider decides
            BucketWrite::PutLockConfig(config) => (
                cap_op::PUT_OBJECT_LOCK_CONFIGURATION,
                BUCKET_OPERATION_PUT_LOCK_CONFIG,
                px::BUCKET_OP_PUT_LOCK_CONFIG,
                lock_config_to_wire(&config),
                Ok(SuccessOutcome::PutObjectLockConfiguration),
            ),
            // S4.6 Object Lock slice 2: the read; storage answers the configuration in `BucketDone.object_lock`
            BucketWrite::GetLockConfig => (
                cap_op::GET_OBJECT_LOCK_CONFIGURATION,
                BUCKET_OPERATION_GET_LOCK_CONFIG,
                px::BUCKET_OP_GET_LOCK_CONFIG,
                Vec::new(),
                Err(FromDone::LockConfig),
            ),
            // WP-D2-05 task 2 PR-2: the release digest CP-021 read; storage mints the grant ID
            BucketWrite::CreateGrant(args) => {
                release_digest = args.release_digest.to_vec();
                // S4.25: the grant also names nvstx:mutation.delete only when the signed header said so
                grant_delete = args.allow_delete;
                // S3.9 1b: the source bucket by ID, in the endpoint's namespace; the issuer's authority is on the
                // destination only (decided above), so the source is resolved, never decided
                if let Some(name) = args.source_bucket.as_deref() {
                    grant_source_bucket = self.grant_source(&d, name).await?.as_bytes().to_vec();
                }
                // the grantee as signed (canonical PrincipalId text); storage checks it is an Active member of this
                // namespace in the grant's transaction
                grant_grantee = args
                    .grantee
                    .map(|p| p.as_bytes().to_vec())
                    .unwrap_or_default();
                (
                    cap_op::CREATE_DESTINATION_GRANT,
                    BUCKET_OPERATION_CREATE_GRANT,
                    px::BUCKET_OP_CREATE_GRANT,
                    Vec::new(),
                    Err(FromDone::Grant),
                )
            }
            // WP-D2-05 task 2 PR-2: the grant CP-021 parsed; storage revokes it only if it is this bucket's
            BucketWrite::RevokeGrant(grant) => {
                grant_id = grant.as_bytes().to_vec();
                (
                    cap_op::REVOKE_DESTINATION_GRANT,
                    BUCKET_OPERATION_REVOKE_GRANT,
                    px::BUCKET_OP_REVOKE_GRANT,
                    Vec::new(),
                    Ok(SuccessOutcome::RevokeDestinationGrant),
                )
            }
            // Slice 1 of SEAM-21: storage reads the bucket's limits document and renders the view
            BucketWrite::GetLimits => (
                cap_op::GET_BUCKET_LIMITS,
                BUCKET_OPERATION_GET_LIMITS,
                px::BUCKET_OP_GET_LIMITS,
                Vec::new(),
                Err(FromDone::LimitsView),
            ),
            // Slice 1 of SEAM-21: the change as the client sent it (storage parses it again, as the authority, and checks
            // it against its dimension registry) and the generation its If-Match named
            BucketWrite::PutLimits {
                document: change,
                expected_generation: generation,
            } => {
                expected_generation = generation;
                (
                    cap_op::PUT_BUCKET_LIMITS,
                    BUCKET_OPERATION_PUT_LIMITS,
                    px::BUCKET_OP_PUT_LIMITS,
                    change,
                    Err(FromDone::LimitsWritten),
                )
            }
        };
        // S4.6 Object Lock slice 2, SEAM-08 INV-RPC-05: ops 8/9 go only to a storage that negotiated bit 23; on any
        // other session the lb answers 501 itself, before a context or a token exists, and dispatches nothing
        object_lock_negotiated(
            exec,
            matches!(
                target_op,
                px::BUCKET_OP_PUT_LOCK_CONFIG | px::BUCKET_OP_GET_LOCK_CONFIG
            ),
        )?;
        let peer = exec.peer();
        let scope = *d.authority.scope();
        let bucket = d.decided.bucket.clone();
        let eh = MetaHeader {
            scope: envelope_scope(&scope, &d.decided.view),
            ..d.header.clone()
        };
        let local = LocalService {
            issuer: peer.own_admission.service,
            admission: peer.own_admission,
        };
        // SEAM-02 INV-DM-09: the context comes from the authority alone; its bucket is the decision's, read with it
        let ctx = mint_request_context(
            d.authority,
            &local,
            RequestParts {
                request_id: d.header.request_id,
                target_scope: scope,
                operation,
                access: AccessClass::Admin,
                bucket: Some(OwnedBucket {
                    scope: BucketScope {
                        ns: scope,
                        bucket: bucket.bucket,
                    },
                    context: bucket.clone(),
                }),
                object: None,
                authorized_range: None,
                writer: None,
                placement: None,
                deadline: d.header.deadline,
            },
        )
        .map_err(domain)?;
        let (capability_id, token) =
            issue_bucket(&ctx, &d.decided.accepted, d.authority, b"", peer)?;
        let parts = DispatchParts {
            // a Bucket target's op is its S3OperationId, big-endian (SEAM-08 0.15)
            op: wire_op.to_be_bytes().to_vec(),
            context: ctx.to_claim().to_cbe_vec(),
            capability: Zeroizing::new(token),
            capability_id: *capability_id.as_bytes(),
            evidence: evidence(d.p, d.ev),
            pins: decided_pins(d.decided, d.header.config_generation.get()),
            // SEAM-14 INV-AUZ-68: the accepted decision's guard set, exactly as accepted
            policy_guards: d.decided.accepted.guard_bytes().to_vec(),
            digest_alg: nv_stx_rpc::exec::DIGEST_SHA256,
        };
        let target = px::BucketTarget {
            op: target_op,
            name: Vec::new(),
            bucket: bucket.bucket.as_bytes().to_vec(),
            document,
            release_digest,
            grant_id,
            object_lock_enabled: false,
            expected_generation,
            grant_delete,
            grant_source_bucket,
            grant_grantee,
        };
        let done = exec.bucket(&eh, parts, target).await.map_err(exec_err)?;
        // WP-D2-05 task 2 PR-2: storage's minted grant is present exactly for a create (SEAM-08 BucketDone.grant_id);
        // slice 1 of SEAM-21: a view exactly for a GetBucketLimits, a limits generation only for the two limits ops;
        // S4.6 Object Lock slice 2: the configuration exactly for its read (BucketDone.object_lock)
        let no_limits = done.document.is_empty() && done.limits_generation == 0;
        let no_lock = done.object_lock.is_empty();
        let rendered = match outcome {
            Ok(outcome) if done.grant_id.is_empty() && no_limits && no_lock => {
                Some(self.adapter.render_success(outcome, &d.header.request_id))
            }
            Ok(_) => None,
            Err(FromDone::Grant) if no_limits && no_lock => {
                <[u8; 16]>::try_from(done.grant_id.as_slice())
                    .ok()
                    .and_then(|b| nv_stx_types::id::DestinationGrantId::from_bytes(b).ok())
                    .map(|g| {
                        let text = g.to_text();
                        self.adapter.render_success(
                            SuccessOutcome::CreateDestinationGrant { grant_id: &text },
                            &d.header.request_id,
                        )
                    })
            }
            // the lb never reads field 64: it renders the configuration storage's provider read from it
            Err(FromDone::LockConfig) if done.grant_id.is_empty() && no_limits => {
                lock_config_from_wire(&done.object_lock).map(|c| {
                    self.adapter.render_success(
                        SuccessOutcome::GetObjectLockConfiguration {
                            document: nv_stx_cp_021_s3::bucket::render_object_lock_configuration(
                                &c,
                            ),
                        },
                        &d.header.request_id,
                    )
                })
            }
            Err(FromDone::LimitsView)
                if done.grant_id.is_empty() && no_lock && !done.document.is_empty() =>
            {
                Some(self.adapter.render_success(
                    SuccessOutcome::GetBucketLimits {
                        document: done.document,
                        generation: done.limits_generation,
                    },
                    &d.header.request_id,
                ))
            }
            // a committed change always has a generation past the one it replaced
            Err(FromDone::LimitsWritten)
                if done.grant_id.is_empty()
                    && no_lock
                    && done.document.is_empty()
                    && done.limits_generation > expected_generation =>
            {
                Some(self.adapter.render_success(
                    SuccessOutcome::PutBucketLimits {
                        generation: done.limits_generation,
                    },
                    &d.header.request_id,
                ))
            }
            Err(_) => None,
        };
        rendered.ok_or_else(|| {
            tracing::error!("a bucket Completed that does not match the write sent");
            S3Error::code(err::ERR_INTERNAL)
        })
    }

    /// (S3.9 1b) The `BucketId` of a CreateDestinationGrant's source bucket `name`, in the endpoint's namespace: the
    /// decided destination's own ID when `name` is the request's bucket, else what `ReadPolicyState` answers for
    /// `name` under the request's endpoint and credential. Nothing is decided on the source: the issuer's authority
    /// is on the destination only, already accepted.
    ///
    /// # Errors
    /// `ERR_CONCEALED_NOT_FOUND` for a bucket absent in this namespace (another namespace's bucket answers alike, so
    /// there is no oracle); the read's own code otherwise.
    async fn grant_source(
        &self,
        d: &Delete<'_, '_>,
        name: &[u8],
    ) -> Result<nv_stx_types::id::BucketId, S3Error> {
        if d.p.bucket() == Some(name) {
            return Ok(d.decided.bucket.bucket);
        }
        // SEAM-07 INV-S3-01: the namespace is the endpoint's, from the request's own META header and evidence; a
        // header names a bucket, never a namespace
        let answer = authz::read_policy_state(
            &self.meta,
            d.header,
            d.ev,
            name,
            None,
            authz::FolderAsk::none(),
        )
        .await
        .map_err(S3Error::code)?;
        // SEAM-07 INV-S3-14: absent here is the concealed not-found, byte for byte as a bucket that exists nowhere
        answer.bucket.as_ref().map(|b| b.bucket).ok_or_else(|| {
            tracing::debug!("a destination grant's source bucket is absent in this namespace");
            S3Error::code(err::ERR_CONCEALED_NOT_FOUND)
        })
    }
}

/// S4.6 Object Lock slice 2: CP-021's configuration in its SEAM-08 wire form (`PUT_LOCK_CONFIG`'s document,
/// `nv_stx_rpc::exec::LOCK_CONFIG_LEN` bytes: mode, unit, amount big-endian; all zero for no default rule).
pub(super) fn lock_config_to_wire(c: &ObjectLockConfiguration) -> Vec<u8> {
    use nv_stx_rpc::exec as wire;
    let Some(r) = c.default_retention else {
        return vec![0; wire::LOCK_CONFIG_LEN];
    };
    let mode = match r.mode {
        RetentionMode::Governance => wire::LOCK_MODE_GOVERNANCE,
        RetentionMode::Compliance => wire::LOCK_MODE_COMPLIANCE,
    };
    let (unit, amount) = match r.period {
        RetentionPeriod::Days(n) => (wire::LOCK_UNIT_DAYS, n),
        RetentionPeriod::Years(n) => (wire::LOCK_UNIT_YEARS, n),
    };
    let mut out = vec![mode, unit];
    out.extend_from_slice(&amount.to_be_bytes());
    out
}

/// The inverse of [`lock_config_to_wire`] for `GET_LOCK_CONFIG`'s `BucketDone.object_lock`; `None` for anything not
/// well formed (an absent configuration included: storage answers a bucket without one as not found, never empty).
pub(super) fn lock_config_from_wire(b: &[u8]) -> Option<ObjectLockConfiguration> {
    use nv_stx_rpc::exec as wire;
    if !wire::lock_config_well_formed(b) {
        return None;
    }
    let [mode, unit, a0, a1, a2, a3] = *b else {
        return None;
    };
    let amount = u32::from_be_bytes([a0, a1, a2, a3]);
    let default_retention = match (mode, unit) {
        (0, 0) => None,
        (m, u) => Some(DefaultRetention {
            mode: match m {
                wire::LOCK_MODE_GOVERNANCE => RetentionMode::Governance,
                wire::LOCK_MODE_COMPLIANCE => RetentionMode::Compliance,
                _ => return None,
            },
            period: match u {
                wire::LOCK_UNIT_DAYS => RetentionPeriod::Days(amount),
                wire::LOCK_UNIT_YEARS => RetentionPeriod::Years(amount),
                _ => return None,
            },
        }),
    };
    Some(ObjectLockConfiguration { default_retention })
}

impl<C: MonotonicClock> Pipeline<C> {
    /// WP-D0-17 PR-2: PutBucketPolicy's body, read through CP-021's validator under the re-fetched grant `key` (CP-021's
    /// `put_bucket_policy_args` bounded it at 20 KiB), then checked against the SEAM-14 §3.13 grammar by the namespace's
    /// authorization provider (CP-018, the only one this lb admits), so storage never stores a document that provider
    /// would refuse.
    ///
    /// # Errors
    /// The body's [`S3Error`]; `S3_CONTENT_MD5_MISMATCH` or `S3_CHECKSUM_MISMATCH` (`400 BadDigest`) for a body that
    /// does not match its named digest; `S3_POLICY_MALFORMED` for a document outside the grammar.
    pub(super) async fn policy_body<R: AsyncBufRead + Unpin>(
        &self,
        p: &ParsedRequest<'_>,
        ev: &VerifiedRequestEvidence,
        header: &MetaHeader,
        key: &dyn nv_stx_s3::sigv4::SigningKeyProvider,
        body: &mut R,
    ) -> Result<Vec<u8>, S3Error> {
        let args = nv_stx_cp_021_s3::bucket::put_bucket_policy_args(p)?;
        let validator = self.adapter.body_validator(p, ev, key)?;
        let document = read_body(p, header, validator, body).await?;
        // SEAM-07 INV-S3-20: the digest the request named (current SDKs always send one) is checked over the whole
        // body before it is parsed: a mismatch is 400 BadDigest, never stored
        if let Some(digest) = &args.digest {
            nv_stx_cp_021_s3::delete::check_digest(digest, &document)?;
        }
        #[cfg(feature = "provider-cp-018")]
        {
            nv_stx_cp_018_authz::bucket_policy::BucketPolicy::parse(&document).map_err(|e| {
                tracing::debug!(reason = ?e, "a PutBucketPolicy document outside the grammar");
                S3Error::code(s3_codes::S3_POLICY_MALFORMED)
            })?;
            Ok(document)
        }
        // no provider linked: no namespace can select one, so authorization refused before this point
        #[cfg(not(feature = "provider-cp-018"))]
        {
            let _ = document;
            Err(S3Error::code(err::ERR_FEATURE_NOT_INSTALLED))
        }
    }

    /// S4.6 slice 1: PutBucketVersioning's `VersioningConfiguration`, read through CP-021's validator under the
    /// re-fetched grant `key` (`put_bucket_versioning_args` bounded it at 1 KiB), its named digest checked over the
    /// whole body first (SEAM-07 INV-S3-20), then parsed by CP-021.
    ///
    /// # Errors
    /// The body's [`S3Error`]; `400 BadDigest` for a body that does not match its named digest; CP-021's
    /// `parse_versioning` refusals.
    pub(super) async fn versioning_body<R: AsyncBufRead + Unpin>(
        &self,
        p: &ParsedRequest<'_>,
        ev: &VerifiedRequestEvidence,
        header: &MetaHeader,
        key: &dyn nv_stx_s3::sigv4::SigningKeyProvider,
        body: &mut R,
    ) -> Result<nv_stx_cp_021_s3::bucket::VersioningStatus, S3Error> {
        let args = nv_stx_cp_021_s3::bucket::put_bucket_versioning_args(p)?;
        let validator = self.adapter.body_validator(p, ev, key)?;
        let document = read_body(p, header, validator, body).await?;
        if let Some(digest) = &args.digest {
            nv_stx_cp_021_s3::delete::check_digest(digest, &document)?;
        }
        nv_stx_cp_021_s3::bucket::parse_versioning(&document)
    }

    /// S4.6 Object Lock slice 2: PutObjectLockConfiguration's `ObjectLockConfiguration`, read as
    /// [`Self::versioning_body`] reads its body (`put_object_lock_configuration_args` bounded it at 1 KiB), its named
    /// digest checked over the whole body first (SEAM-07 INV-S3-20), then parsed by CP-021.
    ///
    /// # Errors
    /// The body's [`S3Error`]; `400 BadDigest` for a body that does not match its named digest; CP-021's
    /// `parse_object_lock_configuration` refusals.
    pub(super) async fn lock_config_body<R: AsyncBufRead + Unpin>(
        &self,
        p: &ParsedRequest<'_>,
        ev: &VerifiedRequestEvidence,
        header: &MetaHeader,
        key: &dyn nv_stx_s3::sigv4::SigningKeyProvider,
        body: &mut R,
    ) -> Result<ObjectLockConfiguration, S3Error> {
        let args = nv_stx_cp_021_s3::bucket::put_object_lock_configuration_args(p)?;
        let validator = self.adapter.body_validator(p, ev, key)?;
        let document = read_body(p, header, validator, body).await?;
        if let Some(digest) = &args.digest {
            nv_stx_cp_021_s3::delete::check_digest(digest, &document)?;
        }
        nv_stx_cp_021_s3::bucket::parse_object_lock_configuration(&document)
    }

    /// SEAM-21 slice 1: PutBucketLimits' change, read through CP-021's validator under the re-fetched grant `key`
    /// (`put_bucket_limits_args` bounded it at 4 KiB and read the one `If-Match`), its named digest checked over the
    /// whole body first (SEAM-07 INV-S3-20), then parsed as the SEAM-21 §3.5 JSON change, so a malformed one is 400
    /// before any dispatch. The parse is early only: storage parses the bytes again and alone decides, against its
    /// dimension registry, what it applies.
    ///
    /// # Errors
    /// The body's [`S3Error`]; `400 BadDigest` for a body that does not match its named digest;
    /// `ADM_LIMIT_ENCODING_INVALID` (400) for anything but the JSON change.
    pub(super) async fn limits_body<R: AsyncBufRead + Unpin>(
        &self,
        p: &ParsedRequest<'_>,
        ev: &VerifiedRequestEvidence,
        header: &MetaHeader,
        key: &dyn nv_stx_s3::sigv4::SigningKeyProvider,
        body: &mut R,
    ) -> Result<BucketWrite, S3Error> {
        let args = nv_stx_cp_021_s3::bucket::put_bucket_limits_args(p)?;
        let validator = self.adapter.body_validator(p, ev, key)?;
        let document = read_body(p, header, validator, body).await?;
        if let Some(digest) = &args.digest {
            nv_stx_cp_021_s3::delete::check_digest(digest, &document)?;
        }
        nv_stx_admission::bucket::LimitsPatch::from_json(&document).map_err(|e| {
            // the fault's kind only; never the request bytes
            tracing::debug!(fault = ?e, "a PutBucketLimits change outside the SEAM-21 JSON form");
            S3Error::code(nv_stx_errors::adm::ADM_LIMIT_ENCODING_INVALID)
        })?;
        Ok(BucketWrite::PutLimits {
            document,
            expected_generation: args.expected_generation,
        })
    }
}

/// How [`Pipeline::bucket_write`] renders a write whose answer comes from storage.
enum FromDone {
    /// CreateDestinationGrant: the grant storage minted.
    Grant,
    /// GetBucketLimits: the view storage rendered and its generation.
    LimitsView,
    /// PutBucketLimits: the generation storage committed.
    LimitsWritten,
    /// GetObjectLockConfiguration (S4.6 Object Lock slice 2): the configuration storage answered.
    LockConfig,
}

/// Which write [`Pipeline::bucket_write`] sends.
pub(super) enum BucketWrite {
    /// DeleteBucket.
    Delete,
    /// PutBucketPolicy with the document CP-018's parser accepted.
    PutPolicy(Vec<u8>),
    /// DeleteBucketPolicy: the bucket's document becomes the owner-only one.
    DeletePolicy,
    /// PutBucketVersioning (S4.6 slice 1) with the `Status` CP-021's parser accepted.
    PutVersioning(nv_stx_cp_021_s3::bucket::VersioningStatus),
    /// PutObjectLockConfiguration (S4.6 Object Lock slice 2) with the configuration CP-021's parser accepted.
    PutLockConfig(ObjectLockConfiguration),
    /// GetObjectLockConfiguration (S4.6 Object Lock slice 2).
    GetLockConfig,
    /// CreateDestinationGrant (WP-D2-05 task 2 PR-2) of the release digest CP-021's head check read, (S4.25) whether
    /// `x-nv-stx-grant-actions: mutation.delete` also names `nvstx:mutation.delete`, and (S3.9 1b) its signed source
    /// bucket name and grantee (boxed: the write is held across the request future's awaits).
    CreateGrant(Box<nv_stx_cp_021_s3::bucket::CreateGrantArgs>),
    /// RevokeDestinationGrant (WP-D2-05 task 2 PR-2) of the grant CP-021's head check parsed.
    RevokeGrant(nv_stx_types::id::DestinationGrantId),
    /// GetBucketLimits (SEAM-21 slice 1): storage reads the document and renders the view.
    GetLimits,
    /// PutBucketLimits (SEAM-21 slice 1) of the change [`Pipeline::limits_body`] read.
    PutLimits {
        /// The JSON change, as the client sent it.
        document: Vec<u8>,
        /// The generation the `If-Match` named (0: the bucket has no limits document).
        expected_generation: u64,
    },
}

/// What one DeleteBucket carries past its bucket decision and `from_s3`.
pub(super) struct Delete<'r, 'p> {
    /// The parsed request.
    pub(super) p: &'r ParsedRequest<'p>,
    /// The verified request.
    pub(super) ev: &'r VerifiedRequestEvidence,
    /// The bucket decision (action `s3:DeleteBucket`), its accepted guards and the bucket's context.
    pub(super) decided: &'r Decided,
    /// The authority `from_s3` built from that decision.
    pub(super) authority: &'r AuthenticatedNamespaceAuthority,
    /// The request's META header.
    pub(super) header: &'r MetaHeader,
}
