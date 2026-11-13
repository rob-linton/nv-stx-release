//! S4.6 Object Lock slice 1: PutObjectLegalHold and GetObjectLegalHold (nv-stx7's SEAM-14 OK of 10 November 2026,
//! five conditions).
//!
//! After the decision (`s3:PutObjectLegalHold` / `s3:GetObjectLegalHold`), a PUT's `LegalHold` body is read under the
//! re-fetched grant, its digest checked and the document parsed (CP-021's `parse_legal_hold`), all before any lookup
//! or capability. The version the query names (`versionId`, or the current version) is then resolved over C2: a miss
//! is `404 NoSuchKey` or, for a named version, `NoSuchVersion`, and a delete marker holds no hold. The kernel issues
//! one token bound to that generation and range [0, 0): for the write a kind 14 `ObjectMetadata` token of exactly
//! `LEGAL_HOLD` (which alone may name a version by K1), for the read an `ObjectRead` token, never a `LEGAL_HOLD` one
//! (condition 3). One unary `Metadata` dispatch follows; storage asks the installed version-lifecycle provider (none:
//! 501). Nothing is replayed: a client's retry resolves again.

use nv_stx_auth::capability::CapKind;
use nv_stx_errors::err;
use nv_stx_kernel::authority::capability::op as cap_op;
use nv_stx_kernel::authority::{LocalService, OwnedBucket, RequestParts, mint_request_context};
use nv_stx_kernel::ids;
use nv_stx_locks::time::MonotonicClock;
use nv_stx_rpc::exec::{METADATA_OPERATION_GET_LEGAL_HOLD, METADATA_OPERATION_PUT_LEGAL_HOLD};
use nv_stx_rpc::proto::exec as px;
use nv_stx_s3::adapter::{S3Error, S3ProtocolAdapter as _, S3Response, SuccessOutcome};
use nv_stx_s3::op::S3OperationId;
use nv_stx_types::Cbe as _;
use nv_stx_types::context::{AccessClass, ObjectTarget};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::ScopedCapabilityKind;
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::BucketScope;
use tokio::io::AsyncBufRead;
use zeroize::Zeroizing;

use super::Pipeline;
use super::create_bucket::read_body;
use super::exec::{DispatchParts, ExecClient};
use super::relay::{Relay, code, domain, envelope_scope, evidence, exec_err, issue_object, pins};
use crate::meta::MetaHeader;
use crate::serve::respond::Entropy;

impl<C: MonotonicClock> Pipeline<C> {
    /// One authorized PutObjectLegalHold or GetObjectLegalHold (module documentation); `body` is the connection,
    /// positioned after the request head.
    ///
    /// # Errors
    /// The [`S3Error`] the client's response renders: the body's refusals (`MalformedXML`, `BadDigest`), a bad
    /// `versionId` (`400`), `404` for no such version, storage's refusal otherwise (`501` with no provider installed,
    /// `400 InvalidRequest` for a bucket that takes no hold).
    pub(super) async fn legal_hold<R: AsyncBufRead + Unpin>(
        &self,
        exec: &ExecClient,
        r: Relay<'_, '_>,
        body: &mut R,
    ) -> Result<S3Response, S3Error> {
        let put = match r.p.op() {
            S3OperationId::PutObjectLegalHold => true,
            S3OperationId::GetObjectLegalHold => false,
            other => {
                tracing::error!(op = ?other, "an operation that is not a legal-hold one reached legal_hold");
                return Err(code(err::ERR_INTERNAL));
            }
        };
        // SEAM-07 INV-S3-20: the whole body is read, its named digest checked, and the document parsed before any
        // lookup, so a malformed hold is 400 whatever the version's state
        let (selector, hold) = if put {
            let (args, selector) = nv_stx_cp_021_s3::adapter::put_object_legal_hold_args(r.p)?;
            let Some(key) = r.key else {
                tracing::error!("a PutObjectLegalHold reached its body without a re-fetched grant");
                return Err(code(err::ERR_INTERNAL));
            };
            let validator = self.adapter.body_validator(r.p, r.ev, key)?;
            let document = read_body(r.p, r.header, validator, body).await?;
            if let Some(digest) = &args.digest {
                nv_stx_cp_021_s3::delete::check_digest(digest, &document)?;
            }
            let on = nv_stx_cp_021_s3::tagging::parse_legal_hold(&document)?;
            (
                selector,
                if on {
                    px::LEGAL_HOLD_ON
                } else {
                    px::LEGAL_HOLD_OFF
                },
            )
        } else {
            (
                nv_stx_cp_021_s3::adapter::get_object_legal_hold_args(r.p)?,
                0,
            )
        };
        let peer = exec.peer();
        let scope = *r.authority.scope();
        let eh = MetaHeader {
            scope: envelope_scope(&scope, &r.decided.view),
            ..r.header.clone()
        };
        let Some(key_bytes) = r.p.key() else {
            return Err(code(err::ERR_INTERNAL));
        };
        let key = ObjectKey::from_wire_bytes(key_bytes).map_err(|_| code(err::ERR_INTERNAL))?;
        // SEAM-05 INV-IO-29: the version is resolved (C2) before a capability exists, under this exact key (SEAM-02
        // INV-DM-06: a version ID from elsewhere misses); a delete marker holds no hold
        let plan = self
            .resolve_version(&r, &eh, scope, key_bytes, selector)
            .await?;
        // S3.5 slice 3b-i (SEAM-16 INV-EXT-27; 3a review MED): a GetObjectLegalHold reads the version, so a derived
        // one's sources are decided first; a PutObjectLegalHold reads nothing of it
        if !put {
            self.guard_lineage(&r, &plan).await?;
        }
        let bucket = r.decided.bucket.clone();
        let local = LocalService {
            issuer: peer.own_admission.service,
            admission: peer.own_admission,
        };
        let (operation, access, kind, wire_op, target_op) = if put {
            (
                cap_op::PUT_OBJECT_LEGAL_HOLD,
                AccessClass::Write,
                CapKind::ObjectMetadata,
                METADATA_OPERATION_PUT_LEGAL_HOLD,
                px::METADATA_OP_PUT_LEGAL_HOLD,
            )
        } else {
            (
                cap_op::GET_OBJECT_LEGAL_HOLD,
                AccessClass::Read,
                CapKind::ObjectRead,
                METADATA_OPERATION_GET_LEGAL_HOLD,
                px::METADATA_OP_GET_LEGAL_HOLD,
            )
        };
        // SEAM-02 INV-DM-09: the context comes from the authority alone; the request only narrows it (its selector)
        let ctx = mint_request_context(
            r.authority,
            &local,
            RequestParts {
                request_id: r.header.request_id,
                target_scope: scope,
                operation,
                access,
                bucket: Some(OwnedBucket {
                    scope: BucketScope {
                        ns: scope,
                        bucket: bucket.bucket,
                    },
                    context: bucket.clone(),
                }),
                object: Some(ObjectTarget::Unresolved { key, selector }),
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
        // SEAM-14 INV-AUZ-68: the token binds the generation just resolved and moves no byte
        let range = ByteRange::new(0, 0).ok_or_else(|| code(err::ERR_INTERNAL))?;
        let token = issue_object(
            &ctx,
            r.decided,
            r.authority,
            peer,
            capability_id,
            (None, Some(plan.generation)),
            range,
            kind,
        )?;
        let parts = DispatchParts {
            op: wire_op.to_be_bytes().to_vec(),
            context: ctx.to_claim().to_cbe_vec(),
            capability: Zeroizing::new(token.into_token()),
            capability_id: *capability_id.as_bytes(),
            evidence: evidence(r.p, r.ev),
            pins: pins(r.decided, r.header.config_generation.get()),
            // SEAM-14 INV-AUZ-68: the accepted decision's guard set, exactly as accepted
            policy_guards: r.decided.accepted.guard_bytes().to_vec(),
            digest_alg: nv_stx_rpc::exec::DIGEST_SHA256,
        };
        let target = px::MetadataTarget {
            op: target_op,
            bucket: bucket.bucket.as_bytes().to_vec(),
            key: key_bytes.to_vec(),
            generation: plan.generation.as_bytes().to_vec(),
            tags: Vec::new(),
            legal_hold: hold,
            ..Default::default()
        };
        let outcome = if put {
            exec.metadata(&eh, parts, target).await.map_err(exec_err)?;
            SuccessOutcome::PutObjectLegalHold
        } else {
            let on = exec
                .legal_hold_read(&eh, parts, target)
                .await
                .map_err(exec_err)?;
            SuccessOutcome::GetObjectLegalHold { on }
        };
        Ok(self.adapter.render_success(outcome, &r.header.request_id))
    }
}
