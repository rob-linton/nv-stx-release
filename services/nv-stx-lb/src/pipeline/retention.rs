//! S4.6 Object Lock slice 2 (route A): PutObjectRetention and GetObjectRetention (the SEAM-14 owner's Q1 and Q2 OKs,
//! 10 November 2026).
//!
//! After the decision (`s3:PutObjectRetention` / `s3:GetObjectRetention`, the bucket owner's), a PUT's `Retention`
//! body is read under the re-fetched grant, its digest checked and the document parsed (CP-021's `parse_retention`),
//! all before any lookup or capability. The version the query names is then resolved over C2 as a legal hold's is. The
//! kernel issues one token bound to that generation and range [0, 0): for the write a kind 14 `ObjectMetadata` token of
//! `RETENTION`, plus `RETENTION_BYPASS` only when the request asked for the GOVERNANCE bypass and the second SEAM-14
//! decision allowed it (`authz::governance_bypass_allowed`, `Decided::bypass_governance`); for the read an `ObjectRead`
//! token. One unary `Metadata` dispatch follows. Storage decides the change with SEAM-06 §3.14.2's
//! `evaluate_retention_change` (COMPLIANCE never weakened; GOVERNANCE weakened only with the verified bypass bit; a new
//! date after the qualified upper bound) and answers `LK_TIME_UNQUALIFIED` (503) while it has no trusted time. A
//! version with no retention reads as the concealed miss, rendered `404 NoSuchObjectLockConfiguration`. Nothing is
//! replayed.

use nv_stx_auth::capability::{CapKind, CapOps};
use nv_stx_errors::err;
use nv_stx_kernel::authority::capability::op as cap_op;
use nv_stx_kernel::authority::{LocalService, OwnedBucket, RequestParts, mint_request_context};
use nv_stx_kernel::ids;
use nv_stx_locks::time::MonotonicClock;
use nv_stx_rpc::exec::{METADATA_OPERATION_GET_RETENTION, METADATA_OPERATION_PUT_RETENTION};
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
use super::relay::{
    Relay, code, domain, envelope_scope, evidence, exec_err, issue_object_ops, pins,
};
use crate::meta::MetaHeader;
use crate::serve::respond::Entropy;

/// The `MetadataTarget` retention fields of a parsed document: (mode, date), `(NONE, 0)` to clear.
fn target_fields(doc: Option<nv_stx_cp_021_s3::retention::RetentionDoc>) -> (u32, i64) {
    match doc {
        None => (px::RETENTION_MODE_NONE, 0),
        Some(d) => (
            if d.compliance {
                px::RETENTION_MODE_COMPLIANCE
            } else {
                px::RETENTION_MODE_GOVERNANCE
            },
            d.retain_until_ms,
        ),
    }
}

/// The token ops of a PutObjectRetention: `RETENTION`, and `RETENTION_BYPASS` only for an allowed bypass.
pub(super) fn put_ops(bypass_governance: bool) -> CapOps {
    if bypass_governance {
        CapOps::RETENTION.with(CapOps::RETENTION_BYPASS)
    } else {
        CapOps::RETENTION
    }
}

impl<C: MonotonicClock> Pipeline<C> {
    /// One authorized PutObjectRetention or GetObjectRetention (module documentation); `body` is the connection,
    /// positioned after the request head.
    ///
    /// # Errors
    /// The [`S3Error`] the client's response renders: the body's refusals (`MalformedXML`, `BadDigest`), a bad
    /// `versionId` (`400`), `404` for no such version or no retention, storage's refusal otherwise (`501` with no
    /// provider installed, `400 InvalidRequest` for a bucket that takes no lock, the SEAM-06 refusals).
    pub(super) async fn retention<R: AsyncBufRead + Unpin>(
        &self,
        exec: &ExecClient,
        r: Relay<'_, '_>,
        body: &mut R,
    ) -> Result<S3Response, S3Error> {
        let put = match r.p.op() {
            S3OperationId::PutObjectRetention => true,
            S3OperationId::GetObjectRetention => false,
            other => {
                tracing::error!(op = ?other, "an operation that is not a retention one reached retention");
                return Err(code(err::ERR_INTERNAL));
            }
        };
        // SEAM-07 INV-S3-20: the whole body is read, its named digest checked, and the document parsed before any
        // lookup, so a malformed retention is 400 whatever the version's state
        let (selector, (mode, until)) = if put {
            let (args, selector) = nv_stx_cp_021_s3::adapter::put_object_retention_args(r.p)?;
            let Some(key) = r.key else {
                tracing::error!("a PutObjectRetention reached its body without a re-fetched grant");
                return Err(code(err::ERR_INTERNAL));
            };
            let validator = self.adapter.body_validator(r.p, r.ev, key)?;
            let document = read_body(r.p, r.header, validator, body).await?;
            if let Some(digest) = &args.digest {
                nv_stx_cp_021_s3::delete::check_digest(digest, &document)?;
            }
            let doc = nv_stx_cp_021_s3::retention::parse_retention(&document)?;
            (selector, target_fields(doc))
        } else {
            (
                nv_stx_cp_021_s3::adapter::get_object_retention_args(r.p)?,
                (0, 0),
            )
        };
        let bypass = put && r.decided.bypass_governance.is_some();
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
        // SEAM-05 INV-IO-29: the version is resolved (C2) before a capability exists, under this exact key
        let plan = self
            .resolve_version(&r, &eh, scope, key_bytes, selector)
            .await?;
        // S3.5 slice 3b-i (SEAM-16 INV-EXT-27; 3a review MED): a GetObjectRetention reads the version, so a derived
        // one's sources are decided first; a PutObjectRetention reads nothing of it
        if !put {
            self.guard_lineage(&r, &plan).await?;
        }
        let bucket = r.decided.bucket.clone();
        let local = LocalService {
            issuer: peer.own_admission.service,
            admission: peer.own_admission,
        };
        let (operation, access, kind, ops, wire_op, target_op) = if put {
            (
                cap_op::PUT_OBJECT_RETENTION,
                AccessClass::Write,
                CapKind::ObjectMetadata,
                put_ops(bypass),
                METADATA_OPERATION_PUT_RETENTION,
                px::METADATA_OP_PUT_RETENTION,
            )
        } else {
            (
                cap_op::GET_OBJECT_RETENTION,
                AccessClass::Read,
                CapKind::ObjectRead,
                CapOps::READ,
                METADATA_OPERATION_GET_RETENTION,
                px::METADATA_OP_GET_RETENTION,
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
        let token = issue_object_ops(
            &ctx,
            r.decided,
            r.authority,
            peer,
            capability_id,
            (None, Some(plan.generation)),
            range,
            kind,
            ops,
            None,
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
            retention_mode: mode,
            retain_until_ms: until,
            // set only beside a token holding RETENTION_BYPASS (SEAM-06 §3.14.2) (storage checks the containment)
            bypass_governance: bypass,
            ..Default::default()
        };
        let outcome = if put {
            exec.metadata(&eh, parts, target).await.map_err(exec_err)?;
            SuccessOutcome::PutObjectRetention
        } else {
            let done = exec
                .retention_read(&eh, parts, target)
                .await
                .map_err(exec_err)?;
            // no retention (or a date before the epoch, which no S3 document can name): the concealed miss, rendered
            // 404 NoSuchObjectLockConfiguration for this operation
            if done.mode == px::RETENTION_MODE_NONE || done.retain_until_ms < 0 {
                return Err(code(err::ERR_CONCEALED_NOT_FOUND));
            }
            SuccessOutcome::GetObjectRetention {
                compliance: done.mode == px::RETENTION_MODE_COMPLIANCE,
                retain_until_ms: done.retain_until_ms,
            }
        };
        Ok(self.adapter.render_success(outcome, &r.header.request_id))
    }
}
