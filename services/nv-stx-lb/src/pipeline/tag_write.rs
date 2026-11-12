//! S4.6 tagging slice 2: PutObjectTagging and DeleteObjectTagging on the current version (nv-stx7's SEAM-14 OK of 8
//! November 2026, `/var/tmp/nvstx-nv-stx8/s46-slice2-nvstx7-ok.md`).
//!
//! After the decision (`s3:PutObjectTagging` / `s3:DeleteObjectTagging`), a PUT's `Tagging` body is read under the
//! re-fetched grant, its digest checked and the document parsed (CP-021's `parse_tagging`), all before any lookup or
//! capability. The current version is then resolved over C2 (a miss or a current delete marker is `404 NoSuchKey`),
//! and the kernel issues one kind 14 `ObjectMetadata` token, ops exactly `TAG`, bound to that generation and range
//! [0, 0). One unary `Metadata` dispatch follows; storage writes the set only while the head still names that
//! generation. Nothing is replayed: a client's retry resolves again.

use nv_stx_auth::capability::CapKind;
use nv_stx_errors::err;
use nv_stx_kernel::authority::capability::op as cap_op;
use nv_stx_kernel::authority::{LocalService, OwnedBucket, RequestParts, mint_request_context};
use nv_stx_kernel::ids;
use nv_stx_locks::time::MonotonicClock;
use nv_stx_rpc::exec::{METADATA_OPERATION_DELETE_TAGGING, METADATA_OPERATION_PUT_TAGGING};
use nv_stx_rpc::proto::exec as px;
use nv_stx_s3::adapter::{S3Error, S3ProtocolAdapter as _, S3Response, SuccessOutcome};
use nv_stx_s3::op::S3OperationId;
use nv_stx_types::context::{AccessClass, ObjectTarget};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::ScopedCapabilityKind;
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::BucketScope;
use nv_stx_types::{Cbe as _, PublicVersionSelector};
use tokio::io::AsyncBufRead;
use zeroize::Zeroizing;

use super::Pipeline;
use super::create_bucket::read_body;
use super::exec::{DispatchParts, ExecClient};
use super::relay::{Relay, code, domain, envelope_scope, evidence, exec_err, issue_object, pins};
use crate::meta::MetaHeader;
use crate::serve::respond::Entropy;

impl<C: MonotonicClock> Pipeline<C> {
    /// One authorized PutObjectTagging or DeleteObjectTagging (module documentation); `body` is the connection,
    /// positioned after the request head.
    ///
    /// # Errors
    /// The [`S3Error`] the client's response renders: the body's refusals (`MalformedXML`, `InvalidTag`, `BadDigest`),
    /// `404 NoSuchKey` for no current object version, storage's refusal otherwise.
    pub(super) async fn tag_write<R: AsyncBufRead + Unpin>(
        &self,
        exec: &ExecClient,
        r: Relay<'_, '_>,
        body: &mut R,
    ) -> Result<S3Response, S3Error> {
        let put = match r.p.op() {
            S3OperationId::PutObjectTagging => true,
            S3OperationId::DeleteObjectTagging => false,
            other => {
                tracing::error!(op = ?other, "an operation that is not a tag write reached tag_write");
                return Err(code(err::ERR_INTERNAL));
            }
        };
        // SEAM-07 INV-S3-20: the whole body is read, its named digest checked, and the document parsed before any
        // lookup, so a malformed set is 400 whatever the key's state
        let tags = if put {
            let args = nv_stx_cp_021_s3::adapter::put_object_tagging_args(r.p)?;
            let Some(key) = r.key else {
                tracing::error!("a PutObjectTagging reached its body without a re-fetched grant");
                return Err(code(err::ERR_INTERNAL));
            };
            let validator = self.adapter.body_validator(r.p, r.ev, key)?;
            let document = read_body(r.p, r.header, validator, body).await?;
            if let Some(digest) = &args.digest {
                nv_stx_cp_021_s3::delete::check_digest(digest, &document)?;
            }
            nv_stx_cp_021_s3::tagging::parse_tagging(&document)?
        } else {
            Vec::new()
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
        // SEAM-05 INV-IO-29: the version is resolved (C2) before a capability exists; a miss or a current delete
        // marker is 404 NoSuchKey, as S3 answers a tag write of a key with no current object
        let plan = self.resolve_current(&r, &eh, scope, key_bytes).await?;
        let bucket = r.decided.bucket.clone();
        let local = LocalService {
            issuer: peer.own_admission.service,
            admission: peer.own_admission,
        };
        let (operation, wire_op, target_op) = if put {
            (
                cap_op::PUT_OBJECT_TAGGING,
                METADATA_OPERATION_PUT_TAGGING,
                px::METADATA_OP_PUT_TAGGING,
            )
        } else {
            (
                cap_op::DELETE_OBJECT_TAGGING,
                METADATA_OPERATION_DELETE_TAGGING,
                px::METADATA_OP_DELETE_TAGGING,
            )
        };
        // SEAM-02 INV-DM-09: the context comes from the authority alone; the request only narrows it
        let ctx = mint_request_context(
            r.authority,
            &local,
            RequestParts {
                request_id: r.header.request_id,
                target_scope: scope,
                operation,
                access: AccessClass::Write,
                bucket: Some(OwnedBucket {
                    scope: BucketScope {
                        ns: scope,
                        bucket: bucket.bucket,
                    },
                    context: bucket.clone(),
                }),
                object: Some(ObjectTarget::Unresolved {
                    key,
                    selector: PublicVersionSelector::Current,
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
        // SEAM-14 INV-AUZ-68: a kind 14 token (nv-stx7's OK) binds the generation just resolved and moves no byte
        let range = ByteRange::new(0, 0).ok_or_else(|| code(err::ERR_INTERNAL))?;
        let token = issue_object(
            &ctx,
            r.decided,
            r.authority,
            peer,
            capability_id,
            (None, Some(plan.generation)),
            range,
            CapKind::ObjectMetadata,
        )?;
        let parts = DispatchParts {
            // a Metadata target's op is its S3OperationId, big-endian, as a Bucket target's is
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
            tags: tags
                .into_iter()
                .map(|(key, value)| px::Tag { key, value })
                .collect(),
            // a tag write sets no hold (S4.6 Object Lock slice 1)
            legal_hold: 0,
            // nor any retention (S4.6 Object Lock slice 2)
            ..Default::default()
        };
        exec.metadata(&eh, parts, target).await.map_err(exec_err)?;
        let version = plan.public_version.map(|v| v.to_string());
        let version_id = version.as_deref().map(str::as_bytes);
        let outcome = if put {
            SuccessOutcome::PutObjectTagging { version_id }
        } else {
            SuccessOutcome::DeleteObjectTagging { version_id }
        };
        Ok(self.adapter.render_success(outcome, &r.header.request_id))
    }
}
