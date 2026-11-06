//! Pilot multipart (row L): CreateMultipartUpload, UploadPart, CompleteMultipartUpload and AbortMultipartUpload relayed
//! to storage after the relay's shared setup (authorization, the kernel's request context and the dispatch parts).
//!
//! Each step's context names the key as the request did (an unresolved `Current` target) and its own operation (30,
//! 31, 33, 34), and the lb kernel draws a fresh write generation per step, which the token and the SEAM-08 target both
//! carry (nv-stx6's storage table):
//! - Create: `ObjectStage` (`STAGE | PUBLISH`, range `[0, 0)`), a unary `UploadTarget` (op CREATE) with an `UploadId`
//!   the lb kernel draws; storage answers `Meta`, rendered `InitiateMultipartUploadResult`.
//! - UploadPart: `ObjectStage` (range `[0, declared)`), a `PartTarget` streamed as a PUT is, a `PermitPart`; storage
//!   answers `PartStaged`, rendered `200` with the part's ETag.
//! - Complete: the lb reads and bounds the part list (`complete::parse_complete`), then `ObjectPublish` (`PUBLISH`,
//!   range `[0, 0)`), a unary `CompleteTarget` naming the object's generation; storage answers `Committed` with the
//!   multipart ETag. A list whose target would not fit one frame is `400` before anything is sent.
//! - Abort: `ObjectStage` (range `[0, 0)`), a unary `UploadTarget` (op ABORT); `204`.
//!
//! A unary step is never replayed (its second send is refused by storage), so a lost answer is an unknown outcome.

use nv_stx_auth::capability::CapKind;
use nv_stx_cp_021_s3::adapter::{create_checksum_algorithm, part_checksum_algorithm, upload_id};
use nv_stx_cp_021_s3::checksum::Algorithm;
use nv_stx_cp_021_s3::complete::{BODY_MAX, parse_complete};
use nv_stx_errors::{err, s3 as s3_codes};
use nv_stx_kernel::authority::capability::{IssuedCapability, op as cap_op};
use nv_stx_kernel::ids;
use nv_stx_locks::time::MonotonicClock;
use nv_stx_rpc::proto::exec as px;
use nv_stx_s3::adapter::{S3Error, S3ProtocolAdapter as _, S3Response, SuccessOutcome};
use nv_stx_s3::op::{NormalizedOperation, OperationArgs, S3OperationId};
use nv_stx_types::context::OperationCode;
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{BucketId, InternalGenerationId, InternalGenerationKind, UploadKind};
use nv_stx_types::name::ObjectKey;
use prost::Message as _;
use tokio::io::{AsyncBufRead, AsyncWrite};
use zeroize::Zeroizing;

use super::Pipeline;
use super::exec::{DispatchParts, ExecClient};
use super::relay::{Relay, Sink, body_key, body_left, code, declared_len, exec_err};
use crate::meta::MetaHeader;
use crate::serve::respond::Entropy;

/// Room in a CompleteMultipartUpload `Dispatch` for everything but the part list: the capability (at most 4,096 bytes),
/// the context, evidence, plan, pins and route, and the envelope header.
pub(crate) const DISPATCH_HEADROOM: usize = 16_384;

/// The SEAM-08 `checksum_alg` code of a checksum algorithm; [`px::CHECKSUM_ALG_NONE`] for none.
pub(super) fn checksum_alg(a: Option<Algorithm>) -> u32 {
    match a {
        None => px::CHECKSUM_ALG_NONE,
        Some(Algorithm::Crc32) => px::CHECKSUM_ALG_CRC32,
        Some(Algorithm::Crc32c) => px::CHECKSUM_ALG_CRC32C,
        Some(Algorithm::Sha256) => px::CHECKSUM_ALG_SHA256,
        Some(Algorithm::Crc64Nvme) => px::CHECKSUM_ALG_CRC64NVME,
    }
}

/// The kernel operation code of a multipart step; `None` for any other operation.
pub(super) fn operation_code(op: S3OperationId) -> Option<OperationCode> {
    match op {
        S3OperationId::CreateMultipartUpload => Some(cap_op::CREATE_MULTIPART_UPLOAD),
        S3OperationId::UploadPart => Some(cap_op::UPLOAD_PART),
        S3OperationId::CompleteMultipartUpload => Some(cap_op::COMPLETE_MULTIPART_UPLOAD),
        S3OperationId::AbortMultipartUpload => Some(cap_op::ABORT_MULTIPART_UPLOAD),
        _ => None,
    }
}

/// The kernel's capability issuer for this request, bound to its context: (write generation, read generation, range,
/// kind).
pub(super) type Issue<'a> = dyn Fn(
        Option<InternalGenerationId>,
        Option<InternalGenerationId>,
        ByteRange,
        CapKind,
    ) -> Result<IssuedCapability, S3Error>
    + Sync
    + 'a;

/// One multipart step after the relay's shared setup.
pub(super) struct Step<'a, 'r, 'p> {
    pub(super) exec: &'a ExecClient,
    pub(super) r: &'a Relay<'r, 'p>,
    pub(super) eh: &'a MetaHeader,
    pub(super) normalized: &'a NormalizedOperation,
    pub(super) bucket: BucketId,
    pub(super) key: &'a [u8],
    pub(super) issue: &'a Issue<'a>,
}

impl<C: MonotonicClock> Pipeline<C> {
    /// Relays one authorized multipart step; `body` is the connection, positioned after the request head.
    ///
    /// # Errors
    /// The [`S3Error`] the client's response renders.
    pub(super) async fn multipart<R: AsyncBufRead + AsyncWrite + Unpin>(
        &self,
        m: Step<'_, '_, '_>,
        mut parts: DispatchParts,
        entropy: &mut Entropy,
        body: &mut R,
    ) -> Result<S3Response, S3Error> {
        let r = m.r;
        let request_id = &r.header.request_id;
        // SEAM-14 INV-AUZ-64: a fresh generation for every step, never the client's
        let generation = ids::mint::<ids::Lb, InternalGenerationKind>(entropy)
            .map_err(|_| code(err::ERR_INTERNAL))?;
        let gen_bytes = generation.as_bytes().to_vec();
        let bucket = m.bucket.as_bytes().to_vec();
        let key = m.key.to_vec();
        let mut token = |range: ByteRange, kind: CapKind| -> Result<(), S3Error> {
            let t = (m.issue)(Some(generation), None, range, kind)?;
            parts.capability = Zeroizing::new(t.into_token());
            Ok(())
        };
        let none = ByteRange::new(0, 0).ok_or_else(|| code(err::ERR_INTERNAL))?;
        match &m.normalized.args {
            OperationArgs::CreateMultipartUpload => {
                // the upload's ID is the lb kernel's (SEAM-01 `[mint.kernel-kinds]` 0x0005)
                let upload = ids::mint::<ids::Lb, UploadKind>(entropy)
                    .map_err(|_| code(err::ERR_INTERNAL))?;
                token(none, CapKind::ObjectStage)?;
                let target = px::UploadTarget {
                    bucket,
                    key,
                    upload_id: upload.as_bytes().to_vec(),
                    op: px::UPLOAD_OP_CREATE,
                    generation: gen_bytes,
                    // the algorithm x-amz-checksum-algorithm requested (CP-021 refused one not served), recorded on
                    // the upload by storage
                    checksum_alg: checksum_alg(create_checksum_algorithm(r.p)?),
                };
                m.exec.upload(m.eh, parts, target).await.map_err(exec_err)?;
                let object = object_key(m.key)?;
                Ok(self.adapter.render_success(
                    SuccessOutcome::CreateMultipartUpload {
                        bucket: bucket_name(r)?,
                        key: &object,
                        upload_id: &upload,
                    },
                    request_id,
                ))
            }
            OperationArgs::AbortMultipartUpload => {
                let upload = upload_id(r.p)?;
                token(none, CapKind::ObjectStage)?;
                let target = px::UploadTarget {
                    bucket,
                    key,
                    upload_id: upload.as_bytes().to_vec(),
                    op: px::UPLOAD_OP_ABORT,
                    generation: gen_bytes,
                    checksum_alg: px::CHECKSUM_ALG_NONE,
                };
                m.exec.upload(m.eh, parts, target).await.map_err(exec_err)?;
                Ok(self
                    .adapter
                    .render_success(SuccessOutcome::AbortMultipartUpload, request_id))
            }
            OperationArgs::UploadPart(a) => {
                let upload = upload_id(r.p)?;
                let declared = declared_len(r.p, r.ev)?;
                if declared != a.content_length {
                    return Err(code(err::ERR_INTERNAL));
                }
                let range = ByteRange::new(0, declared).ok_or_else(|| code(err::ERR_INTERNAL))?;
                token(range, CapKind::ObjectStage)?;
                // Per SEAM-07 §3.9 "Body", the re-fetched, pinned grant, never the grant cache
                let validator = self.adapter.body_validator(r.p, r.ev, body_key(r)?)?;
                // #819: a Content-Length part, or an HTTP-chunked aws-chunked one with its checksum trailer (botocore's
                // default upload-part), read until the validator reports its framed end
                let left = body_left(r)?;
                let target = px::PartTarget {
                    bucket,
                    key,
                    upload_id: upload.as_bytes().to_vec(),
                    part_number: u32::from(a.part_number),
                    declared_len: Some(declared),
                    generation: gen_bytes,
                    // the algorithm of the trailer checksum the validator compares; storage refuses one other than
                    // the upload's
                    checksum_alg: checksum_alg(part_checksum_algorithm(r.p, r.ev)?),
                };
                let mut put = m
                    .exec
                    .begin_part(m.eh, parts, target)
                    .await
                    .map_err(exec_err)?;
                // Per SEAM-07 §3.2 step 7, `100 Continue` only now, after storage's `Accepted` (upload-part waits for it)
                Self::send_continue(r, body).await?;
                let (md5, sha256, validated) = self
                    .pump(r, body, validator, left, declared, Sink::Put(&mut put))
                    .await?;
                let checksum = put.checksum;
                let etag = put
                    .finish_part(m.exec.peer(), md5, sha256, validated)
                    .await
                    .map_err(exec_err)?;
                Ok(self.adapter.render_success(
                    SuccessOutcome::UploadPart {
                        etag: &etag,
                        checksum: checksum.as_ref(),
                    },
                    request_id,
                ))
            }
            OperationArgs::CompleteMultipartUpload => {
                let upload = upload_id(r.p)?;
                // the part list: a body signed as any payload (a Content-Length one, or #819's HTTP-chunked aws-chunked
                // one), at most BODY_MAX decoded bytes
                let left = body_left(r).map_err(|_| code(s3_codes::S3_MISSING_BODY))?;
                let declared = declared_len(r.p, r.ev)?;
                if declared == 0 {
                    return Err(code(s3_codes::S3_MISSING_BODY));
                }
                if usize::try_from(declared).map_or(true, |d| d > BODY_MAX) {
                    return Err(code(s3_codes::S3_CONTROL_TOO_LARGE));
                }
                let validator = self.adapter.body_validator(r.p, r.ev, body_key(r)?)?;
                let mut doc = Vec::new();
                // the lb reads this body itself, after authorization: a client waiting on Expect gets its 100 here
                Self::send_continue(r, body).await?;
                self.pump(
                    r,
                    body,
                    validator,
                    left,
                    declared,
                    Sink::Buf(&mut doc, BODY_MAX),
                )
                .await?;
                let list = parse_complete(&doc)?;
                // every stored part ETag is an MD5 (UploadPart answers one), so a listed ETag that is not 32 hex
                // digits names no part: InvalidPart here, which also bounds what a part costs in the Dispatch
                if !list.iter().all(|p| is_md5_hex(&p.etag)) {
                    return Err(code(s3_codes::S3_PART_INVALID));
                }
                let target = px::CompleteTarget {
                    bucket,
                    key,
                    upload_id: upload.as_bytes().to_vec(),
                    generation: gen_bytes,
                    parts: list
                        .into_iter()
                        .map(|p| {
                            // the part's Checksum<ALG>, for storage to compare with the part's stored checksum
                            let (alg, value) =
                                p.checksum.map_or((None, Vec::new()), |(a, v)| (Some(a), v));
                            px::CompletedPart {
                                part_number: u32::from(p.part_number),
                                etag: p.etag.into_bytes(),
                                checksum_alg: checksum_alg(alg),
                                checksum: value,
                            }
                        })
                        .collect(),
                };
                fits_one_frame(&target, m.exec.request_cap())?;
                token(none, CapKind::ObjectPublish)?;
                let committed = m
                    .exec
                    .complete(m.eh, parts, target)
                    .await
                    .map_err(exec_err)?;
                let object = object_key(m.key)?;
                let version = (!committed.public_version_id.is_empty())
                    .then_some(committed.public_version_id);
                Ok(self.adapter.render_success(
                    SuccessOutcome::CompleteMultipartUpload {
                        bucket: bucket_name(r)?,
                        key: &object,
                        etag: &committed.etag,
                        version_id: version.as_deref(),
                    },
                    request_id,
                ))
            }
            _ => {
                tracing::error!(
                    "an operation that is not a multipart step reached the multipart relay"
                );
                Err(code(err::ERR_INTERNAL))
            }
        }
    }
}

/// XO ruling, 7 November 2026: the part list travels in one REQUEST of up to `cap` bytes (the session's
/// [`ExecClient::request_cap`]: SEAM-08 §3.3's 1 MiB CompleteMultipartUpload bound, or less where the host's
/// `wmem_max` caps the packet). A list that leaves less than [`DISPATCH_HEADROOM`] is `EntityTooLarge`, before
/// anything is sent.
fn fits_one_frame(target: &px::CompleteTarget, cap: u32) -> Result<(), S3Error> {
    let cap = usize::try_from(cap).unwrap_or(usize::MAX);
    if target.encoded_len().saturating_add(DISPATCH_HEADROOM) > cap {
        return Err(code(s3_codes::S3_ENTITY_TOO_LARGE));
    }
    Ok(())
}

/// Whether `etag` (unquoted, as `parse_complete` gives it) is an MD5: 32 hex digits.
fn is_md5_hex(etag: &str) -> bool {
    etag.len() == 32 && etag.bytes().all(|b| b.is_ascii_hexdigit())
}

fn object_key(key: &[u8]) -> Result<ObjectKey, S3Error> {
    ObjectKey::from_wire_bytes(key).map_err(|_| code(err::ERR_INTERNAL))
}

fn bucket_name<'a>(r: &'a Relay<'_, '_>) -> Result<&'a str, S3Error> {
    r.p.bucket()
        .and_then(|b| core::str::from_utf8(b).ok())
        .ok_or_else(|| code(err::ERR_INTERNAL))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn target(parts: u32) -> px::CompleteTarget {
        px::CompleteTarget {
            bucket: vec![3; 16],
            key: b"k".to_vec(),
            upload_id: vec![5; 16],
            generation: vec![7; 16],
            parts: (1..=parts)
                .map(|n| px::CompletedPart {
                    part_number: n,
                    // an MD5 part ETag as the client echoes it, quotes removed: 32 hex digits
                    etag: b"0123456789abcdef0123456789abcdef".to_vec(),
                    ..Default::default()
                })
                .collect(),
        }
    }

    fn with_checksums(mut t: px::CompleteTarget, alg: u32, len: usize) -> px::CompleteTarget {
        for p in &mut t.parts {
            p.checksum_alg = alg;
            p.checksum = vec![0x69; len];
        }
        t
    }

    /// XO ruling, 7 November 2026. ALLOW: at SEAM-08 §3.3's 1 MiB CompleteMultipartUpload bound, 10,000 parts fit
    /// even with SHA-256 part checksums (the longest the lb sends: 32-hex ETags, 32-byte values). A stock host's
    /// kernel packet bound (wmem_max 212,992: 425,952 bytes a packet, less the 24-byte header) still takes 10,000
    /// parts without checksums. DENY: below the list, the kernel's cap is `EntityTooLarge` (400), before any dispatch:
    /// 10,000 CRC32 parts there, and 1,700 parts at the 64 KiB bound a META-sized session would have.
    #[test]
    fn a_complete_list_over_the_sessions_cap_is_entity_too_large() {
        let full = nv_stx_rpc::exec::COMPLETE_BODY_MAX;
        let stock = 425_952 - 24;
        let sha = with_checksums(target(10_000), px::CHECKSUM_ALG_SHA256, 32);
        let crc = with_checksums(target(10_000), px::CHECKSUM_ALG_CRC32, 4);
        assert!(fits_one_frame(&sha, full).is_ok());
        assert!(fits_one_frame(&target(10_000), stock).is_ok());
        let small = nv_stx_rpc::exec::FRAME_BODY_MAX;
        for (t, cap) in [(crc, stock), (target(1_700), small)] {
            let e = fits_one_frame(&t, cap).unwrap_err();
            assert_eq!(e.error().code(), s3_codes::S3_ENTITY_TOO_LARGE);
        }
        let m = nv_stx_errors::registry::lookup(s3_codes::S3_ENTITY_TOO_LARGE)
            .and_then(|e| e.s3_override())
            .expect("an S3 rendering");
        assert_eq!(m.0, "EntityTooLarge");
    }

    /// ALLOW: a 32-hex ETag, either case. DENY (`InvalidPart` in the relay): anything else, which no stored part has.
    #[test]
    fn only_an_md5_etag_names_a_part() {
        assert!(is_md5_hex("0123456789abcdef0123456789ABCDEF"));
        for bad in [
            "",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789abcdef0123456789abcdeg",
            "b871e39d1a3258ca21654616395f5079-2",
        ] {
            assert!(!is_md5_hex(bad), "{bad}");
        }
    }
}
