//! C2 `ListUploads` (method 12) and `ListParts` (method 13): the pilot multipart listings. Each is one page from one
//! read-only snapshot under the endpoint's namespace, served like `ListObjects` (XO ruling R1; SEAM-14 OD-AUZ-33 (a)):
//! no capability, the scope from the verified context's endpoint (INV-MD-02), nv-stx-lb having authorized
//! `s3:ListBucketMultipartUploads` on the bucket or `s3:ListMultipartUploadParts` on the object.
//!
//! The order, every step before the snapshot refusing without a read:
//! 1. decode (`ERR_MALFORMED_MESSAGE`);
//! 2. the acceptance rule of skeleton item (c) (one uniform `AUZ_SERVICE_NOT_ASSIGNED`);
//! 3. the context guard kinds (S4.7: a `Folder` guard is re-read like the others);
//! 4. one snapshot: the context check, then
//!    - `ListUploads`: the bucket's whole MultipartUpload `0x30` range in `list::SCAN_BATCH` batches (refused
//!      `ERR_LIMIT_EXCEEDED` past `list::UPLOAD_SCAN_MAX` records, never cut short), `Initiated` only, after the
//!      markers, paged by `nv_stx_metadata::list::UploadsPager`;
//!    - `ListParts`: the upload's own record (absent, of another key or not `Initiated` is the concealed
//!      `ERR_CONCEALED_NOT_FOUND`, NoSuchUpload), then its MultipartPart `0x31` range, paged by `list::parts_page`;
//! 5. the answer, shape-checked and encoded within `list::ANSWER_MAX`.

use nv_stx_auth::s3cred::Clock;
use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{MdError, MultipartUploadKey, NamespaceKey as _};
use nv_stx_metadata::key::KeyRange;
use nv_stx_metadata::lb_adapter::{PartEntry, UploadEntry, wire};
use nv_stx_metadata::list;
use nv_stx_metadata::records::multipart::{MultipartPart, MultipartUpload, UploadState};
use nv_stx_types::ServiceInstanceRef;
use nv_stx_types::id::{PrincipalId, UploadId};

use super::resolve::screen_guards;
use super::{
    EndpointDirectory, GuardStandIns, HolderDirectory, LbAdapter, PolicySnapshot, PolicyStateStore,
    ServiceAssignments, error, read_record,
};
use crate::token_seal::TokenRootRing;

const NS_PER_MS: u64 = 1_000_000;

fn concealed() -> MdError {
    MdError::builder(err::ERR_CONCEALED_NOT_FOUND).build()
}

/// The `(key, value)` pairs of `range` in key order, at most `budget` of them; `true` when the range holds more.
async fn scan_range<Q: PolicySnapshot>(
    snap: &mut Q,
    range: KeyRange,
    budget: u32,
) -> Result<(Vec<(Vec<u8>, Vec<u8>)>, bool), MdError> {
    let mut out = Vec::new();
    let mut start = range.start;
    loop {
        let left = budget.saturating_sub(u32::try_from(out.len()).unwrap_or(u32::MAX));
        if left == 0 {
            // one more read says whether the budget cut the range
            let more = !snap.scan(start, range.end, 1).await?.is_empty();
            return Ok((out, more));
        }
        let batch = snap
            .scan(start.clone(), range.end.clone(), left.min(list::SCAN_BATCH))
            .await?;
        let full = u32::try_from(batch.len()).unwrap_or(u32::MAX) >= left.min(list::SCAN_BATCH);
        let Some((last, _)) = batch.last() else {
            return Ok((out, false));
        };
        let mut next = last.clone();
        next.push(0x00);
        out.extend(batch);
        if !full {
            return Ok((out, false));
        }
        start = next;
    }
}

fn integrity<T>(
    r: Result<T, NvStxError>,
    endpoint: &dyn core::fmt::Debug,
) -> Result<T, NvStxError> {
    r.inspect_err(|e| {
        if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH {
            // an integrity failure names the endpoint and the code only: never a key, name or metadata
            tracing::error!(
                endpoint = ?endpoint,
                code = ?e.code(),
                "md.lb_adapter: multipart listing refused on malformed stored state"
            );
        }
    })
}

fn encoded(bytes: Vec<u8>) -> Result<Vec<u8>, NvStxError> {
    // SEAM-03 INV-MD-34: the answer fits one frame
    if bytes.len() > list::ANSWER_MAX {
        return Err(error(err::ERR_INTERNAL));
    }
    Ok(bytes)
}

impl<E, S, P, G, O, K, R, H> LbAdapter<E, S, P, G, O, K, R, H>
where
    E: EndpointDirectory,
    S: ServiceAssignments,
    P: PolicyStateStore,
    G: GuardStandIns,
    K: Clock,
    R: TokenRootRing,
    H: HolderDirectory,
{
    /// C2 `ListUploads` (method 12): the encoded `ListUploadsAnswer` for one encoded `ListUploadsRequest`.
    ///
    /// # Errors
    /// As `list_objects`, without the token: `ERR_MALFORMED_MESSAGE`, `AUZ_SERVICE_NOT_ASSIGNED`,
    /// `ERR_FEATURE_DISABLED` before any read; `AUZ_POLICY_CHANGED`, the store's failure class, `MD_VALUE_MALFORMED` /
    /// `MD_OWNERSHIP_MISMATCH` after; `ERR_INTERNAL` for an answer that cannot be encoded.
    pub async fn list_uploads(
        &self,
        peer: &ServiceInstanceRef,
        request: &[u8],
    ) -> Result<Vec<u8>, NvStxError> {
        // SEAM-03 INV-MD-34: the fixed shape is checked before any read
        let req =
            wire::decode_list_uploads(request).map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?;
        let scope = self.accept_context(peer, &req.ctx)?;
        screen_guards(&req.ctx)?;
        // SEAM-03 INV-MD-07: the range extends the requested bucket's header under the endpoint's namespace
        let range = list::upload_range(&scope, &req.bucket)?;
        let mut snap = self.ports.store.snapshot().await?;
        let answer = async {
            self.check_context(&mut snap, &scope, &req.ctx).await?;
            let mut pager = list::UploadsPager::new(&req);
            if req.max_uploads == 0 {
                return Ok(pager.page());
            }
            // The 0x30 range is in upload-ID order, so a key-ordered page reads the whole bucket range, batch by batch;
            // the pager keeps only the page's candidates, so terminal or older uploads never hide an in-flight one.
            let mut start = range.start;
            let mut read = 0u32;
            loop {
                let batch = snap
                    .scan(start.clone(), range.end.clone(), list::SCAN_BATCH)
                    .await?;
                let full = u32::try_from(batch.len()).unwrap_or(u32::MAX) >= list::SCAN_BATCH;
                let Some((last, _)) = batch.last() else {
                    break;
                };
                let mut next = last.clone();
                next.push(0x00);
                read = read.saturating_add(u32::try_from(batch.len()).unwrap_or(u32::MAX));
                if read > list::UPLOAD_SCAN_MAX {
                    // refused, never a page with an in-flight upload missing
                    tracing::warn!(
                        endpoint = ?req.ctx.endpoint,
                        read,
                        "md.lb_adapter: ListUploads refused: the bucket holds more upload records than one listing reads"
                    );
                    return Err(MdError::builder(err::ERR_LIMIT_EXCEEDED).build());
                }
                for (k, v) in &batch {
                    // SEAM-03 INV-MD-05: every scanned value passes the §3.5 owner check
                    let u = crate::authority::decode_record::<MultipartUpload>(k, v)?.record;
                    if u.upload_state()? != UploadState::Initiated {
                        continue;
                    }
                    let upload = UploadId::from_bytes(
                        u.upload_id
                            .as_slice()
                            .try_into()
                            .map_err(|_| list_malformed())?,
                    )
                    .map_err(|_| list_malformed())?;
                    pager.offer(UploadEntry {
                        key: u.key,
                        upload,
                        initiated_ms: u.initiated_ns / NS_PER_MS,
                    });
                }
                if !full {
                    break;
                }
                start = next;
            }
            Ok::<_, MdError>(pager.page())
        }
        .await;
        let answer = integrity(answer, &req.ctx.endpoint)?;
        encoded(wire::encode_list_uploads_answer(&answer).map_err(|_| error(err::ERR_INTERNAL))?)
    }

    /// C2 `ListParts` (method 13): the encoded `ListPartsAnswer` for one encoded `ListPartsRequest`.
    ///
    /// # Errors
    /// As [`Self::list_uploads`], and `ERR_CONCEALED_NOT_FOUND` (NoSuchUpload) for an upload that is absent, of another
    /// key or not `Initiated`.
    pub async fn list_parts(
        &self,
        peer: &ServiceInstanceRef,
        request: &[u8],
    ) -> Result<Vec<u8>, NvStxError> {
        let req =
            wire::decode_list_parts(request).map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?;
        let scope = self.accept_context(peer, &req.ctx)?;
        screen_guards(&req.ctx)?;
        let upload_key = MultipartUploadKey {
            bucket: req.bucket,
            upload: req.upload,
        }
        .encode_in(&scope)?;
        let range = list::part_range(&scope, &req.bucket, &req.upload)?;
        let mut snap = self.ports.store.snapshot().await?;
        let answer = async {
            self.check_context(&mut snap, &scope, &req.ctx).await?;
            // Per SEAM-02 §3.4, an upload is found only under its bucket and key in this namespace; anything else is the
            // one concealed answer, as an unknown upload ID is
            let upload = read_record::<MultipartUpload, _>(&mut snap, upload_key)
                .await?
                .ok_or_else(concealed)?;
            if upload.key != req.key || upload.upload_state()? != UploadState::Initiated {
                return Err(concealed());
            }
            // the upload's initiator, from its own record in this snapshot: `initiator`, or `owner_principal` when that
            // is empty (SEAM-03 §3.6.4: empty when the initiator is the owner); never one the request names
            let initiator = if upload.initiator.is_empty() {
                &upload.owner_principal
            } else {
                &upload.initiator
            };
            let initiator = <[u8; 16]>::try_from(initiator.as_slice())
                .ok()
                .and_then(|b| PrincipalId::from_bytes(b).ok())
                .ok_or_else(list_malformed)?;
            if req.max_parts == 0 {
                return Ok(list::parts_page(initiator, Vec::new(), 0, 0));
            }
            let (pairs, _) = scan_range(
                &mut snap,
                range,
                u32::from(nv_stx_metadata::records::multipart::MAX_PART_NUMBER),
            )
            .await?;
            let mut parts = Vec::with_capacity(pairs.len());
            for (k, v) in &pairs {
                let p = crate::authority::decode_record::<MultipartPart>(k, v)?.record;
                parts.push(PartEntry {
                    part_number: u16::try_from(p.part_number).map_err(|_| list_malformed())?,
                    size: p.size,
                    etag: p.etag,
                    last_modified_ms: p.uploaded_ns / NS_PER_MS,
                });
            }
            Ok(list::parts_page(
                initiator,
                parts,
                req.part_number_marker,
                req.max_parts,
            ))
        }
        .await;
        let answer = integrity(answer, &req.ctx.endpoint)?;
        encoded(wire::encode_list_parts_answer(&answer).map_err(|_| error(err::ERR_INTERNAL))?)
    }
}

fn list_malformed() -> MdError {
    MdError::builder(md::MD_VALUE_MALFORMED).build()
}

#[cfg(test)]
#[path = "lb_adapter_mpl_tests.rs"]
mod tests;
