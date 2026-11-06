//! The pilot multipart listings past authorization: ListMultipartUploads through C2 `ListUploads` (method 12) and
//! ListParts through C2 `ListParts` (method 13), one page each, read-only and with no capability, as LIST is (XO ruling
//! R1; SEAM-14 OD-AUZ-33 (a)). CP-019 derives the scope from the verified context and rechecks the accepted guards in
//! its snapshot; CP-021's `mpl_list` builds and checks the result document, and `render_success` frames it.

use nv_stx_cp_021_s3::mpl_list::{PartsArgs, UploadsArgs, parts_document, uploads_document};
use nv_stx_errors::err;
use nv_stx_locks::time::MonotonicClock;
use nv_stx_metadata::lb_adapter::{LbVerifiedContext, ListParts, ListUploads};
use nv_stx_s3::adapter::{S3Error, S3ProtocolAdapter as _, S3Response, SuccessOutcome};
use nv_stx_s3::op::VerifiedRequestEvidence;
use nv_stx_types::NamespaceScope;
use nv_stx_types::principal::CredentialRef;

use super::Pipeline;
use super::authz::Decided;
use super::relay::envelope_scope;
use crate::meta::MetaHeader;

/// One listing's query values, parsed before authentication.
pub(super) enum Args {
    Uploads(UploadsArgs),
    Parts(PartsArgs),
}

/// What one multipart listing carries past authorization.
pub(super) struct MplList<'a> {
    /// The authority's namespace scope.
    pub(super) scope: NamespaceScope,
    /// The bucket name as the request addressed it (the document's `Bucket`).
    pub(super) bucket_name: &'a [u8],
    /// The object key (ListParts only).
    pub(super) key: Option<&'a [u8]>,
    pub(super) args: &'a Args,
    pub(super) ev: &'a VerifiedRequestEvidence,
    pub(super) decided: &'a Decided,
    /// The request's META header (its scope is replaced by the authority's).
    pub(super) header: &'a MetaHeader,
}

impl<C: MonotonicClock> Pipeline<C> {
    /// One ListMultipartUploads or ListParts page.
    ///
    /// # Errors
    /// [`S3Error`]: the C2 refusal (ListParts: an unknown upload is NoSuchUpload), or a page CP-021 refuses.
    pub(super) async fn mpl_list(&self, m: MplList<'_>) -> Result<S3Response, S3Error> {
        let eh = MetaHeader {
            scope: envelope_scope(&m.scope, &m.decided.view),
            ..m.header.clone()
        };
        // SEAM-02 INV-DM-09: the context comes from the authority and the accepted decision, never the request
        let ctx = LbVerifiedContext {
            endpoint: m.ev.endpoint,
            endpoint_generation: m.ev.endpoint_generation,
            scope: m.scope,
            principal: m.ev.principal,
            credential: CredentialRef {
                id: m.ev.credential,
                generation: m.ev.credential_generation,
            },
            policy_generation: m.decided.view.policy_generation,
            guards: m.decided.accepted.guards().clone(),
        };
        let bucket = m.decided.bucket.bucket;
        let (outcome_document, is_parts) = match m.args {
            Args::Uploads(a) => {
                let req = ListUploads {
                    ctx,
                    bucket,
                    prefix: a.prefix.clone(),
                    max_uploads: a.max_uploads,
                    key_marker: a.key_marker.clone(),
                    upload_id_marker: a.upload_id_marker,
                };
                let page = self.meta.list_uploads(&eh, &req).await.map_err(|e| {
                    tracing::debug!(class = e.class(), "ListUploads refused");
                    S3Error::code(e.list_code())
                })?;
                let rows: Vec<_> = page
                    .uploads
                    .into_iter()
                    .map(|u| (u.key, u.upload, u.initiated_ms))
                    .collect();
                (
                    uploads_document(m.bucket_name, a, &rows, page.is_truncated)?,
                    false,
                )
            }
            Args::Parts(a) => {
                let Some(key) = m.key else {
                    return Err(S3Error::code(err::ERR_INTERNAL));
                };
                let req = ListParts {
                    ctx,
                    bucket,
                    key: key.to_vec(),
                    upload: a.upload,
                    part_number_marker: a.part_number_marker,
                    max_parts: a.max_parts,
                };
                let page = self.meta.list_parts(&eh, &req).await.map_err(|e| {
                    tracing::debug!(class = e.class(), "ListParts refused");
                    S3Error::code(e.parts_code())
                })?;
                // the Owner is the bucket's, read with the accepted decision in this namespace; the Initiator is the
                // upload record's own, from the adapter's snapshot; neither is one the request names
                let Some(owner) = m.decided.bucket_owner else {
                    tracing::error!("a ListParts was decided without its bucket owner");
                    return Err(S3Error::code(err::ERR_INTERNAL));
                };
                let rows: Vec<_> = page
                    .parts
                    .into_iter()
                    .map(|p| (p.part_number, p.size, p.etag, p.last_modified_ms))
                    .collect();
                (
                    parts_document(
                        m.bucket_name,
                        key,
                        a,
                        &page.initiator.to_string(),
                        &owner.to_string(),
                        &rows,
                        page.is_truncated,
                        page.next_part_number_marker,
                    )?,
                    true,
                )
            }
        };
        let outcome = if is_parts {
            SuccessOutcome::ListParts {
                document: outcome_document,
            }
        } else {
            SuccessOutcome::ListMultipartUploads {
                document: outcome_document,
            }
        };
        Ok(self.adapter.render_success(outcome, &m.header.request_id))
    }
}
