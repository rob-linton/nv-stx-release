//! ListObjectsV2 past authorization (XO ruling R1, 6 November 2026): one page through C2 `ListObjects` (method 10),
//! read-only and with no capability (SEAM-14 OD-AUZ-33 (a)). CP-019 derives the scope from the verified context,
//! rechecks the accepted guards in its snapshot and seals the continuation token; CP-021's `list_document` builds and
//! checks the `ListBucketResult`, and `render_success` frames it (SEAM-07 §3.13).

use nv_stx_cp_021_s3::list::{ListV2Args, ListV2Entry, ListV2Page, list_document_for};
use nv_stx_errors::md;
use nv_stx_locks::time::MonotonicClock;
use nv_stx_metadata::lb_adapter::{LIST_TOKEN_MAX, LbVerifiedContext, ListObjects};
use nv_stx_s3::adapter::{S3Error, S3ProtocolAdapter as _, S3Response, SuccessOutcome};
use nv_stx_s3::op::VerifiedRequestEvidence;
use nv_stx_types::NamespaceScope;
use nv_stx_types::principal::CredentialRef;

use super::Pipeline;
use super::authz::Decided;
use super::relay::envelope_scope;
use crate::meta::MetaHeader;

/// What one LIST carries past authorization.
pub(super) struct List<'a> {
    /// The authority's namespace scope.
    pub(super) scope: NamespaceScope,
    /// The bucket name as the request addressed it (the document's `Name`).
    pub(super) bucket_name: &'a [u8],
    /// The query, parsed before authentication.
    pub(super) args: &'a ListV2Args,
    /// The verified request.
    pub(super) ev: &'a VerifiedRequestEvidence,
    /// The accepted decision for this request.
    pub(super) decided: &'a Decided,
    /// The request's META header (its scope is replaced by the authority's).
    pub(super) header: &'a MetaHeader,
}

impl<C: MonotonicClock> Pipeline<C> {
    /// One ListObjectsV2 page.
    ///
    /// # Errors
    /// [`S3Error`]: a token CP-019 could not have sealed (`MD_TOKEN_INVALID`), the C2 refusal by
    /// [`crate::meta::MetaError::list_code`], or a page `list_document` refuses.
    pub(super) async fn list(&self, l: List<'_>) -> Result<S3Response, S3Error> {
        // SEAM-07 INV-S3-13: a token longer than any sealed envelope is the one token refusal, before any call
        if l.args
            .continuation
            .as_ref()
            .is_some_and(|t| t.is_empty() || t.len() > LIST_TOKEN_MAX)
        {
            return Err(S3Error::code(md::MD_TOKEN_INVALID));
        }
        let eh = MetaHeader {
            scope: envelope_scope(&l.scope, &l.decided.view),
            ..l.header.clone()
        };
        let req = ListObjects {
            // SEAM-02 INV-DM-09: the context comes from the authority and the accepted decision, never the request
            ctx: LbVerifiedContext {
                endpoint: l.ev.endpoint,
                endpoint_generation: l.ev.endpoint_generation,
                scope: l.scope,
                principal: l.ev.principal,
                credential: CredentialRef {
                    id: l.ev.credential,
                    generation: l.ev.credential_generation,
                },
                policy_generation: l.decided.view.policy_generation,
                guards: l.decided.accepted.guards().clone(),
            },
            bucket: l.decided.bucket.bucket,
            prefix: l.args.prefix.clone(),
            delimiter: l.args.delimiter.clone(),
            start_after: l.args.start_after.clone(),
            continuation: l.args.continuation.clone(),
            max_keys: l.args.max_keys,
            encoding_url: l.args.encoding_url,
        };
        let a = self.meta.list_objects(&eh, &req).await.map_err(|e| {
            tracing::debug!(class = e.class(), "ListObjects refused");
            S3Error::code(e.list_code())
        })?;
        let page = ListV2Page {
            entries: a
                .entries
                .into_iter()
                .map(|e| ListV2Entry {
                    key: e.key,
                    size: e.logical_length,
                    etag: e.etag,
                    last_modified_ms: e.last_modified_ms,
                })
                .collect(),
            common_prefixes: a.common_prefixes,
            is_truncated: a.is_truncated,
            next_continuation: a.next_continuation,
        };
        // fetch-owner=true: every object's owner is the bucket's (no object ACLs; S3's BucketOwnerEnforced), the
        // owner the accepted decision was read with in this request's namespace, never one the request names
        let owner = if l.args.fetch_owner {
            let Some(o) = l.decided.bucket_owner else {
                tracing::error!(
                    "a ListObjectsV2 with fetch-owner was decided without its bucket owner"
                );
                return Err(S3Error::code(nv_stx_errors::err::ERR_INTERNAL));
            };
            Some(o.to_string())
        } else {
            None
        };
        let document = list_document_for(l.bucket_name, l.args, &page, owner.as_deref())?;
        Ok(self.adapter.render_success(
            SuccessOutcome::ListObjectsV2 { document },
            &l.header.request_id,
        ))
    }
}
