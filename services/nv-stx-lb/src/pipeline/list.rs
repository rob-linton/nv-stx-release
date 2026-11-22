//! ListObjectsV2 past authorization (XO ruling R1, 6 November 2026): one page through C2 `ListObjects` (method 10),
//! read-only and with no capability (SEAM-14 OD-AUZ-33 (a)). CP-019 derives the scope from the verified context,
//! rechecks the accepted guards in its snapshot and seals the continuation token; CP-021's `list_document` builds and
//! checks the `ListBucketResult`, and `render_success` frames it (SEAM-07 §3.13).

use std::time::{Duration, Instant};

use nv_stx_cp_021_s3::list::{ListV2Args, ListV2Entry, ListV2Page, list_document_for};
use nv_stx_cp_021_s3::list_v1::list_v1_document;
use nv_stx_cp_021_s3::versions::{
    RowVersion, VersionRow, VersionsArgs, VersionsPage, versions_document,
};
use nv_stx_errors::{md, s3 as s3_codes};
use nv_stx_locks::time::MonotonicClock;
use nv_stx_metadata::lb_adapter::{
    LIST_TOKEN_MAX, LbVerifiedContext, ListObjects, VersionListing, VersionMarker,
};
use nv_stx_s3::adapter::{S3Error, S3ProtocolAdapter as _, S3Response, SuccessOutcome};
use nv_stx_s3::op::VerifiedRequestEvidence;
use nv_stx_types::NamespaceScope;
use nv_stx_types::principal::CredentialRef;
use nv_stx_types::version::{PublicVersionId, VersionToken};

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
    /// One ListObjectsV2 page, filled to max-keys over at most [`LIST_FILL_CALLS`] C2 `ListObjects` calls (S6.28).
    ///
    /// # Errors
    /// [`S3Error`]: a token CP-019 could not have sealed (`MD_TOKEN_INVALID`), any call's C2 refusal by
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
        let mut req = ListObjects {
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
            versions: None,
        };
        // S6.28 short pages: one C2 answer holds at most CP-019's items budget (about 375 warp-sized keys), so a
        // truncated answer short of max-keys is continued with CP-019's own token, at most LIST_FILL_CALLS calls
        // within LIST_FILL_BUDGET. The S3 page's truncation and token are the last call's; any call's refusal fails
        // the request, never a partial page answered as a success
        let started = Instant::now();
        let mut c2 = Duration::ZERO;
        let mut calls: u32 = 0;
        let mut entries: Vec<ListV2Entry> = Vec::new();
        let mut common_prefixes: Vec<Vec<u8>> = Vec::new();
        let (is_truncated, next_continuation) = loop {
            calls = calls.saturating_add(1);
            let at = Instant::now();
            let answer = self.meta.list_objects(&eh, &req).await;
            c2 = c2.saturating_add(at.elapsed());
            let a = answer.map_err(|e| {
                tracing::debug!(class = e.class(), calls, "ListObjects refused");
                S3Error::code(e.list_code())
            })?;
            entries.extend(a.entries.into_iter().map(|e| ListV2Entry {
                key: e.key,
                size: e.logical_length,
                etag: e.etag,
                last_modified_ms: e.last_modified_ms,
            }));
            // a prefix that ended one answer is resumed after (strinc), so it never starts the next; deduped anyway
            for p in a.common_prefixes {
                if !common_prefixes.contains(&p) {
                    common_prefixes.push(p);
                }
            }
            let items = u16::try_from(entries.len().saturating_add(common_prefixes.len()))
                .unwrap_or(u16::MAX);
            match a.next_continuation {
                Some(next)
                    if a.is_truncated
                        && items < l.args.max_keys
                        && calls < LIST_FILL_CALLS
                        && started.elapsed() < LIST_FILL_BUDGET =>
                {
                    // SEAM-07 INV-S3-13: CP-019's token, passed back opaque, wins over start-after (SEAM-03 §3.10 step
                    // 1) and binds prefix, delimiter and encoding, never max-keys; the follow-up asks only for what the
                    // page still lacks
                    req.continuation = Some(next);
                    req.start_after = Vec::new();
                    req.max_keys = l.args.max_keys.saturating_sub(items);
                }
                next => break (a.is_truncated, next),
            }
        };
        tracing::debug!(
            calls,
            c2_us = u64::try_from(c2.as_micros()).unwrap_or(u64::MAX),
            items = entries.len().saturating_add(common_prefixes.len()),
            truncated = is_truncated,
            "ListObjectsV2 page"
        );
        // SEAM-07 INV-S3-12: `list_document_for` refuses a page past max-keys, or a token without truncation
        let page = ListV2Page {
            entries,
            common_prefixes,
            is_truncated,
            next_continuation,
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

    /// One ListObjectVersions page (WP-D3-02 task 7), or one ListObjects v1 page (`l.v1`, its `marker` as the key
    /// marker), over the C2 `ListObjects` head scan: every bucket is
    /// `Unversioned` today, so each visible head is its key's one version, `null` and the latest (CP-021 `versions`).
    /// The client's `key-marker` is `start_after`; a common prefix at or before it was already returned, so it is
    /// dropped. A truncated page left empty is continued with CP-019's own token, at most [`VERSIONS_CALLS`] calls
    /// within [`VERSIONS_BUDGET`]; then the scan budget is exhausted (SEAM-07 OD-S3-27).
    ///
    /// # Errors
    /// [`S3Error`]: the C2 refusal by [`crate::meta::MetaError::list_code`], `S3_LIST_SCAN_BUDGET_EXHAUSTED`, or a
    /// page `versions_document` refuses.
    pub(super) async fn list_versions(&self, l: Versions<'_>) -> Result<S3Response, S3Error> {
        // S4.6 slice 3b: the head scan names each key's current version as its one `null` version, true only of an
        // Unversioned bucket (and of ListObjects v1, which lists current objects). An Enabled or Suspended bucket's
        // versions, markers and version IDs come from CP-019's versions mode; a bucket whose state was not answered is
        // 501 (fail closed), never a listing that hides versions
        use nv_stx_metadata::records::policy_state::Versioning;
        let versions = match l.decided.bucket_versioning {
            _ if l.v1 => None,
            Some(Versioning::Unversioned) => None,
            Some(Versioning::Enabled | Versioning::Suspended) => Some(VersionListing {
                after: l.args.version_id_marker.map(|m| match m {
                    PublicVersionId::Null => VersionMarker::Null,
                    PublicVersionId::Versioned(t) => VersionMarker::Generation(t.generation()),
                }),
            }),
            _ => return Err(S3Error::code(nv_stx_errors::err::ERR_FEATURE_NOT_INSTALLED)),
        };
        let eh = MetaHeader {
            scope: envelope_scope(&l.scope, &l.decided.view),
            ..l.header.clone()
        };
        let mut req = ListObjects {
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
            start_after: l.args.key_marker.clone(),
            continuation: None,
            max_keys: l.args.max_keys,
            encoding_url: l.args.encoding_url,
            versions,
        };
        let started = Instant::now();
        let mut calls: u32 = 0;
        let page = loop {
            calls = calls.saturating_add(1);
            let a = self.meta.list_objects(&eh, &req).await.map_err(|e| {
                tracing::debug!(class = e.class(), "ListObjects (versions) refused");
                S3Error::code(e.list_code())
            })?;
            let marker = l.args.key_marker.as_slice();
            let page = VersionsPage {
                versions: a
                    .entries
                    .into_iter()
                    .map(|e| VersionRow {
                        // S4.6 slice 3b: a versions page names each version's public ID (SEAM-02 OD-DM-02 (a));
                        // a head page's rows are their keys' null versions, the latest
                        version: e.version.map(|v| RowVersion {
                            id: if v.null {
                                PublicVersionId::Null
                            } else {
                                PublicVersionId::Versioned(VersionToken::of(v.generation))
                            },
                            latest: v.latest,
                            delete_marker: v.delete_marker,
                        }),
                        key: e.key,
                        size: e.logical_length,
                        etag: e.etag,
                        last_modified_ms: e.last_modified_ms,
                    })
                    .collect(),
                // Per SEAM-07 §3.13, a prefix at or before the key-marker was returned on an earlier page
                common_prefixes: a
                    .common_prefixes
                    .into_iter()
                    .filter(|p| marker.is_empty() || p.as_slice() > marker)
                    .collect(),
                is_truncated: a.is_truncated,
            };
            let empty = page.versions.is_empty() && page.common_prefixes.is_empty();
            match a.next_continuation {
                Some(next) if page.is_truncated && empty => {
                    // SEAM-07 OD-S3-27: an empty truncated page is continued, within a hard budget, never answered
                    if calls >= VERSIONS_CALLS || started.elapsed() >= VERSIONS_BUDGET {
                        tracing::debug!(calls, "ListObjectVersions scan budget exhausted");
                        return Err(S3Error::code(s3_codes::S3_LIST_SCAN_BUDGET_EXHAUSTED));
                    }
                    req.continuation = Some(next);
                }
                _ if page.is_truncated && empty => {
                    tracing::error!("a truncated ListObjects page came without its continuation");
                    return Err(S3Error::code(nv_stx_errors::err::ERR_INTERNAL));
                }
                _ => break page,
            }
        };
        // every object's owner is the bucket's (no object ACLs), read with the accepted decision in this namespace
        let owner = l.decided.bucket_owner.map(|o| o.to_string());
        let outcome = if l.v1 {
            SuccessOutcome::ListObjects {
                document: list_v1_document(l.bucket_name, l.args, &page, owner.as_deref())?,
            }
        } else {
            SuccessOutcome::ListObjectVersions {
                document: versions_document(l.bucket_name, l.args, &page, owner.as_deref())?,
            }
        };
        Ok(self.adapter.render_success(outcome, &l.header.request_id))
    }
}

/// (S6.28 short pages, XO option (a)) The most C2 `ListObjects` calls one ListObjectsV2 page makes to fill max-keys:
/// one answer holds at most CP-019's `ITEMS_BUDGET` (about 375 keys of 51 bytes with a quoted ETag), so four fill a
/// 1,000-key page at those lengths. At the cap the page is returned truncated with the last call's token.
pub(super) const LIST_FILL_CALLS: u32 = 4;
/// (S6.28) The time after which one ListObjectsV2 page makes no further fill call (its first call always runs).
pub(super) const LIST_FILL_BUDGET: Duration = Duration::from_secs(2);

/// The most C2 `ListObjects` calls one ListObjectVersions page makes (each scans at most CP-019's own budget).
pub(super) const VERSIONS_CALLS: u32 = 10;
/// The most time one ListObjectVersions page spends continuing empty pages.
pub(super) const VERSIONS_BUDGET: Duration = Duration::from_secs(2);

/// What one ListObjectVersions, or ListObjects v1, carries past authorization.
pub(super) struct Versions<'a> {
    /// ListObjects v1 (WP-D3-02): the same page, rendered as v1's `ListBucketResult` (CP-021 `list_v1`).
    pub(super) v1: bool,
    /// The authority's namespace scope.
    pub(super) scope: NamespaceScope,
    /// The bucket name as the request addressed it (the document's `Name`).
    pub(super) bucket_name: &'a [u8],
    /// The query, parsed before authentication.
    pub(super) args: &'a VersionsArgs,
    /// The verified request.
    pub(super) ev: &'a VerifiedRequestEvidence,
    /// The accepted decision for this request.
    pub(super) decided: &'a Decided,
    /// The request's META header (its scope is replaced by the authority's).
    pub(super) header: &'a MetaHeader,
}
