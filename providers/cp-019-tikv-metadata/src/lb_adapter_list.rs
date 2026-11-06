//! C2 `ListObjects` (SEAM-08 method 10; XO ruling R1, 6 November 2026; SEAM-14 OD-AUZ-33 (a)): one ListObjectsV2
//! page (SEAM-03 §3.10) from one read-only snapshot under the endpoint's namespace, with a sealed kind-1 continuation
//! token. There is no capability: the scope comes from the verified context's endpoint (INV-MD-02), as for
//! `ResolveRead`, and nv-stx-lb has already authorized `s3:ListBucket` on the bucket.
//!
//! The order, every step before the snapshot refusing without a read:
//! 1. decode (`ERR_MALFORMED_MESSAGE`);
//! 2. the acceptance rule of skeleton item (c) (one uniform `AUZ_SERVICE_NOT_ASSIGNED`);
//! 3. the context guard kinds (`Folder` is `ERR_FEATURE_DISABLED`);
//! 4. trusted time from the clock port (`AUZ_TIME_UNTRUSTED` without it);
//! 5. the continuation token, opened and bound to this bucket, endpoint generation, principal and query
//!    (`MD_TOKEN_INVALID` for every mismatch);
//! 6. one snapshot: the context check, then the ObjectHead scan driven by `nv_stx_metadata::list`;
//! 7. the answer, its next token sealed, shape-checked and encoded within `list::ANSWER_MAX`.

use core::num::NonZeroU64;

use nv_stx_auth::s3cred::Clock;
use nv_stx_errors::{NvStxError, auz, err, md};
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::lb_adapter::{ListObjects, ListObjectsAnswer, wire};
use nv_stx_metadata::list::{self, HeadScan, Page, PageBuilder, Step};
use nv_stx_metadata::records::publication::ObjectHead;
use nv_stx_metadata::token::{
    self as md_token, ContinuationPayload, Expected, ListSubKind, ResumeFlags,
};
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::token::{TokenHeader, TokenKind};
use nv_stx_types::{NamespaceScope, ServiceInstanceRef};

use super::resolve::{TOKEN_LIFETIME_MS, screen_guards, sha256};
use super::{
    EndpointDirectory, GuardStandIns, HolderDirectory, LbAdapter, PolicySnapshot, PolicyStateStore,
    ServiceAssignments, error,
};
use crate::token_seal::{Expect, TokenRootRing};

fn token_invalid() -> NvStxError {
    error(md::MD_TOKEN_INVALID)
}

/// What a kind-1 token of this request is bound to: the hashed principal and query.
struct Binding {
    principal_hash: [u8; 32],
    query_fingerprint: [u8; 32],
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
    /// C2 `ListObjects` (SEAM-08 method 10): the encoded `ListObjectsAnswer` for one encoded `ListObjectsRequest` from
    /// the authenticated `peer`.
    ///
    /// # Errors
    /// - `ERR_MALFORMED_MESSAGE`: outside the fixed shape, or a context guard of an administrative kind or an `NsPolicy`
    ///   stripe ≥ 16 (before any read).
    /// - `AUZ_SERVICE_NOT_ASSIGNED`: not nv-stx-lb, an unknown or stale endpoint, a context scope other than the
    ///   endpoint's, or an unassigned member (uniform, before any read).
    /// - `ERR_FEATURE_DISABLED`: a `Folder` context guard (before any read).
    /// - `AUZ_TIME_UNTRUSTED`: no trusted time.
    /// - `MD_TOKEN_INVALID`: a continuation token that does not open, or names another bucket, endpoint generation,
    ///   principal or query (before any read).
    /// - `AUZ_POLICY_CHANGED`: the context's policy generation or a guard differs from the store.
    /// - the store's failure class; `MD_VALUE_MALFORMED` / `MD_OWNERSHIP_MISMATCH` for malformed or foreign stored state.
    /// - `ERR_INTERNAL`: a token that cannot be sealed, or an answer that cannot be encoded.
    pub async fn list_objects(
        &self,
        peer: &ServiceInstanceRef,
        request: &[u8],
    ) -> Result<Vec<u8>, NvStxError> {
        // SEAM-03 INV-MD-34: the fixed shape is checked before any read
        let req =
            wire::decode_list_objects(request).map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?;
        let scope = self.accept_context(peer, &req.ctx)?;
        screen_guards(&req.ctx)?;
        // SEAM-14 OD-AUZ-05: a token's expiry is on trusted time, never the local wall clock
        let now = self
            .ports
            .clock
            .now_ms()
            .ok_or_else(|| error(auz::AUZ_TIME_UNTRUSTED))?;
        // SEAM-03 INV-MD-07: every bound extends the requested bucket's head header under the endpoint's namespace
        let scan = HeadScan::new(&scope, &req.bucket)?;
        let range = scan.range(&req.prefix)?;
        let binding = Binding {
            principal_hash: sha256(req.ctx.principal.as_bytes()),
            query_fingerprint: sha256(&list::query_fingerprint_input(
                &req.prefix,
                &req.delimiter,
                req.encoding_url,
            )),
        };
        // §3.10 step 1: a valid token wins over `start-after` (SEAM-07 §3.13)
        let from = match &req.continuation {
            Some(t) => {
                let p = self.open_list_token(&scope, &req, t, now, &binding)?;
                scan.resume_start(&p.resume, p.resume_flags)?
            }
            None if req.start_after.is_empty() => range.start.clone(),
            None => scan.after_key(&req.start_after),
        };
        let start = from.max(range.start.clone());
        let mut snap = self.ports.store.snapshot().await?;
        let page = match self.check_context(&mut snap, &scope, &req.ctx).await {
            Ok(()) => self.page(&mut snap, &scan, &req, start, range.end).await,
            Err(e) => Err(e),
        };
        let page = page.inspect_err(|e| {
            if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH {
                // an integrity failure names the endpoint and the code only: never a key, name or metadata
                tracing::error!(
                    endpoint = ?req.ctx.endpoint,
                    code = ?e.code(),
                    "md.lb_adapter: list page refused on malformed stored state"
                );
            }
        })?;
        let next_continuation = match page.resume {
            Some((resume, flags)) => {
                Some(self.seal_list_token(&scope, &req, now, resume, flags, &binding)?)
            }
            None => None,
        };
        let answer = ListObjectsAnswer {
            entries: page.entries,
            common_prefixes: page.common_prefixes,
            is_truncated: next_continuation.is_some(),
            next_continuation,
        };
        // SEAM-03 INV-MD-34: the adapter checks its own answer before it leaves, and it fits one frame
        let bytes =
            wire::encode_list_objects_answer(&answer).map_err(|_| error(err::ERR_INTERNAL))?;
        if bytes.len() > list::ANSWER_MAX {
            return Err(error(err::ERR_INTERNAL));
        }
        Ok(bytes)
    }

    /// §3.10 steps 2-6: the heads of `[start, end)` at the snapshot's timestamp, in batches, into one page.
    async fn page<Q: PolicySnapshot>(
        &self,
        snap: &mut Q,
        scan: &HeadScan,
        req: &ListObjects,
        mut start: Vec<u8>,
        end: Vec<u8>,
    ) -> Result<Page, MdError> {
        let mut b = PageBuilder::new(scan, &req.prefix, &req.delimiter, req.max_keys);
        // Per SEAM-07 §3.13, `max-keys=0` is an empty, non-truncated page, with no read
        if req.max_keys == 0 {
            return b.finish(None);
        }
        loop {
            if start >= end {
                return b.finish(None);
            }
            let batch = snap
                .scan(start.clone(), end.clone(), list::SCAN_BATCH)
                .await?;
            let full_batch = u32::try_from(batch.len()).unwrap_or(u32::MAX) >= list::SCAN_BATCH;
            let mut seek = None;
            let mut last = None;
            for (k, v) in &batch {
                // SEAM-03 INV-MD-05: every scanned value passes the §3.5 owner check, as a point read's does
                let head = crate::authority::decode_record::<ObjectHead>(k, v)?.record;
                match b.offer(k, list::visible(&head)?)? {
                    Step::Next => last = Some(k),
                    Step::Seek(p) => {
                        seek = Some(p);
                        break;
                    }
                    s @ (Step::Full | Step::Budget) => return b.finish(Some(&s)),
                }
            }
            start = match (seek, last) {
                (Some(p), _) => p,
                (None, Some(k)) if full_batch => {
                    let mut s = k.clone();
                    s.push(0x00);
                    s
                }
                _ => return b.finish(None),
            };
        }
    }

    /// Opens a kind-1 token and binds it to this request.
    fn open_list_token(
        &self,
        scope: &NamespaceScope,
        req: &ListObjects,
        token: &[u8],
        now: u64,
        binding: &Binding,
    ) -> Result<ContinuationPayload, NvStxError> {
        let expect = Expect {
            kind: TokenKind::ListContinuation,
            authority: AuthorityScope::Cluster(self.ports.cluster),
            scope: *scope,
            bucket: Some(req.bucket),
            scope_generation: req.ctx.endpoint_generation.get(),
            now_ms: now,
        };
        // SEAM-03 INV-MD-27: one refusal for every cause; a token cannot select a scope or another bucket
        let payload = self.sealer.open(&self.ports.ring, token, &expect)?;
        let p = md_token::decode_payload(md_token::TokenKind::ListContinuation, &payload)
            .map_err(|_| token_invalid())?;
        md_token::check_payload(
            &p,
            &Expected {
                sub_kind: Some(ListSubKind::ListObjectsV2),
                principal_hash: binding.principal_hash,
                query_fingerprint: binding.query_fingerprint,
            },
        )
        .map_err(|_| token_invalid())?;
        Ok(p)
    }

    /// The next page's kind-1 token: bucket-bound, `scope_generation` = the endpoint generation, expiring 24 h after
    /// trusted `now` (SEAM-03 §3.10 envelope fields).
    fn seal_list_token(
        &self,
        scope: &NamespaceScope,
        req: &ListObjects,
        now: u64,
        resume: Vec<u8>,
        resume_flags: ResumeFlags,
        binding: &Binding,
    ) -> Result<Vec<u8>, NvStxError> {
        let payload = md_token::encode_payload(
            md_token::TokenKind::ListContinuation,
            &ContinuationPayload {
                sub_kind: Some(ListSubKind::ListObjectsV2),
                principal_hash: binding.principal_hash,
                query_fingerprint: binding.query_fingerprint,
                resume,
                resume_flags,
                policy_generation: req.ctx.policy_generation.get(),
                snapshot_lease_id: None,
            },
        )
        .map_err(|_| error(err::ERR_INTERNAL))?;
        let header = TokenHeader {
            kind: TokenKind::ListContinuation,
            authority: AuthorityScope::Cluster(self.ports.cluster),
            scope: *scope,
            bucket: Some(req.bucket),
            scope_generation: req.ctx.endpoint_generation.get(),
            expires_at_ms: NonZeroU64::new(now.saturating_add(TOKEN_LIFETIME_MS))
                .ok_or_else(|| error(err::ERR_INTERNAL))?,
            sealing_key_id: 0,
        };
        // SEAM-03 INV-MD-27: a seal failure is ERR_INTERNAL, logged by the sealer with the key ID only
        self.sealer.seal(&self.ports.ring, &header, &payload, now)
    }
}

#[cfg(test)]
#[path = "lb_adapter_list_tests.rs"]
mod tests;
