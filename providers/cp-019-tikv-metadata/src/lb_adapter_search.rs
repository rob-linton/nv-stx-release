//! S4.2 slice c (WP-D3-02 task 1, first step): the SEAM-03 §3.11 search with one `KeyPrefix` filter over one bucket,
//! served over the broker protocol (OD-MD-09, `nv_stx_metadata::broker`) to nv-stx-agent's `POST /v1/search`.
//!
//! The order; every step before the snapshot refuses without a read:
//! 1. the peer role, taken from the socket by the host (`SO_PEERCRED`), never from the request: only
//!    `ServiceRole::Agent` (`AUZ_SERVICE_NOT_ASSIGNED`);
//! 2. decode (`ERR_MALFORMED_MESSAGE`);
//! 3. trusted time from the clock port (`AUZ_TIME_UNTRUSTED`);
//! 4. the namespace authority view held for the selected namespace;
//! 5. one snapshot: NsPolicy stripe 0; the principal's facts in the selected namespace (`Active` membership, homed in
//!    its tenant); the bucket by name through the catalog `0x02`; `s3:ListBucket` on it from the namespace's
//!    evaluator, with namespace membership only for that principal; then the cursor (kind 6, bound to the bucket, the
//!    namespace, its policy generation, the principal and the prefix) and the ObjectHead scan driven by
//!    `nv_stx_metadata::list`, within the §3.11 budget (50,000 examined heads or 500 ms);
//! 6. the page, its next cursor sealed.
//!
//! The selected namespace is a selection, never authority (INV-MD-02): it is admitted only through the principal's
//! membership read in this snapshot. Every failure of step 4 or 5 (no view, no membership, a foreign or absent
//! bucket, a denied decision) is one concealed `ERR_CONCEALED_NOT_FOUND`, so nothing tells whether a namespace or a
//! bucket exists (SEAM-14 INV-AUZ-18; XO ruling Q6, 8 November 2026).

use core::num::NonZeroU64;
use core::str::FromStr as _;
use std::time::Instant;

use nv_stx_auth::action::ActionId;
use nv_stx_auth::decision::{
    AuthzRequest, AuthzTarget, DecisionEffect, PolicySnapshot as AuthzSnapshot, choose_evaluator,
    resolve_evaluator,
};
use nv_stx_auth::s3cred::Clock;
use nv_stx_errors::{NvStxError, auz, err, md};
use nv_stx_metadata::authority::{
    BucketNameKey, IndexDefinitionKey, MdError, NamespaceKey as _, ObjectHeadKey, PolicyStripeKey,
    StripeScope,
};
use nv_stx_metadata::broker::{
    self, BrokerAnswer, BrokerOp, BrokerRequest, SearchHit, SearchKeyPrefix, SearchPage, Watermark,
};
use nv_stx_metadata::lb_adapter::MembershipFact;
use nv_stx_metadata::list::{self, HeadScan, IndexScan, Page, PageBuilder, Step};
use nv_stx_metadata::records::index::{
    FIELD_CONTENT_TYPE, IndexDefinition, IndexEntry, IndexState,
};
use nv_stx_metadata::records::publication::ObjectHead;
use nv_stx_metadata::token::{self as md_token, ContinuationPayload, Expected, ResumeFlags};
use nv_stx_types::id::{BucketId, PrincipalId};
use nv_stx_types::name::{BucketName, ObjectKey};
use nv_stx_types::principal::{AuthorityScope, PrincipalHome};
use nv_stx_types::token::{TokenHeader, TokenKind};
use nv_stx_types::topology::ServiceRole;
use nv_stx_types::{Cbe, NamespaceScope, PolicyGuardKey, PolicyGuardSet};

use super::resolve::{TOKEN_LIFETIME_MS, sha256};
use super::{
    EndpointDirectory, GuardStandIns, HolderDirectory, LbAdapter, PolicySnapshot, PolicyStateStore,
    ServiceAssignments, error, read_bucket, read_bucket_by_id, stored_facts, stripe_generation,
};
use crate::token_seal::{Expect, TokenRootRing};

/// The one concealed refusal of step 4 and 5.
pub(super) fn concealed() -> NvStxError {
    error(err::ERR_CONCEALED_NOT_FOUND)
}

/// What a kind-6 cursor of this request is bound to.
struct Binding {
    principal_hash: [u8; 32],
    query_fingerprint: [u8; 32],
}

/// The bucket a broker request names: a search's by name (with its catalog key), a list of indexes' by ID (ADMIN
/// `B/` routes).
pub(super) enum BucketSel<'a> {
    /// By name, through the catalog `0x02`.
    Name(&'a BucketName, Vec<u8>),
    /// By ID: the record `0x03`, then the same catalog read by its name, which must name this ID.
    Id(BucketId),
}

/// The admitted search: the bucket and the namespace policy generation the cursor binds to.
pub(super) struct Admitted {
    pub(super) bucket: BucketId,
    policy_generation: NonZeroU64,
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
    /// One broker request from a peer of `role` (the host's `SO_PEERCRED` admission), answered as encoded broker
    /// answer bytes: a page or a registered refusal code. Never an error: every failure is the refusal it maps to.
    pub async fn serve_broker(&self, role: ServiceRole, body: &[u8]) -> Vec<u8> {
        let answer = match self.broker_answer(role, body).await {
            Ok(a) => a,
            Err(e) => BrokerAnswer::Refused(e.code()),
        };
        broker::encode_answer(&answer).unwrap_or_else(|_| {
            // a page the search built within its bounds always encodes; the refusal of last resort
            broker::encode_answer(&BrokerAnswer::Refused(err::ERR_INTERNAL)).unwrap_or_default()
        })
    }

    async fn broker_answer(
        &self,
        role: ServiceRole,
        body: &[u8],
    ) -> Result<BrokerAnswer, NvStxError> {
        // SEAM-03 INV-MD-02: the peer's role is the socket's, never the request's; only the agent's management host
        if role != ServiceRole::Agent {
            return Err(error(auz::AUZ_SERVICE_NOT_ASSIGNED));
        }
        // SEAM-03 INV-MD-34: the fixed shape is checked before any read
        let req = broker::decode_request(body).map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?;
        match &req.op {
            BrokerOp::Search(search) => self.search(&req, search).await.map(BrokerAnswer::Page),
            BrokerOp::ListIndexes(l) => self.list_indexes(&req, l).await.map(BrokerAnswer::Indexes),
        }
    }

    /// §3.11 search, `KeyPrefix` over one bucket (module docs).
    async fn search(
        &self,
        req: &BrokerRequest,
        s: &SearchKeyPrefix,
    ) -> Result<SearchPage, NvStxError> {
        let scope = req.scope;
        // SEAM-14 OD-AUZ-05: a cursor's expiry is on trusted time, never the local wall clock
        let now = self
            .ports
            .clock
            .now_ms()
            .ok_or_else(|| error(auz::AUZ_TIME_UNTRUSTED))?;
        // SEAM-03 INV-MD-02 OD-MD-36: no view held for the selected namespace answers as no namespace (concealed)
        let Some(authority) = self.ports.guards.namespace_authority(&scope) else {
            return Err(concealed());
        };
        let name_key = BucketNameKey {
            name: s.bucket.as_str().as_bytes().to_vec(),
        }
        .encode_in(&scope)
        .map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?;
        let binding = Binding {
            principal_hash: sha256(req.principal.as_bytes()),
            // S4.2 (d): a cursor of a prefix-only search never opens an indexed one, or the reverse
            query_fingerprint: sha256(&match &s.content_type {
                Some(ct) => list::index_search_fingerprint_input(&s.key_prefix, ct),
                None => list::search_fingerprint_input(&s.key_prefix),
            }),
        };
        let mut snap = self.ports.store.snapshot().await?;
        let admitted = self
            .admit(
                &mut snap,
                &scope,
                &req.principal,
                BucketSel::Name(&s.bucket, name_key),
                &authority,
            )
            .await
            .inspect_err(|e| {
                if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH {
                    // an integrity failure names the code only: never a principal, bucket or key
                    tracing::error!(code = ?e.code(), "md.broker: search refused on malformed stored state");
                }
            })?;
        if let Some(ct) = &s.content_type {
            return self
                .indexed_search(&mut snap, &scope, &admitted, s, ct, now, &binding)
                .await
                .inspect_err(|e| {
                    if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH {
                        tracing::error!(code = ?e.code(), "md.broker: indexed search refused on malformed stored state");
                    }
                });
        }
        // SEAM-03 INV-MD-07: every bound extends the admitted bucket's head header under the admitted namespace
        let scan = HeadScan::new(&scope, &admitted.bucket)?;
        let range = scan.range(&s.key_prefix)?;
        let start = match &s.cursor {
            Some(t) => {
                let p = self.open_search_token(&scope, &admitted, t, now, &binding)?;
                scan.resume_start(&p.resume, p.resume_flags)?
            }
            None => range.start.clone(),
        };
        let start = start.max(range.start.clone());
        let page = search_page(&mut snap, &scan, s, start, range.end)
            .await
            .inspect_err(|e| {
                if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH {
                    tracing::error!(code = ?e.code(), "md.broker: search page refused on malformed stored state");
                }
            })?;
        let next = match page.resume {
            Some((resume, flags)) => {
                Some(self.seal_search_token(&scope, &admitted, now, resume, flags, &binding)?)
            }
            None => None,
        };
        Ok(SearchPage {
            hits: page
                .entries
                .into_iter()
                .map(|e| SearchHit {
                    key: e.key,
                    logical_length: e.logical_length,
                    etag: e.etag,
                    last_modified_ms: e.last_modified_ms,
                })
                .collect(),
            next,
            watermark: None,
        })
    }

    /// S4.2 (d): the search with a `content_type` filter, answered through the bucket's built-in `content_type`
    /// index in the admitted snapshot. The definition must be `Ready` (absent, `Building`, `Failed` or `Dropping`:
    /// `MD_INDEX_NOT_READY`, never a false-complete page; INV-MD-28). The entries of the value are scanned in key order
    /// (narrowed by the prefix); each entry is a hit only when its object's head names its generation as the current,
    /// listable version (an entry of an overwritten or deleted version is skipped, so a hit is never stale at the
    /// snapshot). The page carries the definition's watermark. Budget as the prefix search: [`list::SEARCH_SCAN_BUDGET`]
    /// examined entries or [`list::SEARCH_TIME_BUDGET_MS`].
    #[allow(clippy::too_many_arguments)]
    async fn indexed_search<Q: PolicySnapshot>(
        &self,
        snap: &mut Q,
        scope: &NamespaceScope,
        admitted: &Admitted,
        s: &SearchKeyPrefix,
        content_type: &str,
        now: u64,
        binding: &Binding,
    ) -> Result<SearchPage, NvStxError> {
        let dk = IndexDefinitionKey {
            bucket: admitted.bucket,
            field_id: FIELD_CONTENT_TYPE,
        }
        .encode_in(scope)?;
        let def = match snap.get(dk.clone()).await? {
            Some(v) => Some(crate::authority::decode_record::<IndexDefinition>(&dk, &v)?.record),
            None => None,
        };
        // SEAM-03 INV-MD-28: only a Ready index answers; every other state is refused, never a partial page
        let Some(def) = def.filter(|d| d.state == IndexState::Ready as u32) else {
            return Err(error(md::MD_INDEX_NOT_READY));
        };
        let Some(wm) = def.watermark else {
            // a Ready definition always carries its watermark (the body rules): a store fault
            return Err(error(md::MD_VALUE_MALFORMED));
        };
        // SEAM-03 INV-MD-07: every bound extends the admitted bucket's entry header for this value
        let scan = IndexScan::content_type(scope, &admitted.bucket, content_type)?;
        let range = scan.range(&s.key_prefix)?;
        let mut start = match &s.cursor {
            Some(t) => {
                let p = self.open_search_token(scope, admitted, t, now, binding)?;
                scan.resume_start(&p.resume, p.resume_flags)?
            }
            None => range.start.clone(),
        };
        if start < range.start {
            start = range.start.clone();
        }
        let began = Instant::now();
        let want = usize::from(s.page_size.get());
        let mut hits = Vec::new();
        let mut examined: u32 = 0;
        // the last examined entry, and whether the page stopped before the range's end (then it has a cursor)
        let mut resume: Option<Vec<u8>> = None;
        let mut stopped = false;
        'scan: loop {
            if start >= range.end {
                break;
            }
            // SEAM-03 INV-MD-08: the budget ends the page truncated (with a cursor), never an error
            if examined > 0
                && began.elapsed().as_millis() >= u128::from(list::SEARCH_TIME_BUDGET_MS)
            {
                stopped = true;
                break;
            }
            let batch = snap
                .scan(start.clone(), range.end.clone(), list::SCAN_BATCH)
                .await?;
            let full_batch = u32::try_from(batch.len()).unwrap_or(u32::MAX) >= list::SCAN_BATCH;
            for (k, v) in &batch {
                // SEAM-03 INV-MD-05: every scanned value passes the §3.5 owner check
                crate::authority::decode_record::<IndexEntry>(k, v)?;
                let (key, generation) = scan.entry_of(k)?;
                examined = examined.saturating_add(1);
                let object =
                    ObjectKey::from_wire_bytes(&key).map_err(|_| error(md::MD_VALUE_MALFORMED))?;
                let hk = ObjectHeadKey {
                    bucket: admitted.bucket,
                    key: object,
                }
                .encode_in(scope)?;
                if let Some(hv) = snap.get(hk.clone()).await? {
                    let head = crate::authority::decode_record::<ObjectHead>(&hk, &hv)?.record;
                    if head.current.as_slice() == generation.as_bytes().as_slice()
                        && let Some((logical_length, etag, last_modified_ms)) =
                            list::visible(&head)?
                    {
                        hits.push(SearchHit {
                            key,
                            logical_length,
                            etag,
                            last_modified_ms,
                        });
                    }
                }
                if hits.len() >= want || examined >= list::SEARCH_SCAN_BUDGET {
                    resume = Some(scan.resume_of(k)?);
                    stopped = true;
                    break 'scan;
                }
            }
            match batch.last() {
                Some((k, _)) if full_batch => {
                    let mut n = k.clone();
                    n.push(0x00);
                    // the time budget may stop the next turn: resume after the last examined entry
                    resume = Some(scan.resume_of(k)?);
                    start = n;
                }
                _ => break,
            }
        }
        // a page stopped by its size or budget resumes after its last examined entry; a page that reached the end has
        // no cursor (when a full page ends exactly at the range's end, the next page is empty)
        let next = match resume {
            Some(r) if stopped => Some(self.seal_search_token(
                scope,
                admitted,
                now,
                r,
                ResumeFlags {
                    exclusive: true,
                    after_common_prefix: false,
                },
                binding,
            )?),
            _ => None,
        };
        Ok(SearchPage {
            hits,
            next,
            watermark: Some(Watermark {
                snapshot_ts: wm.snapshot_ts,
                frontier: wm.frontier,
            }),
        })
    }

    /// Step 5's admission, in the search's own snapshot: stripe 0, the principal's membership, the bucket and the
    /// `s3:ListBucket` decision. Every refusal is the one concealed answer. The list of a bucket's indexes is admitted
    /// by the same function (its bucket by ID, read after the membership as a name is), so both answer a denied,
    /// foreign or absent bucket alike.
    pub(super) async fn admit<Q: PolicySnapshot>(
        &self,
        snap: &mut Q,
        scope: &NamespaceScope,
        principal: &PrincipalId,
        bucket: BucketSel<'_>,
        authority: &super::NamespaceAuthorityStandIn,
    ) -> Result<Admitted, NvStxError> {
        // SEAM-03 INV-MD-16: NsPolicy stripe 0 is structural; a namespace without it is not served (concealed)
        let Some(stripe0) = stripe_generation(
            snap,
            scope,
            PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe: 0,
            },
        )
        .await?
        else {
            return Err(concealed());
        };
        // SEAM-14 INV-AUZ-13: the session's principal acts in a namespace only as an Active member of it, homed in its
        // tenant (the stored OD-MD-24 (a) mirror row first, then the stand-in, as LookupCredential reads it)
        let facts = match stored_facts(snap, scope, principal).await {
            Ok(Some(f)) => Some(f),
            Ok(None) => self.ports.guards.principal_facts(scope, principal),
            Err(e)
                if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH =>
            {
                tracing::warn!(code = ?e.code(), "md.broker: principal mirror row refused; search concealed");
                None
            }
            Err(e) => return Err(e),
        };
        let Some(facts) = facts.filter(|f| {
            f.facts.membership == MembershipFact::Active
                && match f.facts.home {
                    PrincipalHome::Tenant(t) => t == scope.tenant,
                    PrincipalHome::System => true,
                }
        }) else {
            return Err(concealed());
        };
        // SEAM-03 INV-MD-05: a name or an ID of another namespace is not under this namespace's key; the same answer as
        // none
        let found = match bucket {
            BucketSel::Name(name, name_key) => {
                read_bucket(snap, scope, name.as_str().as_bytes(), name_key)
                    .await?
                    .map(|(bucket, policy, _versioning)| (bucket, policy))
            }
            BucketSel::Id(id) => read_bucket_by_id(snap, scope, id).await?,
        };
        let Some((bucket, policy)) = found else {
            return Err(concealed());
        };
        let bucket_id = bucket.context.bucket;
        let target = AuthzTarget::Bucket(bucket_id);
        let choice = choose_evaluator(Some(&authority.authz_selection.to_cbe_vec()))
            .map_err(|_| error(md::MD_VALUE_MALFORMED))?;
        // SEAM-14 INV-AUZ-62: a selected provider with no admitted instance on this host denies (503), never owner-only;
        // the broker has no CP-018 port yet
        let evaluator = resolve_evaluator(&choice, |_| None).map_err(|_| {
            tracing::warn!(
                "md.broker: the namespace's authorization provider is not admitted here"
            );
            error(auz::AUZ_EVALUATOR_UNAVAILABLE)
        })?;
        let action = ActionId::from_str("s3:ListBucket").map_err(|_| error(err::ERR_INTERNAL))?;
        let policy_generation = nv_stx_types::generation::PolicyGeneration::new(stripe0.get())
            .ok_or_else(|| error(md::MD_VALUE_MALFORMED))?;
        let decision = evaluator
            .evaluate(
                &AuthzRequest {
                    scope: *scope,
                    principal: *principal,
                    action,
                    target,
                },
                &AuthzSnapshot {
                    scope: *scope,
                    bucket: Some(bucket_id),
                    policy_generation,
                    bucket_owner: Some(bucket.owner),
                    namespace_owner: self.ports.guards.namespace_owner(scope),
                    bucket_policy: Some((
                        policy.generation.get(),
                        policy.document.unwrap_or_default(),
                    )),
                    // SEAM-14 INV-AUZ-62: membership only for this principal, confirmed in this snapshot
                    namespace_member: Some(*principal),
                    // SEAM-14 INV-AUZ-62: the guards the evaluator consumes, as read in this snapshot; an absent
                    // tenant mirror leaves the set incomplete, and the evaluator then denies (never a guess)
                    guards: PolicyGuardSet::new(
                        [
                            Some((PolicyGuardKey::NsPolicy { stripe: 0 }, stripe0)),
                            Some((
                                PolicyGuardKey::PrincipalMirror {
                                    principal: *principal,
                                },
                                facts.mirror_generation,
                            )),
                            self.ports
                                .guards
                                .tenant_mirror(scope)
                                .map(|g| (PolicyGuardKey::TenantMirror, g)),
                            Some((
                                PolicyGuardKey::BucketPolicy { bucket: bucket_id },
                                policy.generation,
                            )),
                        ]
                        .into_iter()
                        .flatten()
                        .collect(),
                    )
                    .map_err(|_| error(err::ERR_INTERNAL))?,
                },
            )
            .map_err(|_| error(auz::AUZ_EVALUATOR_UNAVAILABLE))?;
        match decision.effect {
            DecisionEffect::Allow => Ok(Admitted {
                bucket: bucket_id,
                policy_generation: stripe0,
            }),
            // SEAM-14 INV-AUZ-18: a denied bucket answers as an absent one (and so does any effect but Allow)
            _ => Err(concealed()),
        }
    }

    /// Opens a kind-6 cursor and binds it to this search.
    fn open_search_token(
        &self,
        scope: &NamespaceScope,
        admitted: &Admitted,
        token: &[u8],
        now: u64,
        binding: &Binding,
    ) -> Result<ContinuationPayload, NvStxError> {
        let expect = Expect {
            kind: TokenKind::SearchCursor,
            authority: AuthorityScope::Cluster(self.ports.cluster),
            scope: *scope,
            bucket: Some(admitted.bucket),
            scope_generation: admitted.policy_generation.get(),
            now_ms: now,
        };
        // SEAM-03 INV-MD-27: one refusal for every cause; a cursor cannot select a scope or another bucket
        let invalid = || error(md::MD_TOKEN_INVALID);
        let payload = self.sealer.open(&self.ports.ring, token, &expect)?;
        let p = md_token::decode_payload(md_token::TokenKind::SearchCursor, &payload)
            .map_err(|_| invalid())?;
        md_token::check_payload(
            &p,
            &Expected {
                sub_kind: None,
                principal_hash: binding.principal_hash,
                query_fingerprint: binding.query_fingerprint,
            },
        )
        .map_err(|_| invalid())?;
        Ok(p)
    }

    /// The next page's kind-6 cursor: bucket-bound, `scope_generation` = the namespace policy generation, expiring
    /// 24 h after trusted `now`.
    fn seal_search_token(
        &self,
        scope: &NamespaceScope,
        admitted: &Admitted,
        now: u64,
        resume: Vec<u8>,
        resume_flags: ResumeFlags,
        binding: &Binding,
    ) -> Result<Vec<u8>, NvStxError> {
        let payload = md_token::encode_payload(
            md_token::TokenKind::SearchCursor,
            &ContinuationPayload {
                sub_kind: None,
                principal_hash: binding.principal_hash,
                query_fingerprint: binding.query_fingerprint,
                resume,
                resume_flags,
                policy_generation: admitted.policy_generation.get(),
                snapshot_lease_id: None,
            },
        )
        .map_err(|_| error(err::ERR_INTERNAL))?;
        let header = TokenHeader {
            kind: TokenKind::SearchCursor,
            authority: AuthorityScope::Cluster(self.ports.cluster),
            scope: *scope,
            bucket: Some(admitted.bucket),
            scope_generation: admitted.policy_generation.get(),
            expires_at_ms: NonZeroU64::new(now.saturating_add(TOKEN_LIFETIME_MS))
                .ok_or_else(|| error(err::ERR_INTERNAL))?,
            sealing_key_id: 0,
        };
        // SEAM-03 INV-MD-27: a seal failure is ERR_INTERNAL, logged by the sealer with the key ID only
        self.sealer.seal(&self.ports.ring, &header, &payload, now)
    }
}

/// The heads of `[start, end)` at the snapshot's timestamp, in batches, into one page of at most `page_size` hits,
/// stopped by the §3.11 budget: [`list::SEARCH_SCAN_BUDGET`] examined heads, or [`list::SEARCH_TIME_BUDGET_MS`]
/// between batches once a head was examined (so a stopped page always has a position to resume from).
async fn search_page<Q: PolicySnapshot>(
    snap: &mut Q,
    scan: &HeadScan,
    s: &SearchKeyPrefix,
    mut start: Vec<u8>,
    end: Vec<u8>,
) -> Result<Page, MdError> {
    let began = Instant::now();
    let mut b = PageBuilder::new(scan, &s.key_prefix, b"", s.page_size.get())
        .with_limits(list::SEARCH_SCAN_BUDGET, list::SEARCH_ITEMS_BUDGET);
    loop {
        if start >= end {
            return b.finish(None);
        }
        // SEAM-03 INV-MD-08: the time budget ends the page truncated, never an error and never a false-complete page
        if b.examined() > 0
            && began.elapsed().as_millis() >= u128::from(list::SEARCH_TIME_BUDGET_MS)
        {
            return b.finish(Some(&Step::Budget));
        }
        let batch = snap
            .scan(start.clone(), end.clone(), list::SCAN_BATCH)
            .await?;
        let full_batch = u32::try_from(batch.len()).unwrap_or(u32::MAX) >= list::SCAN_BATCH;
        let mut last = None;
        for (k, v) in &batch {
            // SEAM-03 INV-MD-05: every scanned value passes the §3.5 owner check, as a point read's does
            let head = crate::authority::decode_record::<ObjectHead>(k, v)?.record;
            match b.offer(k, list::visible(&head)?)? {
                Step::Next => last = Some(k),
                // no delimiter, so no common prefix and no seek
                Step::Seek(_) => return Err(MdError::builder(err::ERR_INTERNAL).build()),
                st @ (Step::Full | Step::Budget) => return b.finish(Some(&st)),
            }
        }
        start = match last {
            Some(k) if full_batch => {
                let mut n = k.clone();
                n.push(0x00);
                n
            }
            _ => return b.finish(None),
        };
    }
}

#[cfg(test)]
#[path = "lb_adapter_search_tests.rs"]
mod tests;
