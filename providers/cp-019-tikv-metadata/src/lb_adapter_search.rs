//! S4.2 slice c (WP-D3-02 task 1, first step): the SEAM-03 §3.11 search with one `KeyPrefix` filter over one bucket,
//! served over the broker protocol (OD-MD-09, `nv_stx_metadata::broker`) to nv-stx-agent's `POST /v1/search`.
//!
//! The order; every step before the snapshot refuses without a read:
//! 1. the peer role, taken from the socket by the host (`SO_PEERCRED`), never from the request: only
//!    `ServiceRole::Agent` (`AUZ_SERVICE_NOT_ASSIGNED`);
//! 2. decode (`ERR_MALFORMED_MESSAGE`); the scope-free meta-health read (OQ-D0-17 (B) slice 1) is answered here from
//!    `crate::meta_health` and takes none of the steps below;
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
//!
//! **Per-hit authorization, counts and facets** (S4.2 slice f; SEAM-03 INV-MD-29, CT-MD-21):
//! - Every visible head is a candidate. Each is decided `s3:GetObject` on `AuthzTarget::Object(bucket, key)` by the
//!   evaluator, policy snapshot and guards the admission used, in process with no read. A candidate decided anything
//!   but Allow is dropped exactly as an invisible head is: it is never returned, counted or faceted, and nothing about
//!   it is reported.
//! - `next` is set only when one more authorized hit exists: the page stops on [`Step::Full`], which the builder gives
//!   only when an authorized hit arrives after `page_size` of them; then `next` resumes after the last returned hit. The
//!   range's end with no further authorized hit gives no `next`.
//! - **The count and the facets cover the whole query on every page; the cursor moves only the hits and `next`**
//!   (XO ruling, 9 November 2026). `want_count`, or any facet, extends the scan past the page to the range's end, then
//!   over the range before the cursor (from the range's start to the cursor's resume point; empty on the first page),
//!   over the same candidates: `count` is the authorized hits of the whole range; a facet counts their current
//!   version's `content_type` (batched version reads, same snapshot), at most 100 values, most frequent first, ties by
//!   value. `exact` is true only when the scan covered the whole range, both parts, inside the budget; a facet is also
//!   not exact when it saw more than 100 values. v1 serves the facet field `content_type` only; any other name is
//!   `ERR_FEATURE_DISABLED`, refused from the request alone before any read.
//! - **The budget covers both parts.** The §3.11 budget (50,000 examined heads, or 500 ms checked between batches) is
//!   one budget per page over everything the page scans: on a later page that now includes the range before the
//!   cursor. The page's own part is scanned first, so its hits always get the budget first and a later page always
//!   makes progress; the range before the cursor gets what is left. A page whose scan runs out of budget, in either
//!   part, answers `exact = false` with the hits counted so far, never a smaller exact number. Every page of one query
//!   examines the same range at its own snapshot, so a count page 1 answers exact is answered the same on the later
//!   pages while the bucket is unchanged.
//! - So, inside the budget, the answer is a function of the authorized hits alone: removing every object a caller may
//!   not read changes no page, `next`, count, facet or `exact` that caller sees.
//! - **Named residual:** the budget counts every examined head, the denied ones too, because a head is examined before
//!   it can be decided. A range whose denied heads bring the scan to the budget therefore ends it early: `exact = false`
//!   and, when the page itself was ended by the budget, a `next` resuming after the last examined head (inside the
//!   sealed, opaque cursor, which names no key to the caller). The caller learns that the range holds many heads, never
//!   which keys, how many of them or their values.
//!
//! **Indexed search** (S4.2 (d)): with a `content_type` filter the scan runs over the bucket's built-in index entries
//! of that value instead of the heads, only through a `Ready` definition (`MD_INDEX_NOT_READY` otherwise, INV-MD-28).
//! An entry is a candidate only when its object's head names the entry's generation as current and listable; every
//! rule above (the per-hit recheck, `next`, the count, the facets, the budget, now over examined entries) applies
//! unchanged, and the page carries the index watermark.
//!
//! **Size-range search** (S4.2 (h)): with a `size_range` (inclusive, at least one bound) the scan runs over the
//! built-in `size` index's entries of sizes `min..=max`, in (size, key) order, so `next` resumes after (size, key); the
//! key prefix filters each entry (an entry outside it is examined, never a candidate). The indexed-search rules apply
//! unchanged. One index per query: `content_type` with `size_range` is `ERR_FEATURE_DISABLED` from the request alone,
//! before any read.

use core::num::NonZeroU64;
use core::str::FromStr as _;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use nv_stx_auth::action::ActionId;
use nv_stx_auth::decision::{
    AuthorizationEvaluator, AuthzRequest, AuthzTarget, DecisionEffect,
    PolicySnapshot as AuthzSnapshot, choose_evaluator, resolve_evaluator,
};
use nv_stx_auth::s3cred::Clock;
use nv_stx_errors::{NvStxError, auz, err, md};
use nv_stx_metadata::authority::{
    BucketNameKey, IndexDefinitionKey, MdError, NamespaceKey as _, ObjectHeadKey, ObjectVersionKey,
    PolicyStripeKey, StripeScope,
};
use nv_stx_metadata::broker::{
    self, BrokerAnswer, BrokerCall, BrokerOp, BrokerRequest, CountResult, FACET_VALUES_MAX,
    FacetResult, FacetValue, SearchHit, SearchKeyPrefix, SearchPage, Watermark,
};
use nv_stx_metadata::lb_adapter::MembershipFact;
use nv_stx_metadata::list::{self, HeadScan, IndexScan, Page, PageBuilder, Step};
use nv_stx_metadata::records::index::{
    FIELD_CONTENT_TYPE, FIELD_SIZE, IndexDefinition, IndexEntry, IndexState,
};
use nv_stx_metadata::records::publication::{ObjectHead, ObjectVersion};
use nv_stx_metadata::token::{self as md_token, ContinuationPayload, Expected, ResumeFlags};
use nv_stx_types::id::{BucketId, InternalGenerationId, PrincipalId};
use nv_stx_types::name::{BucketName, ObjectKey};
use nv_stx_types::principal::{AuthorityScope, PrincipalHome};
use nv_stx_types::token::{TokenHeader, TokenKind};
use nv_stx_types::topology::ServiceRole;
use nv_stx_types::{Cbe, NamespaceScope, PolicyGuardKey, PolicyGuardSet};

use super::resolve::{TOKEN_LIFETIME_MS, sha256};
use super::{
    EndpointDirectory, GuardStandIns, HolderDirectory, LbAdapter, PolicySnapshot, PolicyStateStore,
    ServiceAssignments, error, read_bucket, read_bucket_by_id, read_records, stored_facts,
    stripe_generation,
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

/// The admitted search: the bucket, the namespace policy generation the cursor binds to, and the per-hit decision.
pub(super) struct Admitted {
    pub(super) bucket: BucketId,
    policy_generation: NonZeroU64,
    hits: HitAuthz,
    /// (S4.7 folder ACL slice C) the bucket record's `folders_ever`, read in the admitting snapshot: a search in a
    /// bucket that ever had a folder is refused until per-hit folder filtering (slice D, OD-AUZ-11)
    folders_ever: bool,
}

/// The one facet field v1 serves (SEAM-03 §3.11 field 1).
const FACET_CONTENT_TYPE: &str = "content_type";

/// The index filter of one search: one per query (S4.2 (d), (h)).
#[derive(Clone, Copy)]
enum IndexQuery<'a> {
    /// The built-in `content_type` index, one value.
    ContentType(&'a str),
    /// The built-in `size` index, sizes `min..=max`.
    Size { min: u64, max: u64 },
}

/// The most distinct facet values one scan tracks: past it a new value is not counted and the facet is not exact
/// (bounds the scan's memory at about 10 MiB of 1 KiB values).
const FACET_TRACKED_MAX: usize = 10_000;

/// `s3:GetObject` on each candidate hit, decided by the evaluator, policy snapshot and guards of the admission
/// (SEAM-03 INV-MD-29): in process, no read.
struct HitAuthz {
    evaluator: Arc<dyn AuthorizationEvaluator>,
    snapshot: AuthzSnapshot,
    scope: NamespaceScope,
    principal: PrincipalId,
    bucket: BucketId,
    action: ActionId,
}

impl HitAuthz {
    /// Whether the caller may read object `key` of the admitted bucket.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a stored key that is not an object key; `AUZ_EVALUATOR_UNAVAILABLE` when the evaluator
    /// gives no decision (the whole search fails closed).
    fn allows(&self, key: &[u8]) -> Result<bool, MdError> {
        let key = ObjectKey::from_wire_bytes(key).map_err(|_| error(md::MD_VALUE_MALFORMED))?;
        let decision = self
            .evaluator
            .evaluate(
                &AuthzRequest {
                    scope: self.scope,
                    principal: self.principal,
                    action: self.action.clone(),
                    target: AuthzTarget::Object(self.bucket, key),
                },
                &self.snapshot,
            )
            .map_err(|_| error(auz::AUZ_EVALUATOR_UNAVAILABLE))?;
        // SEAM-14 INV-AUZ-18: any effect but Allow drops the hit, as an absent one
        Ok(matches!(decision.effect, DecisionEffect::Allow))
    }
}

/// What the scan gathers past the page: the authorized hits and their `content_type` values.
#[derive(Default)]
struct Window {
    count: u64,
    values: BTreeMap<Vec<u8>, u64>,
    /// A value was not tracked ([`FACET_TRACKED_MAX`]).
    overflowed: bool,
}

impl Window {
    fn value(&mut self, v: Vec<u8>) {
        if let Some(n) = self.values.get_mut(&v) {
            *n = n.saturating_add(1);
        } else if self.values.len() < FACET_TRACKED_MAX {
            self.values.insert(v, 1);
        } else {
            self.overflowed = true;
        }
    }

    /// The facet: at most 100 values, most frequent first, ties by value.
    fn facet(&self, field: &str, scan_exact: bool) -> FacetResult {
        let mut all: Vec<(&Vec<u8>, u64)> = self.values.iter().map(|(v, n)| (v, *n)).collect();
        all.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let full = all.len() > FACET_VALUES_MAX || self.overflowed;
        FacetResult {
            field: field.to_owned(),
            values: all
                .into_iter()
                .take(FACET_VALUES_MAX)
                .map(|(v, n)| FacetValue {
                    value: v.clone(),
                    count: n,
                })
                .collect(),
            exact: scan_exact && !full,
        }
    }
}

/// One search scan's result.
struct Found {
    page: Page,
    window: Window,
    /// The scan covered the whole range, the part before the cursor included, inside the budget.
    exact: bool,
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
        let req = match broker::decode_call(body).map_err(|_| error(err::ERR_MALFORMED_MESSAGE))? {
            BrokerCall::Scoped(r) => *r,
            // OQ-D0-17 (B) slice 1: no scope, no record read; PD's view through CP-019's own link
            BrokerCall::MetaHealth(_) => return self.meta_health().await.map(BrokerAnswer::Health),
            // OQ-D0-17 (B) slice 3: one roll action on one member, executed against PD with CP-019's own link
            BrokerCall::MetaRoll(r) => return self.meta_roll(r).await.map(BrokerAnswer::Roll),
        };
        match &req.op {
            BrokerOp::Search(search) => self.search(&req, search).await.map(BrokerAnswer::Page),
            BrokerOp::ListIndexes(l) => self.list_indexes(&req, l).await.map(BrokerAnswer::Indexes),
            BrokerOp::CountVersions(c) => {
                self.count_versions(&req, c).await.map(BrokerAnswer::Counts)
            }
        }
    }

    /// The meta-health read (OQ-D0-17 (B) slice 1, `crate::meta_health`): the source's blocking read off the runtime's
    /// workers, within [`crate::meta_health::READ_BUDGET`]. No source wired is `ERR_FEATURE_DISABLED`; a read past its
    /// budget `MD_DEADLINE`; every failure its error, never a view.
    async fn meta_health(&self) -> Result<nv_stx_metadata::broker::MetaHealth, NvStxError> {
        let Some(source) = self.meta_health.clone() else {
            return Err(error(err::ERR_FEATURE_DISABLED));
        };
        let budget = crate::meta_health::READ_BUDGET;
        let deadline = std::time::Instant::now() + budget;
        let read = tokio::task::spawn_blocking(move || source.read_by(deadline));
        // the blocking read keeps its own deadline; this bound only stops waiting for a thread that overran it
        match tokio::time::timeout(budget + std::time::Duration::from_millis(100), read).await {
            Ok(Ok(view)) => view,
            Ok(Err(_)) => Err(error(err::ERR_INTERNAL)),
            Err(_) => Err(error(md::MD_DEADLINE)),
        }
    }

    /// The member-roll call (OQ-D0-17 (B) slice 3, `crate::meta_health` "Roll"), as [`Self::meta_health`]: off the
    /// runtime's workers within [`crate::meta_health::READ_BUDGET`]; no source is `ERR_FEATURE_DISABLED`, and every
    /// failure is its error, never a state.
    async fn meta_roll(
        &self,
        req: nv_stx_metadata::broker::MetaRollRequest,
    ) -> Result<nv_stx_metadata::broker::RollState, NvStxError> {
        let Some(source) = self.meta_health.clone() else {
            return Err(error(err::ERR_FEATURE_DISABLED));
        };
        let budget = crate::meta_health::READ_BUDGET;
        let deadline = std::time::Instant::now() + budget;
        let run = tokio::task::spawn_blocking(move || source.roll_by(&req, deadline));
        match tokio::time::timeout(budget + std::time::Duration::from_millis(100), run).await {
            Ok(Ok(state)) => state,
            Ok(Err(_)) => Err(error(err::ERR_INTERNAL)),
            Err(_) => Err(error(md::MD_DEADLINE)),
        }
    }

    /// §3.11 search, `KeyPrefix` over one bucket (module docs).
    async fn search(
        &self,
        req: &BrokerRequest,
        s: &SearchKeyPrefix,
    ) -> Result<SearchPage, NvStxError> {
        let scope = req.scope;
        // SEAM-03 INV-MD-34: a facet field v1 does not serve is refused from the request alone, before any read
        if s.facets.iter().any(|f| f != FACET_CONTENT_TYPE) {
            return Err(error(err::ERR_FEATURE_DISABLED));
        }
        // SEAM-03 INV-MD-34: one index per query (S4.2 (h)); both index filters at once are refused the same way
        let query = match (&s.content_type, &s.size_range) {
            (Some(_), Some(_)) => return Err(error(err::ERR_FEATURE_DISABLED)),
            (Some(ct), None) => Some(IndexQuery::ContentType(ct)),
            (None, Some(r)) => {
                let (min, max) = r.bounds();
                Some(IndexQuery::Size { min, max })
            }
            (None, None) => None,
        };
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
            // S4.2 (d), (h): a cursor of one search kind (or one filter value) never opens another
            query_fingerprint: sha256(&match &query {
                Some(IndexQuery::ContentType(ct)) => {
                    list::index_search_fingerprint_input(&s.key_prefix, ct)
                }
                Some(IndexQuery::Size { min, max }) => {
                    list::size_search_fingerprint_input(&s.key_prefix, *min, *max)
                }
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
                "s3:ListBucket",
            )
            .await
            .inspect_err(|e| {
                if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH {
                    // an integrity failure names the code only: never a principal, bucket or key
                    tracing::error!(code = ?e.code(), "md.broker: search refused on malformed stored state");
                }
            })?;
        // SEAM-14 INV-AUZ-18: (S4.7 folder ACL slice C) hits are filtered by the product layer only, so a bucket that
        // ever had a folder is not searched until per-hit folder filtering (slice D, OD-AUZ-11), fail closed. The refusal
        // comes after admission, so a denied or absent bucket still answers concealed (no folder-bucket oracle)
        if admitted.folders_ever {
            tracing::debug!("md.broker: a search of a bucket with folder security; refused");
            return Err(error(err::ERR_FEATURE_DISABLED));
        }
        if let Some(q) = query {
            return self
                .indexed_search(&mut snap, &scope, &admitted, s, q, now, &binding)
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
        let found = search_page(
            &mut snap,
            &scan,
            s,
            range.start,
            start,
            range.end,
            &ScanLimits {
                heads: self.search_scan_budget,
                authz: &admitted.hits,
                scope: &scope,
                bucket: admitted.bucket,
            },
        )
        .await
        .inspect_err(|e| {
            if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH {
                tracing::error!(code = ?e.code(), "md.broker: search page refused on malformed stored state");
            }
        })?;
        let next = match found.page.resume {
            Some((resume, flags)) => {
                Some(self.seal_search_token(&scope, &admitted, now, resume, flags, &binding)?)
            }
            None => None,
        };
        Ok(SearchPage {
            hits: found
                .page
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
            // SEAM-03 INV-MD-29: the count and the facets are over the authorized hits only
            count: s.want_count.then_some(CountResult {
                value: found.window.count,
                exact: found.exact,
            }),
            facets: s
                .facets
                .iter()
                .map(|f| found.window.facet(f, found.exact))
                .collect(),
        })
    }

    /// S4.2 (d), (h): the search with an index filter, answered through the bucket's built-in index of that field in
    /// the admitted snapshot: `content_type` (one value, in key order, narrowed by the prefix) or `size` (an inclusive
    /// range, in (size, key) order, the prefix a per-entry filter). The definition must be `Ready` (absent,
    /// `Building`, `Failed` or `Dropping`: `MD_INDEX_NOT_READY`, never a false-complete page; INV-MD-28). Each entry is
    /// a candidate only when its object's head names its generation as the current, listable version (an entry of an
    /// overwritten or deleted version is skipped, so a hit is never stale at the snapshot), and a hit only when the
    /// caller may `s3:GetObject` it (INV-MD-29, as the prefix search). `next`, the count, the facets and the budget
    /// follow the prefix search (module docs, [`index_page`]); the page carries the definition's watermark.
    #[allow(clippy::too_many_arguments)]
    async fn indexed_search<Q: PolicySnapshot>(
        &self,
        snap: &mut Q,
        scope: &NamespaceScope,
        admitted: &Admitted,
        s: &SearchKeyPrefix,
        query: IndexQuery<'_>,
        now: u64,
        binding: &Binding,
    ) -> Result<SearchPage, NvStxError> {
        let dk = IndexDefinitionKey {
            bucket: admitted.bucket,
            field_id: match query {
                IndexQuery::ContentType(_) => FIELD_CONTENT_TYPE,
                IndexQuery::Size { .. } => FIELD_SIZE,
            },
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
        // SEAM-03 INV-MD-07: every bound extends the admitted bucket's entry header for this field (and value)
        let scan = match query {
            IndexQuery::ContentType(ct) => IndexScan::content_type(scope, &admitted.bucket, ct)?,
            IndexQuery::Size { min, max } => {
                IndexScan::size_range(scope, &admitted.bucket, min, max)?
            }
        };
        let range = scan.range(&s.key_prefix)?;
        let start = match &s.cursor {
            Some(t) => {
                let p = self.open_search_token(scope, admitted, t, now, binding)?;
                scan.resume_start(&p.resume, p.resume_flags)?
            }
            None => range.start.clone(),
        };
        let start = start.max(range.start.clone());
        let found = index_page(
            snap,
            &scan,
            s,
            range.start,
            start,
            range.end,
            &ScanLimits {
                heads: self.search_scan_budget,
                authz: &admitted.hits,
                scope,
                bucket: admitted.bucket,
            },
        )
        .await?;
        // a page stopped by one more authorized hit or by the budget resumes after its last returned hit or examined
        // entry; a page that reached the range's end has no cursor
        let next = match found.resume {
            Some(r) => Some(self.seal_search_token(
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
            None => None,
        };
        Ok(SearchPage {
            hits: found.hits,
            next,
            watermark: Some(Watermark {
                snapshot_ts: wm.snapshot_ts,
                frontier: wm.frontier,
            }),
            // SEAM-03 INV-MD-29: the count and the facets are over the authorized hits only
            count: s.want_count.then_some(CountResult {
                value: found.window.count,
                exact: found.exact,
            }),
            facets: s
                .facets
                .iter()
                .map(|f| found.window.facet(f, found.exact))
                .collect(),
        })
    }

    /// Step 5's admission, in the search's own snapshot: stripe 0, the principal's membership, the bucket and the
    /// `s3:ListBucket` decision. Every refusal is the one concealed answer. The list of a bucket's indexes is admitted
    /// by the same function (its bucket by ID, read after the membership as a name is), so both answer a denied,
    /// foreign or absent bucket alike. `action` is the decision's bucket action: `s3:ListBucket` for both of those, and
    /// `s3:ListBucketVersions` for a bucket's version counts (S4.2 C1).
    pub(super) async fn admit<Q: PolicySnapshot>(
        &self,
        snap: &mut Q,
        scope: &NamespaceScope,
        principal: &PrincipalId,
        bucket: BucketSel<'_>,
        authority: &super::NamespaceAuthorityStandIn,
        action: &'static str,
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
        let Some(facts) = active_member(snap, scope, principal, &self.ports.guards).await? else {
            return Err(concealed());
        };
        // SEAM-03 INV-MD-05: a name or an ID of another namespace is not under this namespace's key; the same answer as
        // none
        let found = match bucket {
            BucketSel::Name(name, name_key) => {
                read_bucket(snap, scope, name.as_str().as_bytes(), name_key)
                    .await?
                    .map(|(bucket, policy, _versioning, folders_ever)| {
                        (bucket, policy, folders_ever)
                    })
            }
            BucketSel::Id(id) => read_bucket_by_id(snap, scope, id).await?,
        };
        let Some((bucket, policy, folders_ever)) = found else {
            return Err(concealed());
        };
        let bucket_id = bucket.context.bucket;
        let ProductDecided {
            effect,
            evaluator,
            snapshot,
        } = product_decide(
            self.authz_providers.as_ref(),
            &self.ports.guards,
            authority,
            ProductAsk {
                scope,
                principal,
                facts: &facts,
                stripe0,
                bucket: bucket_id,
                owner: bucket.owner,
                policy,
                action,
                target: AuthzTarget::Bucket(bucket_id),
            },
        )?;
        match effect {
            DecisionEffect::Allow => Ok(Admitted {
                bucket: bucket_id,
                policy_generation: stripe0,
                // SEAM-03 INV-MD-29: every hit is rechecked against the same evaluator, snapshot and guards
                hits: HitAuthz {
                    evaluator,
                    snapshot,
                    scope: *scope,
                    principal: *principal,
                    bucket: bucket_id,
                    action: ActionId::from_str("s3:GetObject")
                        .map_err(|_| error(err::ERR_INTERNAL))?,
                },
                folders_ever,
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

/// What bounds and decides one search scan.
struct ScanLimits<'a> {
    /// The heads the scan may examine (the §3.11 budget, [`list::SEARCH_SCAN_BUDGET`]).
    heads: u32,
    /// The per-hit decision.
    authz: &'a HitAuthz,
    scope: &'a NamespaceScope,
    bucket: BucketId,
}

/// SEAM-14 INV-AUZ-13: `principal`'s facts when it is an Active member of `scope`'s namespace, homed in its tenant (or a
/// system home), read in this snapshot: the stored OD-MD-24 (a) mirror row first, then the stand-in, as
/// `LookupCredential` reads it. `None` for anything else, including a mirror row that fails its decode or §3.5 owner
/// check (logged). Search's admission and a derived output's product decision ([`super::exec_reads::read_job_facts`]).
///
/// # Errors
/// The store's failure class.
pub(super) async fn active_member<Q: PolicySnapshot, G: GuardStandIns>(
    snap: &mut Q,
    scope: &NamespaceScope,
    principal: &PrincipalId,
    guards: &G,
) -> Result<Option<super::FencedFacts>, MdError> {
    let facts = match stored_facts(snap, scope, principal).await {
        Ok(Some(f)) => Some(f),
        Ok(None) => guards.principal_facts(scope, principal),
        Err(e) if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH => {
            tracing::warn!(code = ?e.code(), "md.broker: principal mirror row refused; not a member here");
            None
        }
        Err(e) => return Err(e),
    };
    Ok(facts.filter(|f| {
        f.facts.membership == MembershipFact::Active
            && match f.facts.home {
                PrincipalHome::Tenant(t) => t == scope.tenant,
                PrincipalHome::System => true,
            }
    }))
}

/// One product-layer question, over what one snapshot read: an [`active_member`]'s facts, NsPolicy stripe 0, and the
/// bucket's owner and policy state as `ReadPolicyState` reads them.
pub(super) struct ProductAsk<'a> {
    pub(super) scope: &'a NamespaceScope,
    pub(super) principal: &'a PrincipalId,
    pub(super) facts: &'a super::FencedFacts,
    pub(super) stripe0: NonZeroU64,
    pub(super) bucket: BucketId,
    pub(super) owner: PrincipalId,
    pub(super) policy: super::BucketPolicyState,
    pub(super) action: &'static str,
    pub(super) target: AuthzTarget,
}

/// The product layer's answer, with the evaluator and the snapshot it decided on (search rechecks its hits on them).
pub(super) struct ProductDecided {
    pub(super) effect: DecisionEffect,
    pub(super) evaluator: Arc<dyn AuthorizationEvaluator>,
    pub(super) snapshot: AuthzSnapshot,
}

/// SEAM-14 §3.11 (L2): the namespace's selected evaluator's decision of `ask`, on the guard set nv-stx-lb binds for an
/// owner-only bucket decision (NsPolicy stripe 0, the principal's mirror, the tenant mirror, the bucket's policy).
/// Search's admission and a derived output's product decision share it, so both decide as nv-stx-lb would.
///
/// Role bindings are not served (`role_grants: None`): S4.7 slice 3's bindings grant only bucket-limit actions on a
/// bucket target (`nv_stx_auth::decision::role_allows`), never a search's `s3:ListBucket` or an object's `s3:PutObject`.
///
/// # Errors
/// `MD_VALUE_MALFORMED` (a stored selection or stripe that does not decode); `AUZ_EVALUATOR_UNAVAILABLE` (the selected
/// provider is not admitted on this host, or failed to decide); `ERR_INTERNAL`.
pub(super) fn product_decide<G: GuardStandIns>(
    providers: Option<&super::AuthzProviders>,
    guards: &G,
    authority: &super::NamespaceAuthorityStandIn,
    ask: ProductAsk<'_>,
) -> Result<ProductDecided, NvStxError> {
    let ProductAsk {
        scope,
        principal,
        facts,
        stripe0,
        bucket,
        owner,
        policy,
        action,
        target,
    } = ask;
    let choice = choose_evaluator(Some(&authority.authz_selection.to_cbe_vec()))
        .map_err(|_| error(md::MD_VALUE_MALFORMED))?;
    // SEAM-14 INV-AUZ-62: a selected provider with no admitted instance on this host denies (503), never owner-only;
    // the host attaches its admitted providers with `with_authz_providers` (storage's bed host: the linked CP-018,
    // for its configured `authz.cp018_provider` release only)
    let evaluator = resolve_evaluator(&choice, |p| providers.and_then(|admitted| admitted(p)))
        .map_err(|_| {
            tracing::warn!(
                "md.broker: the namespace's authorization provider is not admitted here"
            );
            error(auz::AUZ_EVALUATOR_UNAVAILABLE)
        })?;
    let action = ActionId::from_str(action).map_err(|_| error(err::ERR_INTERNAL))?;
    let policy_generation = nv_stx_types::generation::PolicyGeneration::new(stripe0.get())
        .ok_or_else(|| error(md::MD_VALUE_MALFORMED))?;
    let snapshot = AuthzSnapshot {
        // per SEAM-14 §3.9: role bindings grant only the bucket limits so far (see above)
        role_grants: None,
        scope: *scope,
        bucket: Some(bucket),
        policy_generation,
        bucket_owner: Some(owner),
        namespace_owner: guards.namespace_owner(scope),
        bucket_policy: Some((policy.generation.get(), policy.document.unwrap_or_default())),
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
                guards
                    .tenant_mirror(scope)
                    .map(|g| (PolicyGuardKey::TenantMirror, g)),
                Some((PolicyGuardKey::BucketPolicy { bucket }, policy.generation)),
            ]
            .into_iter()
            .flatten()
            .collect(),
        )
        .map_err(|_| error(err::ERR_INTERNAL))?,
    };
    let decision = evaluator
        .evaluate(
            &AuthzRequest {
                scope: *scope,
                principal: *principal,
                action,
                target,
            },
            &snapshot,
        )
        .map_err(|_| error(auz::AUZ_EVALUATOR_UNAVAILABLE))?;
    Ok(ProductDecided {
        effect: decision.effect,
        evaluator,
        snapshot,
    })
}

fn internal() -> MdError {
    MdError::builder(err::ERR_INTERNAL).build()
}

fn malformed() -> MdError {
    MdError::builder(md::MD_VALUE_MALFORMED).build()
}

/// The heads of `[start, end)` at the snapshot's timestamp, in batches, into one page of at most `page_size`
/// authorized hits, and on past the page to the range's end when the request wants a count or a facet; then, for the
/// count and the facets only, the range before the cursor, `[range_start, start)`, so they cover the whole query on
/// every page (module docs). The §3.11 budget stops the scan: `limits.heads` examined heads over both parts, or
/// [`list::SEARCH_TIME_BUDGET_MS`] between batches once a head was examined (so a page it stops always has a position
/// to resume from).
async fn search_page<Q: PolicySnapshot>(
    snap: &mut Q,
    scan: &HeadScan,
    s: &SearchKeyPrefix,
    range_start: Vec<u8>,
    mut start: Vec<u8>,
    mut end: Vec<u8>,
    limits: &ScanLimits<'_>,
) -> Result<Found, MdError> {
    let began = Instant::now();
    let faceted = !s.facets.is_empty();
    let window = s.want_count || faceted;
    // SEAM-03 INV-MD-29: the count and the facets cover the whole query; the range before the cursor is scanned last,
    // after the page's own part, so the page's hits always get the budget first
    let mut before = window.then(|| (range_start, start.clone().min(end.clone())));
    // the page under construction; `page` once it is full and the scan goes on for the count and the facets
    let mut builder = Some(
        PageBuilder::new(scan, &s.key_prefix, b"", s.page_size.get())
            .with_limits(limits.heads, list::SEARCH_ITEMS_BUDGET),
    );
    let mut page: Option<Page> = None;
    let mut w = Window::default();
    let mut examined: u32 = 0;
    loop {
        if start >= end {
            match before.take() {
                Some((from, to)) if from < to => {
                    // the hits reached the range's end: the page is complete, and only the count and the facets go on
                    if page.is_none() {
                        page = Some(builder.take().ok_or_else(internal)?.finish(None)?);
                    }
                    (start, end) = (from, to);
                }
                _ => return found(builder, page, w, None),
            }
        }
        // SEAM-03 INV-MD-08: a budget spent before the scan reaches the range before the cursor ends the count, not exact
        if page.is_some() && examined >= limits.heads {
            return found(builder, page, w, Some(Step::Budget));
        }
        // SEAM-03 INV-MD-08: the time budget ends the scan truncated, never an error and never a false-complete page
        if examined > 0 && began.elapsed().as_millis() >= u128::from(list::SEARCH_TIME_BUDGET_MS) {
            return found(builder, page, w, Some(Step::Budget));
        }
        let batch = snap
            .scan(start.clone(), end.clone(), list::SCAN_BATCH)
            .await?;
        let full_batch = u32::try_from(batch.len()).unwrap_or(u32::MAX) >= list::SCAN_BATCH;
        let mut last = None;
        let mut versions = Vec::new();
        let mut stop = None;
        for (k, v) in &batch {
            examined = examined.saturating_add(1);
            last = Some(k);
            // SEAM-03 INV-MD-05: every scanned value passes the §3.5 owner check, as a point read's does
            let head = crate::authority::decode_record::<ObjectHead>(k, v)?.record;
            // SEAM-03 INV-MD-29: a visible head the caller may not read is dropped as an invisible one
            let hit = match list::visible(&head)? {
                Some(summary) => {
                    let key = scan.key_of(k)?;
                    limits.authz.allows(&key)?.then_some((summary, key))
                }
                None => None,
            };
            let summary = match hit {
                Some((summary, key)) => {
                    if window {
                        w.count = w.count.saturating_add(1);
                        if faceted {
                            versions.push(version_key(limits, &key, &head)?);
                        }
                    }
                    Some(summary)
                }
                None => None,
            };
            if let Some(b) = builder.as_mut() {
                match b.offer(k, summary)? {
                    Step::Next => {}
                    // no delimiter, so no common prefix and no seek
                    Step::Seek(_) => return Err(internal()),
                    // one more authorized hit exists: the page ends before it, and `next` resumes after the last hit
                    Step::Full => {
                        page = Some(
                            builder
                                .take()
                                .ok_or_else(internal)?
                                .finish(Some(&Step::Full))?,
                        );
                        if !window {
                            stop = Some(Step::Full);
                            break;
                        }
                    }
                    Step::Budget => {
                        stop = Some(Step::Budget);
                        break;
                    }
                }
            }
            if page.is_some() && examined >= limits.heads {
                stop = Some(Step::Budget);
                break;
            }
        }
        tally(snap, versions, &mut w).await?;
        if stop.is_some() {
            return found(builder, page, w, stop);
        }
        start = match last {
            Some(k) if full_batch => {
                let mut n = k.clone();
                n.push(0x00);
                n
            }
            // this part's end: the top of the loop goes on to the range before the cursor, or ends the scan
            _ => end.clone(),
        };
    }
}

/// The scan's result after it stopped on `stop`, or covered the whole range (`None`, the only exact end).
fn found(
    builder: Option<PageBuilder<'_>>,
    page: Option<Page>,
    window: Window,
    stop: Option<Step>,
) -> Result<Found, MdError> {
    let page = match (page, builder) {
        (Some(p), _) => p,
        (None, Some(b)) => b.finish(stop.as_ref())?,
        (None, None) => return Err(internal()),
    };
    Ok(Found {
        page,
        window,
        exact: stop.is_none(),
    })
}

/// The ObjectVersion key of `head`'s current version.
fn version_key(limits: &ScanLimits<'_>, key: &[u8], head: &ObjectHead) -> Result<Vec<u8>, MdError> {
    let generation: [u8; 16] = head
        .current
        .as_slice()
        .try_into()
        .map_err(|_| malformed())?;
    ObjectVersionKey {
        bucket: limits.bucket,
        key: ObjectKey::from_wire_bytes(key).map_err(|_| malformed())?,
        generation: InternalGenerationId::from_bytes(generation).map_err(|_| malformed())?,
    }
    .encode_in(limits.scope)
}

/// The `content_type` of each version in `keys`, read in one batch at the snapshot's timestamp, into the window.
async fn tally<Q: PolicySnapshot>(
    snap: &mut Q,
    keys: Vec<Vec<u8>>,
    w: &mut Window,
) -> Result<(), MdError> {
    if keys.is_empty() {
        return Ok(());
    }
    let versions =
        read_records::<ObjectVersion, _>(snap, keys, nv_stx_metadata::value::MAX_VERSION_VALUE_LEN)
            .await?;
    for v in versions {
        // SEAM-03 INV-MD-19: a head's current version is in the same snapshot; its absence is a store fault
        w.value(v.ok_or_else(malformed)?.content_type);
    }
    Ok(())
}

/// The proto overhead of one encoded hit beyond its key and ETag bytes (as a LIST entry's).
const HIT_OVERHEAD: usize = 40;

/// One indexed page under construction: the IndexEntry counterpart of [`PageBuilder`], with no delimiter. It holds at
/// most `page_size` authorized hits within [`list::SEARCH_ITEMS_BUDGET`], and the cursor positions after the last
/// returned hit and after the last examined entry.
struct IndexPager {
    max: usize,
    bytes: usize,
    hits: Vec<SearchHit>,
    last_emitted: Option<Vec<u8>>,
    last_examined: Option<Vec<u8>>,
}

impl IndexPager {
    fn new(page_size: u16) -> Self {
        Self {
            max: usize::from(page_size),
            bytes: 0,
            hits: Vec::new(),
            last_emitted: None,
            last_examined: None,
        }
    }

    /// One examined entry at cursor position `at`, with its authorized hit when it is one. `false` when the page is
    /// full and `hit` is one more authorized hit: it is not taken, and the page ends before it ([`Step::Full`]).
    fn offer(&mut self, at: Vec<u8>, hit: Option<SearchHit>) -> bool {
        if let Some(h) = hit {
            let cost = h
                .key
                .len()
                .saturating_add(h.etag.len())
                .saturating_add(HIT_OVERHEAD);
            if !self.hits.is_empty()
                && (self.hits.len() >= self.max
                    || self.bytes.saturating_add(cost) > list::SEARCH_ITEMS_BUDGET)
            {
                return false;
            }
            self.bytes = self.bytes.saturating_add(cost);
            self.hits.push(h);
            self.last_emitted = Some(at.clone());
        }
        self.last_examined = Some(at);
        true
    }

    /// The hits and the next page's resume after the scan stopped on `stop` ([`Step::Full`]: after the last returned
    /// hit; [`Step::Budget`]: after the last examined entry) or reached the range's end (`None`: no resume).
    fn finish(self, stop: Option<&Step>) -> Result<(Vec<SearchHit>, Option<Vec<u8>>), MdError> {
        let resume = match stop {
            None | Some(Step::Next | Step::Seek(_)) => None,
            Some(Step::Full) => Some(self.last_emitted.ok_or_else(internal)?),
            Some(Step::Budget) => Some(self.last_examined.ok_or_else(internal)?),
        };
        Ok((self.hits, resume))
    }
}

/// One indexed scan's result.
struct IndexFound {
    hits: Vec<SearchHit>,
    /// The next page's `resume` (exclusive), when the page stopped before the range's end.
    resume: Option<Vec<u8>>,
    window: Window,
    /// The scan covered the whole range, the part before the cursor included, inside the budget.
    exact: bool,
}

/// The IndexEntry keys of `[start, end)` at the snapshot's timestamp, in batches, into one page of at most
/// `page_size` authorized hits, and on past the page when the request wants a count or a facet: [`search_page`]'s
/// rules over index entries. An entry is a candidate only when its object's head (read in one batch per scan batch, same
/// snapshot) names the entry's generation as its current, listable version; a candidate is a hit only when the caller
/// may `s3:GetObject` it (SEAM-03 INV-MD-29). As there, the count and the facets also scan the range before the cursor,
/// `[range_start, start)`, last, so they cover the whole query on every page. The budget counts examined entries over
/// both parts.
async fn index_page<Q: PolicySnapshot>(
    snap: &mut Q,
    scan: &IndexScan,
    s: &SearchKeyPrefix,
    range_start: Vec<u8>,
    mut start: Vec<u8>,
    mut end: Vec<u8>,
    limits: &ScanLimits<'_>,
) -> Result<IndexFound, MdError> {
    let began = Instant::now();
    let faceted = !s.facets.is_empty();
    let window = s.want_count || faceted;
    // SEAM-03 INV-MD-29: the count and the facets cover the whole query; the range before the cursor is scanned last,
    // after the page's own part, so the page's hits always get the budget first
    let mut before = window.then(|| (range_start, start.clone().min(end.clone())));
    let mut pager = Some(IndexPager::new(s.page_size.get()));
    let mut page: Option<(Vec<SearchHit>, Option<Vec<u8>>)> = None;
    let mut w = Window::default();
    let mut examined: u32 = 0;
    loop {
        if start >= end {
            match before.take() {
                Some((from, to)) if from < to => {
                    // the hits reached the range's end: the page is complete, and only the count and the facets go on
                    if page.is_none() {
                        page = Some(pager.take().ok_or_else(internal)?.finish(None)?);
                    }
                    (start, end) = (from, to);
                }
                _ => return index_found(pager, page, w, None),
            }
        }
        // SEAM-03 INV-MD-08: a budget spent before the scan reaches the range before the cursor ends the count, not exact
        if page.is_some() && examined >= limits.heads {
            return index_found(pager, page, w, Some(Step::Budget));
        }
        // SEAM-03 INV-MD-08: the time budget ends the scan truncated, never an error and never a false-complete page
        if examined > 0 && began.elapsed().as_millis() >= u128::from(list::SEARCH_TIME_BUDGET_MS) {
            return index_found(pager, page, w, Some(Step::Budget));
        }
        let batch = snap
            .scan(start.clone(), end.clone(), list::SCAN_BATCH)
            .await?;
        let full_batch = u32::try_from(batch.len()).unwrap_or(u32::MAX) >= list::SCAN_BATCH;
        let mut entries = Vec::with_capacity(batch.len());
        let mut head_keys = Vec::with_capacity(batch.len());
        for (k, v) in &batch {
            // SEAM-03 INV-MD-05: every scanned value passes the §3.5 owner check
            crate::authority::decode_record::<IndexEntry>(k, v)?;
            let (key, generation) = scan.entry_of(k)?;
            // a size range is not narrowed by the prefix: an entry outside it is examined, never a candidate
            let in_prefix = key.starts_with(&s.key_prefix);
            if in_prefix {
                head_keys.push(
                    ObjectHeadKey {
                        bucket: limits.bucket,
                        key: ObjectKey::from_wire_bytes(&key).map_err(|_| malformed())?,
                    }
                    .encode_in(limits.scope)?,
                );
            }
            entries.push((k, key, generation, in_prefix));
        }
        let mut heads =
            read_records::<ObjectHead, _>(snap, head_keys, nv_stx_metadata::value::MAX_VALUE_LEN)
                .await?
                .into_iter();
        let mut last = None;
        let mut versions = Vec::new();
        let mut stop = None;
        for (k, key, generation, in_prefix) in entries {
            // one head was read per in-prefix entry, in order
            let head = if in_prefix {
                heads.next().ok_or_else(internal)?
            } else {
                None
            };
            examined = examined.saturating_add(1);
            last = Some(k);
            // an entry of an overwritten or deleted version is not a candidate (never a stale hit)
            let summary = match &head {
                Some(h) if h.current.as_slice() == generation.as_bytes().as_slice() => {
                    list::visible(h)?
                }
                _ => None,
            };
            // SEAM-03 INV-MD-29: a candidate the caller may not read is dropped as a stale entry is
            let hit = match (summary, head) {
                (Some((logical_length, etag, last_modified_ms)), Some(h))
                    if limits.authz.allows(&key)? =>
                {
                    if window {
                        w.count = w.count.saturating_add(1);
                        if faceted {
                            versions.push(version_key(limits, &key, &h)?);
                        }
                    }
                    Some(SearchHit {
                        key,
                        logical_length,
                        etag,
                        last_modified_ms,
                    })
                }
                _ => None,
            };
            if let Some(p) = pager.as_mut() {
                if p.offer(scan.resume_of(k)?, hit) {
                    if examined >= limits.heads {
                        stop = Some(Step::Budget);
                        break;
                    }
                } else {
                    // one more authorized hit exists: the page ends before it, and `next` resumes after the last hit
                    page = Some(
                        pager
                            .take()
                            .ok_or_else(internal)?
                            .finish(Some(&Step::Full))?,
                    );
                    if !window {
                        stop = Some(Step::Full);
                        break;
                    }
                }
            }
            if page.is_some() && examined >= limits.heads {
                stop = Some(Step::Budget);
                break;
            }
        }
        tally(snap, versions, &mut w).await?;
        if stop.is_some() {
            return index_found(pager, page, w, stop);
        }
        start = match last {
            Some(k) if full_batch => {
                let mut n = k.clone();
                n.push(0x00);
                n
            }
            // this part's end: the top of the loop goes on to the range before the cursor, or ends the scan
            _ => end.clone(),
        };
    }
}

/// The indexed scan's result after it stopped on `stop`, or covered the whole range (`None`, the only exact end).
fn index_found(
    pager: Option<IndexPager>,
    page: Option<(Vec<SearchHit>, Option<Vec<u8>>)>,
    window: Window,
    stop: Option<Step>,
) -> Result<IndexFound, MdError> {
    let (hits, resume) = match (page, pager) {
        (Some(p), _) => p,
        (None, Some(b)) => b.finish(stop.as_ref())?,
        (None, None) => return Err(internal()),
    };
    Ok(IndexFound {
        hits,
        resume,
        window,
        exact: stop.is_none(),
    })
}

#[cfg(test)]
#[path = "lb_adapter_search_tests.rs"]
mod tests;
