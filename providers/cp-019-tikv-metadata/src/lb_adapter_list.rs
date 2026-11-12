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
//!
//! S4.6 slice 3b: a request in the versions mode (ListObjectVersions on a versioned bucket) reads the bucket's heads in
//! key order and, for each key, its object-grouped ObjectVersionOrder `0x19` rows (newest first), with a
//! `ListVersions` token whose positions are `(key, version_seq)` (`list::HeadScan::versions`). A row is
//! listed only when its version is still one of the key's versions: a `Versioned` one, or the `Null` one the head
//! names as its null version. A null version an unversioned or suspended write superseded keeps its order row until
//! reclaim, and is never listed ([ARCH] MVP §6 L494). A `version-id-marker` resumes after that version of the
//! `key-marker`'s key, read in the page's snapshot after the context check; one that names no version of the key
//! resumes after every version of it.

use core::num::NonZeroU64;

use nv_stx_auth::s3cred::Clock;
use nv_stx_errors::{NvStxError, auz, err, md};
use nv_stx_metadata::authority::{MdError, NamespaceKey as _, ObjectHeadKey, ObjectVersionKey};
use nv_stx_metadata::lb_adapter::{
    EntryVersion, ListObjects, ListObjectsAnswer, VersionListing, VersionMarker, wire,
};
use nv_stx_metadata::list::{self, HeadScan, Page, PageBuilder, Step, VersionsStart};
use nv_stx_metadata::records::publication::{
    EntryKind, ObjectHead, ObjectVersion, ObjectVersionOrder, PublicVersionKind,
};
use nv_stx_metadata::token::{
    self as md_token, ContinuationPayload, Expected, ListSubKind, ResumeFlags,
};
use nv_stx_types::id::{BucketId, InternalGenerationId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::token::{TokenHeader, TokenKind};
use nv_stx_types::{NamespaceScope, ServiceInstanceRef};

use super::resolve::{TOKEN_LIFETIME_MS, screen_guards, sha256};
use super::{
    EndpointDirectory, GuardStandIns, HolderDirectory, LbAdapter, PolicySnapshot, PolicyStateStore,
    ServiceAssignments, error, read_record, read_records,
};

/// One listed version: length, ETag, time and its version facts.
type Listed = (u64, Vec<u8>, u64, Option<EntryVersion>);

fn malformed() -> MdError {
    MdError::builder(md::MD_VALUE_MALFORMED).build()
}
use crate::token_seal::{Expect, TokenRootRing};

fn token_invalid() -> NvStxError {
    error(md::MD_TOKEN_INVALID)
}

/// What a kind-1 token of this request is bound to: the hashed principal and query, and (S4.6 slice 3b) the list
/// kind, `ListObjectsV2` for a head page and `ListVersions` for a versions page.
struct Binding {
    kind: ListSubKind,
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
        // SEAM-03 INV-MD-07: every bound extends the requested bucket's head (or, S4.6 slice 3b, version order) header
        // under the endpoint's namespace
        let (scan, kind) = match req.versions {
            None => (
                HeadScan::new(&scope, &req.bucket)?,
                ListSubKind::ListObjectsV2,
            ),
            Some(_) => (
                HeadScan::versions(&scope, &req.bucket)?,
                ListSubKind::ListVersions,
            ),
        };
        let range = scan.range(&req.prefix)?;
        let binding = Binding {
            kind,
            principal_hash: sha256(req.ctx.principal.as_bytes()),
            query_fingerprint: sha256(&list::list_fingerprint_input(
                kind,
                &req.prefix,
                &req.delimiter,
                req.encoding_url,
            )),
        };
        // §3.10 step 1: a valid token wins over `start-after` (SEAM-07 §3.13); a version marker's position is read in
        // the snapshot, after the context check
        let from = match (&req.continuation, req.versions) {
            (Some(t), _) => {
                let p = self.open_list_token(&scope, &req, t, now, &binding)?;
                Some(scan.resume_start(&p.resume, p.resume_flags)?)
            }
            (None, _) if req.start_after.is_empty() => Some(range.start.clone()),
            (None, None) => Some(scan.after_key(&req.start_after)),
            (None, Some(VersionListing { after: None })) => {
                Some(scan.after_all_versions(&req.start_after)?)
            }
            (None, Some(VersionListing { after: Some(_) })) => None,
        };
        let mut snap = self.ports.store.snapshot().await?;
        let page = match self.check_context(&mut snap, &scope, &req.ctx).await {
            Ok(()) => {
                self.page_from(&mut snap, &scope, &scan, &req, from, range)
                    .await
            }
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

    /// The page from `from` (`None`: after the request's version marker, read here), within `range`.
    async fn page_from<Q: PolicySnapshot>(
        &self,
        snap: &mut Q,
        scope: &NamespaceScope,
        scan: &HeadScan,
        req: &ListObjects,
        from: Option<Vec<u8>>,
        range: nv_stx_metadata::key::KeyRange,
    ) -> Result<Page, MdError> {
        let from = match (from, req.versions.and_then(|v| v.after)) {
            (Some(f), _) => f,
            // S4.6 slice 3b review H1 (XO: a prefix-conditioned list policy makes the prefix an authz boundary): a
            // key-marker outside the prefix names no version to resume after; its versions are never read
            (None, Some(_)) if !req.start_after.starts_with(&req.prefix) => {
                scan.after_all_versions(&req.start_after)?
            }
            (None, Some(m)) => after_marker(snap, scope, scan, req, m).await?,
            (None, None) => return Err(MdError::builder(err::ERR_INTERNAL).build()),
        };
        let start = from.max(range.start.clone());
        // a start at or past the prefix range's end (a marker key after the prefix) is an empty, non-truncated page:
        // never that key's versions, which lie outside the range
        if start >= range.end {
            return PageBuilder::new(scan, &req.prefix, &req.delimiter, req.max_keys).finish(None);
        }
        if req.versions.is_some() {
            versions_page(snap, scope, scan, req, start, range.end).await
        } else {
            self.page(snap, scan, req, start, range.end).await
        }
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
            let hb = snap
                .scan_heads(start.clone(), end.clone(), list::SCAN_BATCH)
                .await?;
            let batch = hb.rows;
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
            // S6.28 step 2 (SEAM-03 INV-MD-08, the co-owner's condition 1): the stored rows the read walked past (an
            // object group's other rows) count toward the page's scan budget; a spent budget ends the page with a
            // continuation after the last object walked, and a read stopped on its row budget resumes after it
            if seek.is_none() {
                let other = hb
                    .walked
                    .saturating_sub(u32::try_from(batch.len()).unwrap_or(u32::MAX));
                let at = hb.resume.as_ref().or(last);
                if let Some(at) = at
                    && other > 0
                    && b.charge(other, at)?
                {
                    return b.finish(Some(&Step::Budget));
                }
                if let Some(r) = hb.resume {
                    let mut s = r;
                    s.push(0x00);
                    start = s;
                    continue;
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
                sub_kind: Some(binding.kind),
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
                sub_kind: Some(binding.kind),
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

/// (S4.6 slice 3b) The position after version-id-marker `m` of the key-marker's key, read in the page's snapshot: after
/// that version, or after every version of the key when `m` names none of them (`null` with no null version, or a
/// generation that is not one of this key's versions under this bucket and namespace).
async fn after_marker<Q: PolicySnapshot>(
    snap: &mut Q,
    scope: &NamespaceScope,
    scan: &HeadScan,
    req: &ListObjects,
    m: VersionMarker,
) -> Result<Vec<u8>, MdError> {
    let Ok(key) = ObjectKey::from_wire_bytes(&req.start_after) else {
        // a key-marker no object can have names no version: the page starts after it
        return scan.after_all_versions(&req.start_after);
    };
    let generation = match m {
        VersionMarker::Generation(g) => Some(g),
        VersionMarker::Null => read_record::<ObjectHead, _>(
            snap,
            ObjectHeadKey {
                bucket: req.bucket,
                key: key.clone(),
            }
            .encode_in(scope)?,
        )
        .await?
        .map(|h| generation_of(&h.null_version))
        .transpose()?
        .flatten(),
    };
    let version = match generation {
        // SEAM-02 INV-DM-06: the marker's token is read under this request's own (scope, bucket, exact key) only
        Some(generation) => {
            read_record::<ObjectVersion, _>(
                snap,
                ObjectVersionKey {
                    bucket: req.bucket,
                    key,
                    generation,
                }
                .encode_in(scope)?,
            )
            .await?
        }
        None => None,
    };
    match version {
        Some(v) => Ok(scan.after_version(&req.start_after, v.version_seq)),
        None => scan.after_all_versions(&req.start_after),
    }
}

/// A stored generation field: empty is none; anything but 16 non-zero bytes is malformed.
fn generation_of(g: &[u8]) -> Result<Option<InternalGenerationId>, MdError> {
    if g.is_empty() {
        return Ok(None);
    }
    let b: [u8; 16] = g.try_into().map_err(|_| malformed())?;
    InternalGenerationId::from_bytes(b)
        .map(Some)
        .map_err(|_| malformed())
}

/// How one key's versions ended on the page.
enum KeyEnd {
    /// Every version of the key was offered: the next head follows.
    Done,
    /// A common prefix was emitted: continue from this page position.
    Seek(Vec<u8>),
    /// The page stopped ([`Step::Full`] or [`Step::Budget`]).
    Stop(Step),
}

/// (S4.6 slice 3b) §3.10 steps 2-6 over page positions `[start, end)`: the bucket's heads in key order, and for each
/// key its object-grouped order rows newest first, each batch's versions read in one round trip, at the snapshot's
/// timestamp, into one page.
async fn versions_page<Q: PolicySnapshot>(
    snap: &mut Q,
    scope: &NamespaceScope,
    scan: &HeadScan,
    req: &ListObjects,
    start: Vec<u8>,
    end: Vec<u8>,
) -> Result<Page, MdError> {
    let mut b = PageBuilder::new(scan, &req.prefix, &req.delimiter, req.max_keys);
    // Per SEAM-07 §3.13, `max-keys=0` is an empty, non-truncated page, with no read
    if req.max_keys == 0 {
        return b.finish(None);
    }
    let heads = scan.heads()?;
    let VersionsStart::Heads(head_end) = scan.versions_start(&end)? else {
        return Err(MdError::builder(err::ERR_INTERNAL).build());
    };
    let mut pos = scan.versions_start(&start)?;
    loop {
        pos = match pos {
            VersionsStart::InKey { key, from } => {
                match key_versions(snap, scope, req.bucket, scan, &mut b, &key, Some(from)).await? {
                    KeyEnd::Done => VersionsStart::Heads(heads.after_key(&key)),
                    KeyEnd::Seek(p) => scan.versions_start(&p)?,
                    KeyEnd::Stop(s) => return b.finish(Some(&s)),
                }
            }
            VersionsStart::Heads(h) => {
                if h >= head_end {
                    return b.finish(None);
                }
                let hb = snap
                    .scan_heads(h, head_end.clone(), list::SCAN_BATCH)
                    .await?;
                let batch = hb.rows;
                let full_batch = u32::try_from(batch.len()).unwrap_or(u32::MAX) >= list::SCAN_BATCH;
                let mut next = None;
                let mut last = None;
                for (raw, v) in &batch {
                    // SEAM-03 INV-MD-05: every scanned value passes the §3.5 owner check, as a point read's does
                    crate::authority::decode_record::<ObjectHead>(raw, v)?;
                    let key = heads.key_of(raw)?;
                    match key_versions(snap, scope, req.bucket, scan, &mut b, &key, None).await? {
                        KeyEnd::Done => last = Some(key),
                        KeyEnd::Seek(p) => {
                            next = Some(scan.versions_start(&p)?);
                            break;
                        }
                        KeyEnd::Stop(s) => return b.finish(Some(&s)),
                    }
                }
                // S6.28 step 2 (SEAM-03 INV-MD-08, the co-owner's condition 1): as in the heads page, the walked rows
                // count toward the budget, at the position after every version of the last object walked
                if next.is_none() {
                    let other = hb
                        .walked
                        .saturating_sub(u32::try_from(batch.len()).unwrap_or(u32::MAX));
                    let walked_key = match hb.resume.as_deref() {
                        Some(r) => Some(heads.key_of(r)?),
                        None => last.clone(),
                    };
                    if let Some(k) = walked_key.as_deref()
                        && other > 0
                        && b.charge(other, &scan.version_position(k, 0))?
                    {
                        return b.finish(Some(&Step::Budget));
                    }
                    if hb.resume.is_some()
                        && let Some(k) = walked_key
                    {
                        pos = VersionsStart::Heads(heads.after_key(&k));
                        continue;
                    }
                }
                match (next, last) {
                    (Some(p), _) => p,
                    (None, Some(k)) if full_batch => VersionsStart::Heads(heads.after_key(&k)),
                    _ => return b.finish(None),
                }
            }
        };
    }
}

/// (S4.6 slice 3b) Offers key `key`'s order rows from `from` (else its newest) to the page, in batches, with its head
/// read once and each batch's versions in one round trip.
async fn key_versions<Q: PolicySnapshot>(
    snap: &mut Q,
    scope: &NamespaceScope,
    bucket: BucketId,
    scan: &HeadScan,
    b: &mut PageBuilder<'_>,
    key: &[u8],
    from: Option<Vec<u8>>,
) -> Result<KeyEnd, MdError> {
    let range = scan.order_range(key, from.as_deref())?;
    let object = ObjectKey::from_wire_bytes(key).map_err(|_| malformed())?;
    let mut head: Option<Option<ObjectHead>> = None;
    let mut start = range.start;
    loop {
        if start >= range.end {
            return Ok(KeyEnd::Done);
        }
        let batch = snap
            .scan(start.clone(), range.end.clone(), list::SCAN_BATCH)
            .await?;
        let full_batch = u32::try_from(batch.len()).unwrap_or(u32::MAX) >= list::SCAN_BATCH;
        let Some((last, _)) = batch.last() else {
            return Ok(KeyEnd::Done);
        };
        let next = {
            let mut s = last.clone();
            s.push(0x00);
            s
        };
        if head.is_none() {
            let k = ObjectHeadKey {
                bucket,
                key: object.clone(),
            }
            .encode_in(scope)?;
            head = Some(read_record::<ObjectHead, _>(snap, k).await?);
        }
        let h = head.as_ref().and_then(Option::as_ref);
        let rows = listed_versions(snap, scope, bucket, scan, &object, &batch, h).await?;
        for (seq, row) in rows {
            match b.offer_version(&scan.version_position(key, seq), row)? {
                Step::Next => {}
                Step::Seek(p) => return Ok(KeyEnd::Seek(p)),
                s @ (Step::Full | Step::Budget) => return Ok(KeyEnd::Stop(s)),
            }
        }
        if !full_batch {
            return Ok(KeyEnd::Done);
        }
        start = next;
    }
}

/// (S4.6 slice 3b) What each scanned order row of `object` lists: its sequence, and its version or `None` when it is
/// no longer one of the key's versions (see the module documentation).
async fn listed_versions<Q: PolicySnapshot>(
    snap: &mut Q,
    scope: &NamespaceScope,
    bucket: BucketId,
    scan: &HeadScan,
    object: &ObjectKey,
    batch: &[(Vec<u8>, Vec<u8>)],
    head: Option<&ObjectHead>,
) -> Result<Vec<(u64, Option<Listed>)>, MdError> {
    let mut rows = Vec::with_capacity(batch.len());
    let mut version_keys = Vec::with_capacity(batch.len());
    for (k, v) in batch {
        // SEAM-03 INV-MD-05: every scanned value passes the §3.5 owner check, as a point read's does
        let order = crate::authority::decode_record::<ObjectVersionOrder>(k, v)?.record;
        let seq = scan.order_row_seq(object.as_bytes(), k)?;
        let generation = generation_of(&order.generation)?.ok_or_else(malformed)?;
        version_keys.push(
            ObjectVersionKey {
                bucket,
                key: object.clone(),
                generation,
            }
            .encode_in(scope)?,
        );
        rows.push((seq, generation));
    }
    let versions = read_records::<ObjectVersion, _>(
        snap,
        version_keys,
        nv_stx_metadata::value::MAX_VERSION_VALUE_LEN,
    )
    .await?;
    rows.into_iter()
        .zip(versions)
        .map(|((seq, g), v)| Ok((seq, listed(g, v, head)?)))
        .collect()
}

/// (S4.6 slice 3b) One order row's listed version: a `Versioned` version, or the `Null` one the head names; `None` for
/// a version or head no longer stored, or a superseded null version.
fn listed(
    generation: InternalGenerationId,
    version: Option<ObjectVersion>,
    head: Option<&ObjectHead>,
) -> Result<Option<Listed>, MdError> {
    let (Some(v), Some(head)) = (version, head) else {
        return Ok(None);
    };
    let g = generation.as_bytes().as_slice();
    if v.generation.as_slice() != g {
        return Err(malformed());
    }
    // a version written before S4.6 slice 2 names no public version: it was written unversioned, a null version
    let null = v.public_version != PublicVersionKind::Versioned as i32;
    if null && head.null_version.as_slice() != g {
        return Ok(None);
    }
    let delete_marker = v.kind == EntryKind::DeleteMarker as i32;
    let ms = u64::try_from(v.committed_at_ns)
        .map_err(|_| malformed())?
        .checked_div(1_000_000)
        .ok_or_else(malformed)?;
    let (len, etag) = if delete_marker {
        (0, Vec::new())
    } else {
        (v.logical_length, v.etag)
    };
    Ok(Some((
        len,
        etag,
        ms,
        Some(EntryVersion {
            generation,
            null,
            latest: head.current.as_slice() == g,
            delete_marker,
        }),
    )))
}

#[cfg(test)]
#[path = "lb_adapter_list_tests.rs"]
mod tests;
