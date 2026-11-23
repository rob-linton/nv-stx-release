//! C2 `ResolveRead` (SEAM-08 method 1; SEAM-03 0.22 §3.16 skeleton item (f)), D36 D12 part 4b: the read plan of one
//! object version, built from one read-only snapshot under the endpoint's namespace, with a sealed kind-8 plan token.
//!
//! The order, every step before the snapshot refusing without a read:
//! 1. decode (`ERR_MALFORMED_MESSAGE`);
//! 2. the acceptance rule of item (c): the Lb role, the endpoint at its current generation, `ctx.scope` equal to the
//!    endpoint's scope, the assignment (one uniform `AUZ_SERVICE_NOT_ASSIGNED`);
//! 3. the selector: S4.6 slice 3a resolves every one. `Current` reads the head's current version, `Null` the head's
//!    null version (on a never-versioned bucket that is the current version: the warp-mixed fix of 10 November 2026,
//!    which #1705 first gated on an Unversioned BucketRecord), and `Id` the named version under this exact key;
//! 4. the context guard kinds: an administrative kind or an `NsPolicy` stripe ≥ 16 is `ERR_MALFORMED_MESSAGE` (S4.7: a
//!    `Folder` guard is re-read like the others);
//! 5. trusted time from the clock port (`AUZ_TIME_UNTRUSTED` without it; never the wall clock);
//! 6. one snapshot: the context check, the head, the version, the release row and, for an object, the one inline
//!    manifest page (SEAM-04 `verify_root`), its RecordDirectory rows and the holders. (S4.7 task 3, the M1 pin) With
//!    `expected_selection` (the oneof of field 8 `expected_generation` and field 9 `expected_none`, `Current` or `Null`
//!    only), what the head selects must be the same: that version, or still nothing (then the usual concealed answer).
//!    Any difference is `MD_SELECTION_MOVED` before the version's rows are read: nothing is served, never the pinned
//!    older version;
//! 7. the plan, its token sealed by the adapter's long-lived `TokenSealer`, `check_shape` and encode.

use core::num::NonZeroU64;

use crate::held_marker::{NotFound, held_refusal, not_found_answer};
use aws_lc_rs::digest;
use nv_stx_errors::{NvStxError, auz, err, ext, md};
use nv_stx_format::manifest::{AuthTagPolicy, Entries, verify_part, verify_root};
use nv_stx_metadata::authority::HeldKeyMarkerKey;
use nv_stx_metadata::authority::{
    BucketRecordKey, DerivedArtifactKey, ManifestPageKey, MdError, NamespaceKey, ObjectHeadKey,
    ObjectTagsKey, ObjectVersionKey, PolicyStripeKey, RecordDirectoryKey, STRIPES, StripeScope,
    VersionReleaseRowKey,
};
use nv_stx_metadata::lb_adapter::wire;
use nv_stx_metadata::lb_adapter::{
    CandidateHolder, EvaluatedSelection, LB_READ_PLAN_ENCODED_MAX, LayoutTag, LbReadPlan,
    LbVerifiedContext, LineageSource, PageSummary, ReadPlanToken, TagEntry, UserMetadataEntry,
    bucket_name_ok, release_state_from_code,
};
use nv_stx_metadata::read_plan::{self, ReadPlanPayload};
use nv_stx_metadata::records::derived_artifact::DerivedArtifact;
use nv_stx_metadata::records::held_key_marker::HeldKeyMarker;
use nv_stx_metadata::records::object_tags::ObjectTags;
use nv_stx_metadata::records::policy_state::{BucketRecord, Versioning};
use nv_stx_metadata::records::publication::{
    EntryKind, ObjectHead, ObjectVersion, PolicyStripe, PublicVersionKind, VersionReleaseRow,
};
use nv_stx_metadata::records::record_directory::{
    ManifestPageBody, ProtectionState, RecordDirectoryEntry,
};
use nv_stx_types::id::DerivedArtifactId;
use nv_stx_types::id::{BucketId, EndpointId, InternalGenerationId, ManifestId, NodeId, RecordId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::processing::ReleaseState;
use nv_stx_types::token::{TokenHeader, TokenKind};
use nv_stx_types::version::{PublicVersionId, VersionToken};
use nv_stx_types::{
    NamespaceScope, PolicyGuardKey, PublicVersionSelector, ServiceInstanceRef, ServiceRole,
    VersionKind, VersionSeq,
};

use super::{
    EndpointDirectory, GuardStandIns, GuardsRead, HolderDirectory, LbAdapter, MIXED_VALUE_MAX,
    PolicySnapshot, PolicyStateStore, Prefetch, ServiceAssignments, compare_guards, error,
    guard_first_keys, guard_second_keys, malformed, not_assigned, read_record, read_records,
};

/// D37: primes `snap` with what [`LbAdapter::build_plan`] reads before the manifest, in two batch rounds: round 1 the
/// keys known up front (NsPolicy stripe 0, each context guard's first record, the object head), round 2 the records
/// round 1 names (credential bodies, the head's current version and its release row). A key that cannot be derived is
/// left out, and `build_plan` then reads and refuses exactly as it would; nothing here decides an answer.
async fn prime_resolve<P: PolicySnapshot>(
    snap: &mut Prefetch<P>,
    scope: &NamespaceScope,
    req: &nv_stx_metadata::lb_adapter::ResolveRead,
    key: &ObjectKey,
) -> Result<(), MdError> {
    // D37 item 3: owned keys, so no borrowing iterator is held across a read and the future stays `Send`; bounded by
    // MAX_POLICY_GUARDS (1,024)
    let guard_keys: Vec<PolicyGuardKey> = req.ctx.guards.pairs().map(|(k, _)| k.clone()).collect();
    // S4.6 slice 3a: a named version's rows are known up front; `Current` and `Null` go through the head
    let generation = match req.version {
        PublicVersionSelector::Id(t) => Some(t.generation()),
        PublicVersionSelector::Current | PublicVersionSelector::Null => None,
    };
    prime_object_read_pinned(
        snap,
        scope,
        req.bucket,
        key,
        generation,
        &guard_keys,
        // S4.32 S3: the ClusterMembership 0x22 record rides round 1, so `drop_released_holders` (and a held key's
        // answer) read it from this batch, never in a round trip of its own
        nv_stx_metadata::records::cluster_membership::cluster_membership_key()
            .ok()
            .into_iter()
            .collect(),
        req.expected_selection,
    )
    .await
}

/// D37, S6.11: primes `snap` with what one object read reads before its manifest, in two batch rounds. Round 1 is the
/// keys known up front: NsPolicy stripe 0, `extra` (storage's view adds its BucketRecord), each guard's first record,
/// and the object head, or for a named `generation` its version and release row. Round 2 is what round 1 names:
/// credential bodies, and the head's current version and its release row. Shared by `ResolveRead` (lb) and storage's
/// held GET snapshot (B3 moved the resolve there). A key that cannot be derived is left out, and the reader then reads
/// and refuses exactly as it would; nothing here decides an answer.
pub(crate) async fn prime_object_read<P: PolicySnapshot>(
    snap: &mut Prefetch<P>,
    scope: &NamespaceScope,
    bucket: BucketId,
    key: &ObjectKey,
    generation: Option<InternalGenerationId>,
    guard_keys: &[PolicyGuardKey],
    extra: Vec<Vec<u8>>,
) -> Result<(), MdError> {
    prime_object_read_pinned(
        snap, scope, bucket, key, generation, guard_keys, extra, None,
    )
    .await
}

/// [`prime_object_read`] for a read pinned to `pin` (S4.7 task 3, the M1 pin; `ResolveRead`'s `expected_selection`):
/// round 2 primes the head's current version only when it is the pinned one, so a pin the head no longer selects
/// (another version, or `NoVersion` where a version now is) reads no row of what replaced it (the read is then refused
/// before any version row).
#[allow(
    clippy::too_many_arguments,
    reason = "prime_object_read's seven and the pin; a struct for one private helper adds nothing"
)]
async fn prime_object_read_pinned<P: PolicySnapshot>(
    snap: &mut Prefetch<P>,
    scope: &NamespaceScope,
    bucket: BucketId,
    key: &ObjectKey,
    generation: Option<InternalGenerationId>,
    guard_keys: &[PolicyGuardKey],
    extra: Vec<Vec<u8>>,
    pin: Option<EvaluatedSelection>,
) -> Result<(), MdError> {
    let version_keys = |generation: InternalGenerationId| {
        [
            ObjectVersionKey {
                bucket,
                key: key.clone(),
                generation,
            }
            .encode_in(scope),
            VersionReleaseRowKey {
                bucket,
                key: key.clone(),
                generation,
            }
            .encode_in(scope),
            // S4.6: the version's tag set, in the same round as the version (absent for an untagged version)
            ObjectTagsKey {
                bucket,
                key: key.clone(),
                generation,
            }
            .encode_in(scope),
        ]
        .into_iter()
        .filter_map(Result::ok)
    };
    let head_key = ObjectHeadKey {
        bucket,
        key: key.clone(),
    }
    .encode_in(scope)?;
    let mut first = vec![
        PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        }
        .encode_in(scope)?,
    ];
    first.extend(extra);
    match generation {
        None => first.push(head_key.clone()),
        Some(g) => first.extend(version_keys(g)),
    }
    first.extend(guard_first_keys(scope, guard_keys));
    snap.prime(first, MIXED_VALUE_MAX).await?;
    let mut second = guard_second_keys(snap, scope, guard_keys).await;
    if generation.is_none()
        && let Ok(Some(head)) = read_record::<ObjectHead, _>(snap, head_key).await
        && let Some(generation) = <[u8; 16]>::try_from(head.current.as_slice())
            .ok()
            .and_then(|g| InternalGenerationId::from_bytes(g).ok())
        && pin.is_none_or(|p| p == EvaluatedSelection::Version(generation))
    {
        second.extend(version_keys(generation));
    }
    snap.prime(second, MIXED_VALUE_MAX).await
}
use crate::token_seal::TokenRootRing;
use nv_stx_auth::s3cred::Clock;

/// Whether a read failure is a refusal of the stored state (malformed, or owned by another key or scope) rather than
/// the store's own failure class, which passes through unchanged (a retryable outage is never a lineage verdict).
fn stored_state_refused(e: &MdError) -> bool {
    e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH
}

/// (S3.5 slice 3b-i; SEAM-03 owner's condition 3) An encoded plan within SEAM-08's META-1 carriage bound
/// ([`LB_READ_PLAN_ENCODED_MAX`]) is answered whole; one past it is refused `MD_BOUND_EXCEEDED`, never truncated. The
/// shape rules keep every valid plan below it (CT-MD-65: 103,655 bytes at most), so a refusal here means a field grew
/// past its counted bound: logged with the sizes only.
///
/// # Errors
/// `MD_BOUND_EXCEEDED` for a plan above the bound.
pub(crate) fn bounded_plan(bytes: Vec<u8>) -> Result<Vec<u8>, MdError> {
    if bytes.len() > LB_READ_PLAN_ENCODED_MAX {
        tracing::error!(
            err.code = "MD_BOUND_EXCEEDED",
            bytes = bytes.len(),
            bound = LB_READ_PLAN_ENCODED_MAX,
            "md.lb_adapter: an encoded read plan above the META-1 carriage bound; refused, never truncated"
        );
        return Err(error(md::MD_BOUND_EXCEEDED));
    }
    Ok(bytes)
}

/// (S3.5 slice 3b-i; SEAM-03 owner's condition 2(iii)) The "planned with no source" warning, at most one line per
/// reason per [`LineageWarn::EVERY`], process-wide, each line carrying the count of that reason's lines suppressed since
/// the previous one (the `Retaken` pattern, keyed by reason). A derived version read often after its source is gone
/// would otherwise log on every read. Reasons are the fixed `&'static str` set of [`lineage_sources`], so the table is
/// bounded by it.
pub(crate) struct LineageWarn {
    /// (reason, the last emitted line's time, lines suppressed since it).
    last: std::sync::Mutex<Vec<(&'static str, std::time::Instant, u64)>>,
}

impl LineageWarn {
    pub(crate) const EVERY: std::time::Duration = std::time::Duration::from_secs(1);

    pub(crate) const fn new() -> Self {
        Self {
            last: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// One occurrence of `reason` at `now`: `Some(suppressed)` when this one is to be logged (with that reason's lines
    /// suppressed since its last line), `None` when it is suppressed (and counted).
    pub(crate) fn note(&self, reason: &'static str, now: std::time::Instant) -> Option<u64> {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match last.iter_mut().find(|(r, _, _)| *r == reason) {
            Some((_, at, suppressed)) if now.saturating_duration_since(*at) < Self::EVERY => {
                *suppressed = suppressed.saturating_add(1);
                None
            }
            Some((_, at, suppressed)) => {
                *at = now;
                Some(core::mem::take(suppressed))
            }
            None => {
                last.push((reason, now, 0));
                Some(0)
            }
        }
    }
}

/// The process-wide [`LineageWarn`].
static LINEAGE_WARN: LineageWarn = LineageWarn::new();

/// S3.5 slice 3b-i (SEAM-16 INV-EXT-27, INV-EXT-28): the sources of the derived version `generation` of
/// (`bucket`, `key`), whose ObjectVersion field 24 names `artifact`, read in the plan's own snapshot `snap` under the
/// request's `scope` only. The version is readable only through sources that pass every check here:
/// - its DerivedArtifact `0x17` row is present and names `artifact` (a row stored under another artifact is refused);
/// - every source the row names exists as an object version (never a delete marker) at its exact generation;
/// - every source's release row (`0x81`) is well formed and `Released`;
/// - every source's bucket exists in this namespace, so its name is known;
/// - no source is itself derived: a source with its own lineage would need its own sources checked, which this slice
///   does not do, so it fails closed.
///
/// The sources come only from the row, whose buckets are of the row's own namespace (its value header is checked
/// against `scope` on every read), never from the request. Each carries its bucket's name and, when it is not its key's
/// current version, its public version ID (SEAM-02 external form). Every check failure answers `Ok` with no source: the
/// lb refuses every read of a plan with `lineage_ref` and no source, while a DELETE of the version (no read) keeps its
/// plan. Each is logged with the generation and the reason only, never a bucket, key or name.
///
/// # Errors
/// The store's failure class, unchanged.
async fn lineage_sources<P: PolicySnapshot>(
    snap: &mut Prefetch<P>,
    scope: &NamespaceScope,
    bucket: BucketId,
    key: &ObjectKey,
    generation: InternalGenerationId,
    artifact: DerivedArtifactId,
) -> Result<Vec<LineageSource>, MdError> {
    let refused = |reason: &'static str| {
        // SEAM-18 INV-TEL-10: the generation, the reason and the suppressed count only; rate-limited per reason
        if let Some(suppressed) = LINEAGE_WARN.note(reason, std::time::Instant::now()) {
            tracing::warn!(
                err.code = "EXT_LINEAGE_DENIED",
                generation = ?generation,
                reason,
                suppressed,
                "md.lb_adapter: a derived version's lineage is not readable; planned with no source"
            );
        }
        Ok(Vec::new())
    };
    let row_key = DerivedArtifactKey {
        bucket,
        key: key.clone(),
        generation,
        artifact,
    }
    .encode_in(scope)?;
    let row = match read_record::<DerivedArtifact, _>(snap, row_key).await {
        Ok(Some(row)) => row,
        Ok(None) => return refused("no lineage row"),
        Err(e) if stored_state_refused(&e) => return refused("lineage row unreadable"),
        Err(e) => return Err(e),
    };
    // SEAM-03 INV-MD-38: the row names the artifact the version names
    if row.artifact() != Some(artifact) {
        return refused("lineage row names another artifact");
    }
    // the row's own check held its sources to shape; they are parsed again, never trusted as bytes
    let mut parsed = Vec::with_capacity(row.sources.len());
    for s in &row.sources {
        let ids = (
            <[u8; 16]>::try_from(s.bucket_id.as_slice())
                .ok()
                .and_then(|b| BucketId::from_bytes(b).ok()),
            ObjectKey::from_wire_bytes(&s.key).ok(),
            <[u8; 16]>::try_from(s.generation.as_slice())
                .ok()
                .and_then(|g| InternalGenerationId::from_bytes(g).ok()),
        );
        let (Some(b), Some(k), Some(g)) = ids else {
            return refused("a lineage source out of shape");
        };
        parsed.push((b, k, g));
    }
    // D37: every source's rows in one batch round (a bucket's record once), then read from that snapshot's cache
    let mut keys = Vec::with_capacity(parsed.len().saturating_mul(4));
    for (b, k, g) in &parsed {
        let (b, g) = (*b, *g);
        keys.push(
            ObjectVersionKey {
                bucket: b,
                key: k.clone(),
                generation: g,
            }
            .encode_in(scope)?,
        );
        keys.push(
            VersionReleaseRowKey {
                bucket: b,
                key: k.clone(),
                generation: g,
            }
            .encode_in(scope)?,
        );
        keys.push(
            ObjectHeadKey {
                bucket: b,
                key: k.clone(),
            }
            .encode_in(scope)?,
        );
        let record = BucketRecordKey { bucket: b }.encode_in(scope)?;
        if !keys.contains(&record) {
            keys.push(record);
        }
    }
    snap.prime(keys, MIXED_VALUE_MAX).await?;
    let mut sources = Vec::with_capacity(parsed.len());
    for (b, k, g) in parsed {
        let version_key = ObjectVersionKey {
            bucket: b,
            key: k.clone(),
            generation: g,
        }
        .encode_in(scope)?;
        let version = match read_record::<ObjectVersion, _>(snap, version_key).await {
            Ok(Some(v)) => v,
            Ok(None) => return refused("a lineage source does not exist"),
            Err(e) if stored_state_refused(&e) => return refused("a lineage source unreadable"),
            Err(e) => return Err(e),
        };
        if EntryKind::try_from(version.kind) != Ok(EntryKind::Object) {
            return refused("a lineage source is not an object version");
        }
        if !version.lineage_ref.is_empty() {
            return refused("a lineage source is itself derived");
        }
        let release_key = VersionReleaseRowKey {
            bucket: b,
            key: k.clone(),
            generation: g,
        }
        .encode_in(scope)?;
        let release = match read_record::<VersionReleaseRow, _>(snap, release_key).await {
            Ok(Some(r)) => r,
            Ok(None) => return refused("a lineage source has no release row"),
            Err(e) if stored_state_refused(&e) => {
                return refused("a lineage source's release row unreadable");
            }
            Err(e) => return Err(e),
        };
        // SEAM-05 INV-IO-49: a source that is not Released releases nothing, so neither does what was derived from it
        if release.receipt_refs().is_err() || release.state().ok() != Some(ReleaseState::Released) {
            return refused("a lineage source is not Released");
        }
        let record = match read_record::<BucketRecord, _>(
            snap,
            BucketRecordKey { bucket: b }.encode_in(scope)?,
        )
        .await
        {
            Ok(Some(r)) if bucket_name_ok(&r.name) => r,
            Ok(_) => return refused("a lineage source's bucket is not readable"),
            Err(e) if stored_state_refused(&e) => {
                return refused("a lineage source's bucket is not readable");
            }
            Err(e) => return Err(e),
        };
        let head = match read_record::<ObjectHead, _>(
            snap,
            ObjectHeadKey {
                bucket: b,
                key: k.clone(),
            }
            .encode_in(scope)?,
        )
        .await
        {
            Ok(h) => h,
            Err(e) if stored_state_refused(&e) => {
                return refused("a lineage source's head unreadable");
            }
            Err(e) => return Err(e),
        };
        // the current version is read as s3:GetObject, any other as s3:GetObjectVersion of its public ID
        let current = head.is_some_and(|h| h.current.as_slice() == g.as_bytes());
        let version_id = if current {
            None
        } else {
            match PublicVersionKind::try_from(version.public_version) {
                Ok(PublicVersionKind::Versioned) => {
                    Some(PublicVersionId::Versioned(VersionToken::of(g)))
                }
                Ok(PublicVersionKind::Null) => Some(PublicVersionId::Null),
                _ => return refused("a lineage source's public version unreadable"),
            }
        };
        sources.push(LineageSource {
            bucket: b,
            bucket_name: record.name,
            key: k.as_bytes().to_vec(),
            version_id,
            // S4.7 task 3 (the lineage pin): the exact version the row names, found Released above in this snapshot
            generation: g,
        });
    }
    Ok(sources)
}

/// `ttl_ms` of every skeleton plan (§3.16 skeleton item (f), D-open-3): validity relative to the response.
pub const PLAN_TTL_MS: u32 = 30_000;
/// The §3.23 token lifetime: a sealed plan never outlives it (4a's `/check-security` low).
pub const TOKEN_LIFETIME_MS: u64 = 24 * 3_600 * 1_000;
// The expiry cap in `seal_plan` (`min(now + PLAN_TTL_MS, now + TOKEN_LIFETIME_MS)`) cannot bind while the TTL is below
// the lifetime, so the plan's expiry is always `now + PLAN_TTL_MS`; this pins that at compile time, and raising the TTL
// to the lifetime or above fails the build instead of silently making the cap live (plan Amendment 4: the "expiry cap
// off" falsification row is vacuous by construction).
const _: () = assert!((PLAN_TTL_MS as u64) < TOKEN_LIFETIME_MS);
/// `LayoutTag` v1 (§3.16 skeleton item (f), M4): layout v1, one inline manifest page, every record a kind-1
/// segment-copy locator (R11). Any other layout is outside the skeleton subset.
pub const LAYOUT_V1: u8 = 0x01;
/// At most this many candidates per page (§3.16 `PageSummary`).
const CANDIDATES_MAX: usize = 4;

/// S4.32 S4f: the stored bytes one candidate node holds of a page: of its DATA records (the manifest's records,
/// an erasure-coded object's data members among them, both copies of a converted member counted on their own nodes),
/// and of its stripes' parity members.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct HeldBytes {
    pub(crate) data: u64,
    pub(crate) parity: u64,
}

/// S4.32 S4f (design §3.6 item 2, "cp-019 orders candidates with data-member holders first"): the candidate order of
/// page 0, then the cap. A holder of any data record leads every holder of parity only (a GET there reads data members
/// itself and fetches the rest; a parity-only holder must fetch every data member, or decode); within each tier the
/// node holding more bytes leads (M4), ties by node ID ascending (never by insertion or instance order). Today's
/// ResolveRead reads the page's records' rows only, so every candidate is a data holder and the order is M4's; a
/// parity-only holder ranks last once the stripes' parity rows are read here (owed: that needs the `0x25` descriptor
/// read in this crate).
pub(crate) fn order_candidates<T>(candidates: &mut Vec<(NodeId, T, HeldBytes)>) {
    candidates.sort_by(|(na, _, a), (nb, _, b)| {
        (b.data > 0)
            .cmp(&(a.data > 0))
            .then_with(|| b.data.cmp(&a.data))
            .then_with(|| b.parity.cmp(&a.parity))
            .then_with(|| na.as_bytes().cmp(nb.as_bytes()))
    });
    candidates.truncate(CANDIDATES_MAX);
}

/// S4.32 S3: drops from `candidates` each holder whose node the ClusterMembership `0x22` record, read in `snap`, has
/// Fenced or Removed, so the lb's walk of page 0 does not lead with a released node. No record: nothing is dropped. When
/// every candidate is released, the list stays as it is: an empty list would tell the lb that any storage serves the
/// version (SEAM-03 §3.16), and the lb's own membership view still routes nothing to those nodes (its 503).
///
/// # Errors
/// The store's failure class, or a record that does not decode (fail closed, as every other read of this snapshot).
async fn drop_released_holders<Q: PolicySnapshot>(
    snap: &mut Q,
    candidates: &mut Vec<(NodeId, CandidateHolder)>,
) -> Result<(), MdError> {
    use nv_stx_metadata::records::cluster_membership::{
        MemberState, cluster_membership_key, decode_cluster_membership,
    };
    let key = cluster_membership_key()?;
    let Some(v) = PolicySnapshot::get(snap, key.clone()).await? else {
        return Ok(());
    };
    let (record, _) = decode_cluster_membership(&key, &v)?;
    // SEAM-03 INV-MD-33: a hint, never authority: a released holder is passed over only while a live one remains
    let released = |n: &NodeId| {
        record
            .member(n.as_bytes())
            .is_some_and(|m| matches!(m.member_state(), MemberState::Fenced | MemberState::Removed))
    };
    if candidates.iter().any(|(n, _)| !released(n)) {
        candidates.retain(|(n, _)| !released(n));
    }
    Ok(())
}

/// S6.23 MAJOR-B: what a not-found read of `(bucket, key)` answers from the key's HeldKeyMarker `0x1D` and (only when
/// one is present) the ClusterMembership `0x22` record, both read in `snap` ([`crate::held_marker::not_found_answer`]).
/// A held key is counted and WARNed (bucket and key); a Removed holder's marker WARNs at most once a minute.
///
/// # Errors
/// The retryable `MD_AUTHORITY_UNAVAILABLE` when either read fails (never the not found).
pub(super) async fn held_answer<Q: PolicySnapshot>(
    snap: &mut Q,
    scope: &NamespaceScope,
    bucket: BucketId,
    key: &ObjectKey,
) -> Result<NotFound, NvStxError> {
    use nv_stx_metadata::records::cluster_membership::{
        cluster_membership_key, decode_cluster_membership,
    };
    let marker = match (HeldKeyMarkerKey {
        bucket,
        key: key.clone(),
    })
    .encode_in(scope)
    {
        Ok(k) => read_record::<HeldKeyMarker, _>(snap, k).await,
        Err(e) => Err(e),
    };
    let membership = if matches!(marker, Ok(Some(_))) {
        match cluster_membership_key().map_err(MdError::from) {
            Ok(k) => match PolicySnapshot::get(snap, k.clone()).await {
                Ok(None) => Ok(None),
                Ok(Some(v)) => decode_cluster_membership(&k, &v)
                    .map(|(r, _)| Some(r))
                    .map_err(MdError::from),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        }
    } else {
        Ok(None)
    };
    let answer = not_found_answer(marker, membership)?;
    match answer {
        NotFound::Held => {
            let n = HELD_READS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
            tracing::warn!(
                held_reads = n,
                namespace = %scope.namespace,
                bucket = %bucket,
                key = %String::from_utf8_lossy(key.as_bytes()),
                "S6.23 MAJOR-B: a read that would answer not found is answered retryable (503): a returning node \
                 still holds an acked PUT of the key (its HeldKeyMarker)"
            );
        }
        NotFound::RemovedHolder => {
            if REMOVED_WARN
                .note("removed holder", std::time::Instant::now())
                .is_some()
            {
                tracing::warn!(
                    namespace = %scope.namespace,
                    bucket = %bucket,
                    key = %String::from_utf8_lossy(key.as_bytes()),
                    "S6.23 MAJOR-B: a key's HeldKeyMarker names a Removed node; answered not found (the marker waits \
                     for the GC sweep)"
                );
            }
        }
        NotFound::Absent => {}
    }
    Ok(answer)
}

/// S6.23 MAJOR-B: not-found reads answered retryable because of a HeldKeyMarker, since this process started.
pub(super) static HELD_READS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// S6.23 MAJOR-B: the rate limit of the Removed-holder WARN.
static REMOVED_WARN: LineageWarn = LineageWarn::new();

fn policy_changed() -> NvStxError {
    error(auz::AUZ_POLICY_CHANGED)
}

fn concealed() -> NvStxError {
    error(err::ERR_CONCEALED_NOT_FOUND)
}

fn disabled() -> NvStxError {
    error(err::ERR_FEATURE_DISABLED)
}

fn id16(v: &[u8]) -> Result<[u8; 16], MdError> {
    v.try_into().map_err(|_| malformed())
}

pub(super) fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, b).as_ref());
    out
}

/// The context's guard kinds, before any read (§3.16 skeleton item (f) step 4; shared by `ResolveRead` and
/// `ListObjects`).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for an `NsPolicy` stripe ≥ 16 or an administrative kind. (S4.7) A `Folder` guard is a
/// data-plane kind: its FolderSecurity `0x40` row is re-read like every other pair (`check_context`).
pub(super) fn screen_guards(ctx: &LbVerifiedContext) -> Result<(), NvStxError> {
    for (k, _) in ctx.guards.pairs() {
        match k {
            PolicyGuardKey::NsPolicy { stripe } if *stripe >= STRIPES => {
                return Err(error(err::ERR_MALFORMED_MESSAGE));
            }
            // (SEAM-14 §3.12, S4.7) a GET's or HEAD's bound explicit ancestors
            PolicyGuardKey::Folder { .. }
            | PolicyGuardKey::NsPolicy { .. }
            | PolicyGuardKey::BucketPolicy { .. }
            | PolicyGuardKey::Credential { .. }
            | PolicyGuardKey::PrincipalMirror { .. }
            | PolicyGuardKey::TenantMirror => {}
            // the administrative kinds are outside the namespace (OD-MD-24); SystemMirror has no v1 emitter
            _ => return Err(error(err::ERR_MALFORMED_MESSAGE)),
        }
    }
    Ok(())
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
    /// C2 `ResolveRead` (SEAM-08 method 1; SEAM-03 0.22 §3.16 skeleton item (f)): the encoded `LbReadPlan` for one
    /// encoded `ResolveReadRequest` from the authenticated `peer`.
    ///
    /// # Errors
    /// - `ERR_MALFORMED_MESSAGE`: outside the fixed shape, or a context guard of an administrative kind or an `NsPolicy`
    ///   stripe ≥ 16 (before any read).
    /// - `AUZ_SERVICE_NOT_ASSIGNED`: not nv-stx-lb, an unknown or stale endpoint, a context scope other than the
    ///   endpoint's, or an unassigned member (uniform, before any read).
    /// - `ERR_FEATURE_DISABLED`: a
    ///   manifest of more than one page, an assembly's parts included (OD-MD-29). A one-page assembly (multipart) root
    ///   resolves, its holders those of its parts' records, each part root verified through its entry (SEAM-04
    ///   `verify_part`); a part root that fails that check is `MD_VALUE_MALFORMED`.
    /// - `AUZ_TIME_UNTRUSTED`: no trusted time.
    /// - `AUZ_POLICY_CHANGED`: the context's policy generation or a guard differs from the store (OD-MD-32, closed in
    ///   draft on SEAM-14 §3.11); the LB refreshes and re-evaluates once.
    /// - `ERR_CONCEALED_NOT_FOUND`: no head, no current version, or no version record, the same for a key of another
    ///   namespace and a key that exists nowhere (INV-MD-34: the GET's lookup answers alike).
    /// - `EXT_LINEAGE_DENIED` (S3.5 slice 3a): a version carrying lineage (ObjectVersion field 24) asked for by a
    ///   request that is not `lineage_aware`. The request names no purpose, so a lineage-unaware caller's DELETE is
    ///   refused too: an lb that sends the field guards GET, HEAD and COPY itself and gets the plan for its DELETE.
    ///   (S3.5 slice 3b-i) An aware caller's plan of such a version carries the sources [`lineage_sources`] vouched for
    ///   in this snapshot, or none when the lineage fails those checks: the lb then refuses every read of it (a plan
    ///   with `lineage_ref` and no sources) while its DELETE, which needs no source, still has the plan.
    /// - the store's failure class; `MD_VALUE_MALFORMED` / `MD_OWNERSHIP_MISMATCH` for malformed or foreign stored state.
    /// - `ERR_INTERNAL`: a token that cannot be sealed, an answer that cannot be encoded, or a holder directory that
    ///   answers one `InstanceId` at two generations (the generation is only the instance's fence).
    pub async fn resolve_read(
        &self,
        peer: &ServiceInstanceRef,
        request: &[u8],
    ) -> Result<Vec<u8>, NvStxError> {
        // SEAM-03 INV-MD-34: the fixed shape is checked before any read
        let req =
            wire::decode_resolve_read(request).map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?;
        let scope = self.accept_context(peer, &req.ctx)?;
        // S4.6 slice 3a: every selector resolves (versioning is the provider's to decide; reading a version is not);
        // `build_plan` reads a named version under this exact key only (SEAM-02 INV-DM-06)
        screen_guards(&req.ctx)?;
        // SEAM-14 OD-AUZ-05: the token's expiry is on trusted time, never the local wall clock (lane nv-stx's A2 on #565)
        let now = self
            .ports
            .clock
            .now_ms()
            .ok_or_else(|| error(auz::AUZ_TIME_UNTRUSTED))?;
        let key =
            ObjectKey::from_wire_bytes(&req.key).map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?;
        let mut raw = self.ports.store.snapshot().await?;
        // D37: this request's read-through cache over its one snapshot; the context, head, version and release row
        // arrive in two batch rounds instead of one serial read each
        let mut snap = Prefetch::new(&mut raw);
        let built = match prime_resolve(&mut snap, &scope, &req, &key).await {
            Ok(()) => self.build_plan(&mut snap, &scope, &req, &key, now).await,
            Err(e) => Err(e),
        };
        // S6.23 MAJOR-B (H2 ruled (A); nv-stx5's yes, item 4): the not-found path only (the concealed answer, or a
        // current delete marker the lb answers 404 NoSuchKey) reads the key's HeldKeyMarker in this same snapshot. The
        // context was checked above (`check_context`, after the lb's accepted decision), so the 503 is answered only
        // to a caller authorized on this key
        let built = match built {
            Err(e) if e.code() == err::ERR_CONCEALED_NOT_FOUND => {
                match held_answer(&mut snap, &scope, req.bucket, &key).await {
                    Ok(NotFound::Held) => Err(held_refusal()),
                    Ok(NotFound::Absent | NotFound::RemovedHolder) => Err(e),
                    Err(unavailable) => Err(unavailable),
                }
            }
            Ok(p)
                if p.kind == VersionKind::DeleteMarker
                    && !matches!(req.version, PublicVersionSelector::Id(_)) =>
            {
                match held_answer(&mut snap, &scope, req.bucket, &key).await {
                    Ok(NotFound::Held) => Err(held_refusal()),
                    Ok(NotFound::Absent | NotFound::RemovedHolder) => Ok(p),
                    Err(unavailable) => Err(unavailable),
                }
            }
            other => other,
        };
        // S3.5 slice 3b-i (SEAM-16 INV-EXT-27): a derived version's sources, vouched in this same snapshot
        let built = match built {
            Ok(mut p) => match p.lineage_ref {
                Some(artifact) => {
                    lineage_sources(&mut snap, &scope, req.bucket, &key, p.generation, artifact)
                        .await
                        .map(|sources| {
                            p.lineage_sources = sources;
                            p
                        })
                }
                None => Ok(p),
            },
            Err(e) => Err(e),
        };
        let plan = match built {
            Ok(p) => p,
            Err(e) => {
                if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH {
                    // an integrity failure names the endpoint and the code only: never a key, name or metadata
                    tracing::error!(
                        endpoint = ?req.ctx.endpoint,
                        code = ?e.code(),
                        "md.lb_adapter: read plan refused on malformed stored state"
                    );
                }
                return Err(e);
            }
        };
        // SEAM-03 INV-MD-34: the adapter checks its own answer before it leaves
        let bytes = wire::encode_lb_read_plan(&plan, req.window_pages)
            .map_err(|_| error(err::ERR_INTERNAL))?;
        bounded_plan(bytes)
    }

    async fn build_plan<Q: PolicySnapshot>(
        &self,
        snap: &mut Q,
        scope: &NamespaceScope,
        req: &nv_stx_metadata::lb_adapter::ResolveRead,
        key: &ObjectKey,
        now: u64,
    ) -> Result<LbReadPlan, MdError> {
        // (i) the context, at the snapshot's timestamp (SEAM-14 §3.11 step 3)
        self.check_context(snap, scope, &req.ctx).await?;
        // (ii) the head: absent, or no selected version, is the concealed answer (INV-MD-34, as `resolve`). S4.6 slice
        // 3a: `Null` selects the head's null version; a named version (`Id`) needs no head: its token is a candidate
        // generation, read below under this request's own (scope, bucket, exact key), so a token copied from another
        // key, bucket or namespace finds no version and is concealed alike (SEAM-02 INV-DM-06)
        let generation = match req.version {
            PublicVersionSelector::Id(t) => t.generation(),
            PublicVersionSelector::Current | PublicVersionSelector::Null => {
                // what the head selects, `None` for nothing (no head, or an empty selection); a selected id that does
                // not parse is malformed and refused as before
                let selected = match read_record::<ObjectHead, _>(
                    snap,
                    ObjectHeadKey {
                        bucket: req.bucket,
                        key: key.clone(),
                    }
                    .encode_in(scope)?,
                )
                .await?
                {
                    None => None,
                    Some(head) => {
                        let selected = if req.version != PublicVersionSelector::Null {
                            head.current
                        } else if !head.null_version.is_empty() {
                            head.null_version
                        } else {
                            // SEAM-03 INV-MD-34: a head written before slice 3a set `null_version` on a never-versioned
                            // bucket (#1705's served case): there every version is the null version, so it is the
                            // current one. The record is read in this snapshot; versioning never returns to
                            // Unversioned. On any other bucket (or none) the empty null version stays concealed
                            let record = read_record::<BucketRecord, _>(
                                snap,
                                BucketRecordKey { bucket: req.bucket }.encode_in(scope)?,
                            )
                            .await?;
                            match record {
                                Some(r) if r.versioning == Versioning::Unversioned as i32 => {
                                    head.current
                                }
                                _ => Vec::new(),
                            }
                        };
                        if selected.is_empty() {
                            None
                        } else {
                            Some(
                                InternalGenerationId::from_bytes(id16(&selected)?)
                                    .map_err(|_| malformed())?,
                            )
                        }
                    }
                };
                // SEAM-03 INV-MD-34: (S4.7 task 3, the M1 pin) what nv-stx-lb's ReadPolicyState compared the owner on
                // must be what this snapshot's head selects for the same selector: the same version, or still nothing.
                // A writer moved it in between (another version, a key created, a key deleted): refused before the
                // version's row is read, so nothing is served, and never the pinned older version, which may be in
                // reclaim or below the GC safe point. Absent: as before the fields
                let moved = match (req.expected_selection, selected) {
                    (None, _) | (Some(EvaluatedSelection::NoVersion), None) => false,
                    (Some(EvaluatedSelection::Version(g)), Some(s)) => g != s,
                    (Some(_), _) => true,
                };
                if moved {
                    // SEAM-18 INV-TEL-10: the code only, never the key or a generation
                    tracing::info!(
                        code = ?md::MD_SELECTION_MOVED,
                        "md.lb_adapter: a pinned ResolveRead found the head moved; nothing served"
                    );
                    return Err(error(md::MD_SELECTION_MOVED));
                }
                // the head absent, or selecting nothing, is the concealed answer (expected nothing included)
                selected.ok_or_else(concealed)?
            }
        };
        // (iii) the version: absent answers as `resolve` does (M3; INV-MD-34)
        let version = read_record::<ObjectVersion, _>(
            snap,
            ObjectVersionKey {
                bucket: req.bucket,
                key: key.clone(),
                generation,
            }
            .encode_in(scope)?,
        )
        .await?
        .ok_or_else(concealed)?;
        // (iv) the release row, at the same timestamp (CT-MD-64); a non-Released state is answered as read (M5)
        let release = read_record::<VersionReleaseRow, _>(
            snap,
            VersionReleaseRowKey {
                bucket: req.bucket,
                key: key.clone(),
                generation,
            }
            .encode_in(scope)?,
        )
        .await?
        .ok_or_else(malformed)?;
        let release_state = u32::try_from(release.release_state)
            .ok()
            .and_then(|c| release_state_from_code(c).ok())
            .ok_or_else(malformed)?;
        // SEAM-03 INV-MD-34: S4.6 (the XO's fail-closed ruling, 9 November 2026): a version named by its token must be
        // one a client can see. Only a `Versioned` version has a token; a null version's public ID is `null` (read
        // through the head above), and a superseded null version is gone to clients while its rows await reclamation.
        // So `Id(t)` naming a null version, current or superseded, is concealed exactly as an absent one (a version a
        // DELETE removed has no row and is concealed above), never served
        if matches!(req.version, PublicVersionSelector::Id(_))
            && PublicVersionKind::try_from(version.public_version)
                != Ok(PublicVersionKind::Versioned)
        {
            return Err(concealed());
        }
        // M6: the public version from the stored kind; the ID derives from the generation
        let public_version = match PublicVersionKind::try_from(version.public_version) {
            Ok(PublicVersionKind::Versioned) => {
                Some(PublicVersionId::Versioned(VersionToken::of(generation)))
            }
            Ok(PublicVersionKind::Null) => None,
            _ => return Err(malformed()),
        };
        // SEAM-16 INV-EXT-27: S3.5 slice 3a, field 24 read strictly (a present link that is not one non-zero id is
        // malformed, never an ordinary version). A caller that does not guard lineage itself never gets a derived
        // version's plan: its HEAD, zero-length GET and COPY source would be answered from the plan alone. The refusal
        // follows the concealment above, so it says nothing about a version the caller could not see
        let lineage_ref = match (version.lineage_ref.is_empty(), version.lineage()) {
            (true, _) => None,
            (false, Some(l)) => Some(l),
            (false, None) => return Err(malformed()),
        };
        if lineage_ref.is_some() && !req.lineage_aware {
            return Err(error(ext::EXT_LINEAGE_DENIED));
        }
        let last_modified_ms = u64::try_from(version.committed_at_ns / 1_000_000)
            .ok()
            .and_then(NonZeroU64::new)
            .ok_or_else(|| error(err::ERR_INTERNAL))?;
        let version_seq = VersionSeq::new(version.version_seq).ok_or_else(malformed)?;
        let common = |kind,
                      plan,
                      logical_length,
                      etag,
                      pages,
                      content_type,
                      user_metadata,
                      tags,
                      confidence| {
            LbReadPlan {
                plan,
                generation,
                version_seq,
                kind,
                logical_length,
                etag,
                release_state,
                pages,
                placement_generation: version.placement_generation,
                ttl_ms: PLAN_TTL_MS,
                confidence,
                public_version,
                last_modified_ms,
                content_type,
                user_metadata,
                tags,
                lineage_ref,
                // S3.5 slice 3b-i: filled by `lineage_sources` in this snapshot, after the plan is built
                lineage_sources: Vec::new(),
            }
        };
        match EntryKind::try_from(version.kind) {
            // (v) a delete marker: no token, no pages (D-open-1); the LB never dispatches a read for it
            Ok(EntryKind::DeleteMarker) => Ok(common(
                VersionKind::DeleteMarker,
                ReadPlanToken(Vec::new()),
                0,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                0,
            )),
            Ok(EntryKind::Object) => {
                // SEAM-03 INV-MD-33: B4, an inline version has no manifest and no record holders: one summary of the
                // whole object with no candidates and confidence 0 (a hint, never authority), as a multi-page manifest
                // answers; storage serves the bytes from the version it reads in its own snapshot
                let (pages, confidence, page_count) = if version.inline().is_some() {
                    let summary = PageSummary {
                        page: 0,
                        logical_start: 0,
                        logical_len: version.logical_length,
                        candidates: Vec::new(),
                        layout: LayoutTag::new(vec![LAYOUT_V1]).map_err(|_| malformed())?,
                    };
                    (vec![summary], 0, 1)
                } else {
                    self.one_page(snap, scope, &req.ctx.endpoint, (req.bucket, key), &version)
                        .await?
                };
                let plan = self.seal_plan(scope, req, generation, page_count, now)?;
                // S4.6: the version's ObjectTags 0x15 row at the same timestamp; absent is no tags. The body's own key
                // must be the one it is read under (read_record's self-key check), so another version's set never
                // answers
                let tags = read_record::<ObjectTags, _>(
                    snap,
                    ObjectTagsKey {
                        bucket: req.bucket,
                        key: key.clone(),
                        generation,
                    }
                    .encode_in(scope)?,
                )
                .await?
                .map(|t| {
                    t.tags
                        .into_iter()
                        .map(|t| TagEntry {
                            key: t.key,
                            value: t.value,
                        })
                        .collect()
                })
                .unwrap_or_default();
                Ok(common(
                    VersionKind::Object,
                    plan,
                    version.logical_length,
                    version.etag.clone(),
                    pages,
                    version.content_type.clone(),
                    version
                        .user_metadata
                        .iter()
                        .map(|m| UserMetadataEntry {
                            name: m.name.clone(),
                            value: m.value.clone(),
                        })
                        .collect(),
                    tags,
                    confidence,
                ))
            }
            _ => Err(malformed()),
        }
    }

    /// (vi) the object's root manifest page, verified against the version's root digest (SEAM-04 `verify_root`, R12),
    /// and its holders. Returns the `PageSummary` list, the plan's confidence and the manifest's page count. A
    /// multi-page manifest answers page 0 with no candidates (OD-MD-29). `endpoint` is for the log only. `obj` is the
    /// version's bucket and key, whose object group holds its pages and directory entries (D37 K2).
    async fn one_page<Q: PolicySnapshot>(
        &self,
        snap: &mut Q,
        scope: &NamespaceScope,
        endpoint: &EndpointId,
        obj: (BucketId, &ObjectKey),
        version: &ObjectVersion,
    ) -> Result<(Vec<PageSummary>, u8, u32), MdError> {
        let (bucket, key) = obj;
        let root = version.manifest_root.as_ref().ok_or_else(malformed)?;
        if root.page_count == 0 {
            return Err(malformed());
        }
        let manifest_id = id16(&root.manifest_id)?;
        let digest: [u8; 32] = root
            .root_digest
            .as_slice()
            .try_into()
            .map_err(|_| malformed())?;
        let page = read_record::<ManifestPageBody, _>(
            snap,
            ManifestPageKey {
                bucket,
                key: key.clone(),
                manifest: ManifestId::from_bytes(manifest_id).map_err(|_| malformed())?,
                page: 0,
            }
            .encode_in(scope)?,
        )
        .await?
        .ok_or_else(malformed)?;
        // SEAM-04 INV-PF-33: the digest chain is anchored in the version record. CP-019 has no keyed manifest
        // verification (no SEAM-15 `manifest-auth` key), so `Absent` is the only policy: a page carrying an auth_tag
        // fails here as malformed state, never accepted unverified (SEAM-03 §3.16 item (f), manifest authentication)
        let p = verify_root(page.as_bytes(), &digest, AuthTagPolicy::Absent, &sha256)
            .map_err(|_| malformed())?;
        // SEAM-03 INV-MD-05: the page belongs to this namespace and this manifest, page 0, of this object's length
        if p.tenant_id != *scope.tenant.as_bytes()
            || p.namespace_id != *scope.namespace.as_bytes()
            || p.manifest_id != manifest_id
            || p.page_number != 0
            || p.object_logical_length != version.logical_length
        {
            return Err(malformed());
        }
        // SEAM-03 INV-MD-33 OD-MD-29: a manifest of more than one page is served with page-0 hints only: one summary of
        // the whole object with no candidates and confidence 0 (a hint, never authority; the LB uses the head fields and
        // selects any eligible worker). The root page is verified above; storage's GET reads the full manifest under
        // its own snapshot (SEAM-05 §3.21), and the token seals the real page count
        let hint_only = || -> Result<_, MdError> {
            let summary = PageSummary {
                page: 0,
                logical_start: 0,
                logical_len: version.logical_length,
                candidates: Vec::new(),
                layout: LayoutTag::new(vec![LAYOUT_V1]).map_err(|_| malformed())?,
            };
            Ok((vec![summary], 0, root.page_count))
        };
        if root.page_count > 1 {
            // SEAM-04 INV-PF-33: the root's shape agrees with the page count: a multi-page manifest has an Interior
            // root (page_level ≥ 1, which the page decoder ties to the Interior form); a Leaf or Part root naming more
            // pages is malformed state (the converse, an Interior root of a one-page manifest, is refused below)
            if !matches!(p.entries, Entries::Interior(_)) {
                return Err(malformed());
            }
            return hint_only();
        }
        let entries = match (&p.entries, p.assembly) {
            (Entries::Leaf(entries), false) => entries.clone(),
            // PILOT multipart (the b1 GET 501): an assembled object's holders are its parts' record holders. The plan
            // stays the one page of the object; storage's GET descends the parts itself under its own snapshot
            (Entries::Part(parts), true) => {
                // D37: every part's root page in one batch read at this snapshot's timestamp, not one read per part
                let keys = parts
                    .iter()
                    .map(|part| {
                        ManifestPageKey {
                            // D37 K2: a part's pages sit in the upload's object group, the object assembled
                            bucket,
                            key: key.clone(),
                            manifest: ManifestId::from_bytes(part.part_manifest_id)
                                .map_err(|_| malformed())?,
                            page: 0,
                        }
                        .encode_in(scope)
                    })
                    .collect::<Result<Vec<_>, MdError>>()?;
                let pages = read_records::<ManifestPageBody, _>(
                    snap,
                    keys,
                    crate::authority::PAGE_VALUE_MAX,
                )
                .await?;
                let mut leaves = Vec::new();
                let mut paged = false;
                for (index, page) in pages.into_iter().enumerate() {
                    let bytes = page.ok_or_else(malformed)?;
                    // SEAM-04 INV-PF-33: a part root is reached only through its assembly entry, and is checked against
                    // the entry's digest, the assembly's owner and the entry's range before it is interpreted
                    let part_page =
                        verify_part(&p, index, bytes.as_bytes(), AuthTagPolicy::Absent, &sha256)
                            .map_err(|_| malformed())?;
                    match part_page.entries {
                        Entries::Leaf(es) => leaves.extend(es),
                        // q79 C7 (nv-stx's SEAM-05 ruling Q1, one level only): a part over 16 records has an Interior
                        // root over leaf pages of its own manifest; its holders are not read here (a hint, never
                        // authority), and storage's GET descends it under its own snapshot
                        Entries::Interior(_) if part_page.page_level == 1 => paged = true,
                        // any other part root form is outside the skeleton subset
                        _ => return Err(disabled()),
                    }
                }
                // SEAM-03 INV-MD-33 OD-MD-29: an assembly with a paged part is served as a multi-page manifest is,
                // page-0 hints only (one summary, no candidates, confidence 0)
                if paged {
                    return hint_only();
                }
                leaves
            }
            // SEAM-04 INV-PF-33: the ASSEMBLY flag and the entry kind disagree
            _ => return Err(malformed()),
        };
        // M4: per node, the stored bytes of the page's Protected records on it
        let mut by_node: Vec<(NodeId, u64)> = Vec::new();
        // D37: every record's directory row in one batch read at this snapshot's timestamp, not one read per record
        let keys = entries
            .iter()
            .map(|e| {
                RecordDirectoryKey {
                    bucket,
                    key: key.clone(),
                    record: RecordId::from_bytes(e.record_id).map_err(|_| malformed())?,
                }
                .encode_in(scope)
            })
            .collect::<Result<Vec<_>, MdError>>()?;
        for rec in read_records::<RecordDirectoryEntry, _>(
            snap,
            keys,
            crate::authority::DIRECTORY_VALUE_MAX,
        )
        .await?
        {
            let rec = rec.ok_or_else(malformed)?;
            if rec.protection_state != ProtectionState::Protected as i32 {
                continue;
            }
            for pl in &rec.placements {
                let node = NodeId::from_bytes(id16(&pl.node_id)?).map_err(|_| malformed())?;
                match by_node.iter_mut().find(|(n, _)| *n == node) {
                    Some((_, b)) => *b = b.saturating_add(rec.stored_length),
                    None => by_node.push((node, rec.stored_length)),
                }
            }
        }
        // a hint, never authority: a node with no current instance is skipped; one instance serving two nodes is one
        // candidate (L8)
        let mut candidates: Vec<(NodeId, CandidateHolder)> = Vec::new();
        for (node, bytes) in by_node {
            let Some(worker) = self.ports.holders.instance_of(&node) else {
                continue;
            };
            // SEAM-03 INV-MD-33 OD-MD-29: an instance is its InstanceId and the generation only its fence, so the merge
            // keys on the ID. The holder directory answering one ID at two generations broke its contract: refused,
            // never one picked silently
            match candidates
                .iter_mut()
                .find(|(_, c)| c.worker.id == worker.id)
            {
                Some((_, c)) if c.worker.generation == worker.generation => {
                    c.local_encoded_bytes = c.local_encoded_bytes.saturating_add(bytes);
                }
                Some(_) => {
                    // names the endpoint and the code only: never a node, instance, key or metadata
                    tracing::error!(
                        endpoint = ?endpoint,
                        code = ?err::ERR_INTERNAL,
                        "md.lb_adapter: read plan refused: the holder directory answered one instance at two generations"
                    );
                    return Err(error(err::ERR_INTERNAL));
                }
                None => candidates.push((
                    node,
                    CandidateHolder {
                        worker,
                        local_encoded_bytes: bytes,
                    },
                )),
            }
        }
        // S4.32 S3: with more than one candidate, a holder the membership has Fenced or Removed is dropped before the
        // cap, so it neither leads the list nor takes a live holder's place. A single holder reads nothing more
        if candidates.len() > 1 {
            drop_released_holders(snap, &mut candidates).await?;
        }
        // S4.32 S4f: data-member holders first (every holder here holds the page's data records)
        let mut candidates: Vec<(NodeId, CandidateHolder, HeldBytes)> = candidates
            .into_iter()
            .map(|(n, c)| {
                let data = c.local_encoded_bytes;
                (n, c, HeldBytes { data, parity: 0 })
            })
            .collect();
        order_candidates(&mut candidates);
        let confidence = if candidates.is_empty() { 0 } else { 100 };
        let summary = PageSummary {
            page: 0,
            logical_start: 0,
            logical_len: version.logical_length,
            candidates: candidates.into_iter().map(|(_, c, _)| c).collect(),
            layout: LayoutTag::new(vec![LAYOUT_V1]).map_err(|_| malformed())?,
        };
        Ok((vec![summary], confidence, 1))
    }

    /// The kind-8 token: bucket-bound, `scope_generation` = the context's endpoint generation, the manifest's real
    /// `page_count` with page 1 answered (`next_page` 1), expiring `PLAN_TTL_MS` after trusted `now`, never past the
    /// §3.23 lifetime (SEAM-02 §3.14 header fields; L4).
    fn seal_plan(
        &self,
        scope: &NamespaceScope,
        req: &nv_stx_metadata::lb_adapter::ResolveRead,
        generation: InternalGenerationId,
        page_count: u32,
        now: u64,
    ) -> Result<ReadPlanToken, MdError> {
        let payload = ReadPlanPayload::new(
            req.bucket,
            req.key.clone(),
            generation,
            req.range,
            page_count,
            1,
        )
        .and_then(|p| read_plan::encode(&p))
        .map_err(|_| error(err::ERR_INTERNAL))?;
        let expires = now
            .saturating_add(u64::from(PLAN_TTL_MS))
            .min(now.saturating_add(TOKEN_LIFETIME_MS));
        let header = TokenHeader {
            kind: TokenKind::ReadPlan,
            authority: AuthorityScope::Cluster(self.ports.cluster),
            scope: *scope,
            bucket: Some(req.bucket),
            scope_generation: req.ctx.endpoint_generation.get(),
            expires_at_ms: NonZeroU64::new(expires).ok_or_else(|| error(err::ERR_INTERNAL))?,
            sealing_key_id: 0,
        };
        // SEAM-03 INV-MD-27: a seal failure is ERR_INTERNAL, logged by the sealer with the key ID only
        let token = self.sealer.seal(&self.ports.ring, &header, &payload, now)?;
        Ok(ReadPlanToken(token))
    }

    /// The acceptance rule of skeleton item (c) for a request carrying an `LbVerifiedContext` (shared by `ResolveRead`
    /// and `ListObjects`): the peer is nv-stx-lb, the endpoint is current, the context's scope is the endpoint's, and
    /// the member is assigned to it. Returns that scope.
    ///
    /// # Errors
    /// `AUZ_SERVICE_NOT_ASSIGNED`, uniform, before any read.
    pub(super) fn accept_context(
        &self,
        peer: &ServiceInstanceRef,
        ctx: &LbVerifiedContext,
    ) -> Result<NamespaceScope, NvStxError> {
        // SEAM-03 INV-MD-61: the acceptance rule of skeleton item (c), with its one uniform answer
        if peer.role != ServiceRole::Lb {
            return Err(not_assigned());
        }
        let scope = self
            .ports
            .endpoints
            .namespace_of(&ctx.endpoint, ctx.endpoint_generation)
            .ok_or_else(not_assigned)?;
        // SEAM-03 INV-MD-02: the verified context names the endpoint's namespace, never another
        if scope != ctx.scope {
            return Err(not_assigned());
        }
        if !self.ports.assignments.is_assigned(peer, &scope) {
            return Err(not_assigned());
        }
        Ok(scope)
    }

    /// The verified context against the store at the snapshot's timestamp (SEAM-14 §3.11 step 3; shared by
    /// `ResolveRead` and `ListObjects`): NsPolicy stripe 0 equals the context's policy generation, and every guard pair
    /// is current.
    ///
    /// # Errors
    /// `AUZ_POLICY_CHANGED` for a moved generation or a named guard with no record; `MD_VALUE_MALFORMED` for malformed
    /// or structurally absent state; the store's failure class.
    pub(super) async fn check_context<Q: PolicySnapshot>(
        &self,
        snap: &mut Q,
        scope: &NamespaceScope,
        ctx: &LbVerifiedContext,
    ) -> Result<(), MdError> {
        let ns0 = read_record::<PolicyStripe, _>(
            snap,
            PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe: 0,
            }
            .encode_in(scope)?,
        )
        .await?
        .ok_or_else(malformed)?;
        // SEAM-03 INV-MD-16 OD-MD-30: all S namespace stripes carry the one policy generation; stripe 0 answers
        if ns0.policy_generation != ctx.policy_generation.get() {
            return Err(policy_changed());
        }
        // the stripe 0 this snapshot just read answers an `NsPolicy{0}` guard pair without a second read (0.25)
        let stripe0 = NonZeroU64::new(ns0.policy_generation).ok_or_else(malformed)?;
        // D37 item 3: owned pairs, so no borrowing iterator is held across a read and the future stays `Send`; bounded by
        // MAX_POLICY_GUARDS (1,024)
        let pairs: Vec<(PolicyGuardKey, NonZeroU64)> =
            ctx.guards.pairs().map(|(k, g)| (k.clone(), g)).collect();
        // S3.5 key-on item 7: the one shared comparison (CP-019's publication PolicyGuards guard calls it too)
        match compare_guards(snap, scope, &pairs, &self.ports.guards, stripe0, None).await? {
            GuardsRead::Current => Ok(()),
            // SEAM-03 INV-MD-34 OD-MD-32: a moved pair, a deleted bound folder and a caller-named guard with no record
            // all changed under the decision
            GuardsRead::Moved | GuardsRead::Unknown => Err(policy_changed()),
        }
    }
}

#[cfg(test)]
#[path = "lb_adapter_resolve_tests.rs"]
mod tests;
