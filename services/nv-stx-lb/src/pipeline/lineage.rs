//! S3.5 slice 3b-i: the lb half of SEAM-16's `LineageGuard` (INV-EXT-27): a derived output is readable only by a caller
//! who may read every one of its sources, and only while every source is Released.
//!
//! CP-019 answers a derived version's `ResolveRead` (`lineage_aware`) with the sources its DerivedArtifact `0x17` row
//! names, each found and Released in the plan's own snapshot (`LbReadPlan` field 18), or with none when that check
//! fails. Before a GET, HEAD, range GET, COPY or UploadPartCopy source, GetObjectTagging, GetObjectRetention or
//! GetObjectLegalHold answers anything from such a plan, [`Pipeline::guard_lineage`]:
//! 1. refuses a plan with `lineage_ref` and no source (CP-019's refusal, or a CP-019 from before field 18): fail closed;
//! 2. for each source, runs the very evaluation a direct `GetObject` of it by the same caller runs
//!    ([`super::authz::read_policy_state`] and [`super::authz::decide`]; `s3:GetObjectVersion` when the source is not
//!    its key's current version, and the folder ACL layer of its own key), in the request's namespace only (the
//!    endpoint the request arrived on names it, and the sources' buckets are named by name within it); (S4.7 task 3,
//!    the lineage pin, graded MAJOR by the XO) for a source read through its head (no version ID, or `null`), an
//!    answer that compared the caller with an owner (`caller_is_owner`, field 12) must name the generation it compared
//!    (field 13), and that generation must be the source's own (`LineageSource` field 5, the version the plan's
//!    snapshot found Released), else `MD_SELECTION_MOVED` (503 SlowDown; field 14 `NoVersion` too, the source gone): the owner decided is always the owner of the
//!    bytes the derived output came from, never a later overwrite's. A fresh plan, from the client's retry, is what
//!    follows a move, so nothing is re-decided here. No owner answered (no folder, no caller principal, a closed gate,
//!    or a storage without HELLO bit 24): no compare. A Versioned source is exact already;
//! 3. refuses the request on any deny, with the one `EXT_LINEAGE_DENIED` (403 `AccessDenied`), whose rendering names no
//!    source bucket, key or reason. A transient failure (retry class `backoff`) keeps its own code.
//!
//! (S3.5 slice 3b-ii, the M1 bound) A plan naming more than [`MAX_LINEAGE_SOURCE_BUCKETS`] distinct source buckets is
//! refused `EXT_LINEAGE_DENIED` before any source is read (fail closed, never a partial evaluation). Within one guard
//! call a policy read is made at most once per distinct (source bucket, folder chain): sources sharing their bucket
//! and their key's candidate folders share the one read's answer, each still decided on its own key. Two keys in the
//! same bucket under different folders are two reads, as the folder ACL layer reads each key's own ancestors. (Merged
//! with S4.7 task 3) An answer that compared an owner names one object's owner, so it is shared only with a source
//! naming the same object; the reads made are counted against the same bound of 16, and over it is refused.
//!
//! Storage re-checks the lineage row and the sources' release in its own snapshot on every pinned read (defence in
//! depth) and refuses an unpinned (current, unresolved) read of a derived version, which the relay then resolves and
//! guards here before reading it pinned. A DELETE is not a read and never comes here.

use nv_stx_errors::{ErrorCode, RetryClass, auz, ext, md};
use nv_stx_locks::time::{MonotonicClock, QualifiedNow};
use nv_stx_metadata::lb_adapter::{
    EvaluatedSelection, LbReadPlan, LineageSource, PolicyStateAnswer,
};
use nv_stx_metadata::records::derived_artifact::MAX_LINEAGE_SOURCE_BUCKETS;
use nv_stx_s3::adapter::S3Error;
use nv_stx_s3::op::S3OperationId;
use nv_stx_s3::sigv4::{CredentialRestrictionView, EndpointBindingRef};
use nv_stx_types::PublicVersionId;
use nv_stx_types::id::{BucketId, InternalGenerationId};

use super::Pipeline;
use super::authn::GrantFacts;
use super::authz;
use super::relay::Relay;

// (SEAM-03 owner's condition 3) CP-019 refuses a plan encoded past its restated bound (`LB_READ_PLAN_ENCODED_MAX`, as
// nv-stx-metadata has no nv-stx-rpc edge); this crate links both, so the two numbers are held equal at compile time
const _: () = assert!(
    nv_stx_metadata::lb_adapter::LB_READ_PLAN_ENCODED_MAX == nv_stx_rpc::meta::MAX_LB_READ_PLAN
);

/// Who asks: what a direct `GetObject` by the same caller is decided on, beside the request's evidence and META header
/// (both in [`Relay`]).
#[derive(Clone, Copy)]
pub(crate) struct Caller<'a> {
    /// The endpoint the request arrived on (its SNI binding): the namespace every source is read in.
    pub(crate) endpoint: &'a EndpointBindingRef,
    /// The verified grant's binding.
    pub(crate) grant: GrantFacts,
    /// The verified grant's restriction.
    pub(crate) restriction: Option<&'a CredentialRestrictionView>,
    /// Trusted time's lower bound, in Unix milliseconds (the folder layer's mapping window).
    pub(crate) lower_ms: u64,
    /// Trusted time's upper bound.
    pub(crate) upper_ms: u64,
}

impl<'a> Caller<'a> {
    /// The caller of one request, at its qualified time `now` (read once at the head).
    pub(crate) fn new(
        endpoint: &'a EndpointBindingRef,
        grant: GrantFacts,
        restriction: Option<&'a CredentialRestrictionView>,
        now: &QualifiedNow,
    ) -> Self {
        Self {
            endpoint,
            grant,
            restriction,
            // a pre-epoch bound (never on a qualified clock) is 0, so no mapping is ever valid at it
            lower_ms: u64::try_from(now.lower().as_millis()).unwrap_or(0),
            upper_ms: u64::try_from(now.upper().as_millis()).unwrap_or(0),
        }
    }
}

/// The one refusal of a derived version's read: `EXT_LINEAGE_DENIED`, rendered 403 `AccessDenied` from the registry
/// template alone, so it names no source.
fn denied() -> S3Error {
    S3Error::code(ext::EXT_LINEAGE_DENIED)
}

/// A failure that says nothing about the source's rights: an outage whose retry class is `backoff` keeps its own code
/// (a 503 the client retries), never a verdict.
fn transient(code: ErrorCode) -> bool {
    nv_stx_errors::registry::lookup(code).is_some_and(|e| e.retry() == RetryClass::Backoff)
}

/// Whether `sources` name more than [`MAX_LINEAGE_SOURCE_BUCKETS`] distinct buckets (at most 64 sources: a bounded
/// scan, stopping at the first bucket over the cap).
fn over_bucket_cap(sources: &[LineageSource]) -> bool {
    let mut seen: Vec<BucketId> = Vec::with_capacity(MAX_LINEAGE_SOURCE_BUCKETS);
    for s in sources {
        if !seen.contains(&s.bucket) {
            if seen.len() == MAX_LINEAGE_SOURCE_BUCKETS {
                return true;
            }
            seen.push(s.bucket);
        }
    }
    false
}

/// The most distinct policy evaluations one guard call makes (SEAM-05 owner's ruling, 13 November 2026, the M1 bound):
/// each costs at most `authz::POLICY_READS` reads, so a derived read is bounded at 16 × 4.
pub(super) const MAX_LINEAGE_POLICY_READS: usize = 16;

/// Whether `sources` need more than [`MAX_LINEAGE_POLICY_READS`] distinct (bucket, folder chain) evaluations: the
/// fewest reads the guard call can make (a bounded scan of at most 64 sources). An answer that compared an owner is
/// not shared across objects ([`ReadCache`]), so the call also counts the reads it makes against the same bound.
fn over_read_cap(sources: &[LineageSource]) -> bool {
    let mut seen: Vec<FolderSlot> = Vec::with_capacity(MAX_LINEAGE_POLICY_READS);
    for s in sources {
        let slot = folder_slot_of(s);
        if !seen.contains(&slot) {
            if seen.len() == MAX_LINEAGE_POLICY_READS {
                return true;
            }
            seen.push(slot);
        }
    }
    false
}

/// The longest candidate folder of `key` (through its last `/` that is not the key's own last byte; empty for none):
/// with the key's `too_long`, it fixes the folder chain a policy read sends ([`authz::folder_chain_of`]), so two sources
/// with equal values here send the same chain.
fn folder_of(key: &[u8]) -> &[u8] {
    let last = key.len().saturating_sub(1);
    key.iter()
        .take(last)
        .rposition(|b| *b == b'/')
        .and_then(|i| key.get(..=i))
        .unwrap_or_default()
}

/// The folder half of a read: the source bucket, the key's folder and `too_long`.
type FolderSlot = (BucketId, Vec<u8>, bool);

/// The object a read asked about: the bucket, the key, the generation the plan found Released, how the version was
/// named (0 the head, 1 `null`, 2 a version ID; `PublicVersionId` itself is never a cache key, SEAM-02 INV-DM-06) and
/// the key's `too_long`.
type ObjectSlot = (BucketId, Vec<u8>, InternalGenerationId, u8, bool);

/// The [`FolderSlot`] of one source.
fn folder_slot_of(s: &LineageSource) -> FolderSlot {
    let (_, too_long) = authz::folder_chain_of(&s.key);
    (s.bucket, folder_of(&s.key).to_vec(), too_long)
}

/// The [`ObjectSlot`] of one source.
fn object_slot_of(s: &LineageSource) -> ObjectSlot {
    let (_, too_long) = authz::folder_chain_of(&s.key);
    let named = match s.version_id {
        None => 0,
        Some(PublicVersionId::Null) => 1,
        Some(PublicVersionId::Versioned(_)) => 2,
    };
    (s.bucket, s.key.clone(), s.generation, named, too_long)
}

/// The policy reads one guard call made, each with the folder and the object it asked about. (S4.7 task 3, merged with
/// S3.5's M1 bound) Read #2 names the request's one key and version, and beside a Present folder CP-019 answers that
/// object's owner (`caller_is_owner`, `evaluated_selection`). So a read is reused for another source only when it asked
/// about the same object, or when it shares the folder and answered no owner (nothing in it is the object's own); an
/// answer that compared an owner is never decided on for another object.
type ReadCache = Vec<(FolderSlot, ObjectSlot, PolicyStateAnswer)>;

/// The cached answer `source` may be decided on, if any (see [`ReadCache`]).
fn cached<'c>(reads: &'c ReadCache, source: &LineageSource) -> Option<&'c PolicyStateAnswer> {
    let object = object_slot_of(source);
    let folder = folder_slot_of(source);
    reads
        .iter()
        .find(|(_, o, _)| *o == object)
        .or_else(|| {
            reads
                .iter()
                .find(|(f, _, a)| *f == folder && a.caller_is_owner.is_none())
        })
        .map(|(_, _, a)| a)
}

impl<C: MonotonicClock> Pipeline<C> {
    /// SEAM-16 INV-EXT-27: `Ok` when `plan` is no derived version, or when the caller of `r` may read every source it
    /// carries; else the one `EXT_LINEAGE_DENIED`. Runs before any capability, byte or answer from the plan.
    ///
    /// # Errors
    /// `EXT_LINEAGE_DENIED` for a plan with `lineage_ref` and no source, a relay with no caller, or any source the caller
    /// may not read (absent, concealed, denied, restricted, moved); a transient failure's own code.
    pub(super) async fn guard_lineage(
        &self,
        r: &Relay<'_, '_>,
        plan: &LbReadPlan,
    ) -> Result<(), S3Error> {
        if plan.lineage_ref.is_none() {
            return Ok(());
        }
        // SEAM-16 INV-EXT-27: no source vouched for (CP-019 refused the lineage, or predates field 18): fail closed
        if plan.lineage_sources.is_empty() {
            tracing::info!(
                err.code = ext::EXT_LINEAGE_DENIED.name(),
                reason = "no source in the plan",
                "lineage: a derived version's read refused"
            );
            return Err(denied());
        }
        let Some(caller) = r.caller else {
            tracing::error!("lineage: a derived version's read reached a relay with no caller");
            return Err(denied());
        };
        // SEAM-16 INV-EXT-35: (the M1 bound) over the distinct-bucket cap is refused before any source is read: fail
        // closed, never a partial evaluation
        if over_bucket_cap(&plan.lineage_sources) {
            tracing::info!(
                err.code = ext::EXT_LINEAGE_DENIED.name(),
                reason = "source buckets over the cap",
                cap = MAX_LINEAGE_SOURCE_BUCKETS,
                "lineage: a derived version's read refused"
            );
            return Err(denied());
        }
        // (SEAM-05 owner's ruling, 13 November 2026: the M1 bound) at most MAX_LINEAGE_POLICY_READS distinct
        // (bucket, folder chain) evaluations per guard call, so a derived read costs a bounded number of policy reads
        // whatever its sources' folders; over it is refused before any source is read
        if over_read_cap(&plan.lineage_sources) {
            tracing::info!(
                err.code = ext::EXT_LINEAGE_DENIED.name(),
                reason = "source policy reads over the cap",
                cap = MAX_LINEAGE_POLICY_READS,
                "lineage: a derived version's read refused"
            );
            return Err(denied());
        }
        let mut reads = ReadCache::new();
        for (index, source) in plan.lineage_sources.iter().enumerate() {
            // boxed: two policy reads and a decision, which would otherwise grow every read path's future past
            // clippy::large_futures' 16 KiB; paid only for a derived version
            if let Err(code) = Box::pin(self.source_decided(r, caller, source, &mut reads)).await {
                if transient(code) {
                    return Err(S3Error::code(code));
                }
                // SEAM-18 INV-TEL-10: the source's position and the code only, never its bucket or key
                tracing::info!(
                    err.code = ext::EXT_LINEAGE_DENIED.name(),
                    source = index,
                    cause = code.name(),
                    "lineage: a derived version's read refused"
                );
                return Err(denied());
            }
        }
        Ok(())
    }

    /// One source, decided exactly as a direct `GetObject` of it (`GetObjectVersion` for a named version) by `r`'s caller
    /// is: read #1 and #2 of its bucket by name, in the endpoint's namespace, then `decide` with its key's folder chain.
    /// The answered bucket must be the source's own: a name that now names another bucket is refused. (S4.7 task 3, the
    /// lineage pin) For a source read through its head, an answered owner must come with the generation it was compared
    /// on, and that generation must be the source's: see [`owner_pinned_to`]. A read this guard call already made for
    /// the source's [`ReadSlot`] (the same object asked the same way) is reused from `reads`.
    async fn source_decided(
        &self,
        r: &Relay<'_, '_>,
        caller: Caller<'_>,
        source: &LineageSource,
        reads: &mut ReadCache,
    ) -> Result<(), ErrorCode> {
        // S4.7 task 3: the source's own version (its public version ID, `None` for the current one) names its owner
        let (chain, too_long) = authz::folder_ask_of(
            &source.key,
            Ok::<_, core::convert::Infallible>(source.version_id),
        );
        let parts = authz::DecideParts {
            endpoint: caller.endpoint,
            cluster: self.cluster,
            op: S3OperationId::GetObject,
            key: Some(&source.key),
            evidence: r.ev,
            grant: caller.grant,
            restriction: caller.restriction,
            // (SEAM-07 owner's condition 6) a version other than the current one is s3:GetObjectVersion
            version_selected: source.version_id.is_some(),
            bypass_requested: false,
            windows: Some(authz::WindowsInputs {
                ask: &chain,
                too_long,
                lower_ms: caller.lower_ms,
                upper_ms: caller.upper_ms,
                access: authz::WindowsAccess::Read,
            }),
        };
        if cached(reads, source).is_none() {
            // (the M1 bound, counted on the reads made: an answer that compared an owner is not shared across objects)
            // over MAX_LINEAGE_POLICY_READS is refused, fail closed
            if reads.len() >= MAX_LINEAGE_POLICY_READS {
                tracing::info!(
                    err.code = ext::EXT_LINEAGE_DENIED.name(),
                    reason = "source policy reads over the cap",
                    cap = MAX_LINEAGE_POLICY_READS,
                    "lineage: a derived version's read refused"
                );
                return Err(ext::EXT_LINEAGE_DENIED);
            }
            // SEAM-14 INV-AUZ-21: never from the policy cache; each read is made afresh in this request, once
            let answer = authz::read_policy_state(
                &self.meta,
                r.header,
                r.ev,
                &source.bucket_name,
                Some(&source.key),
                &chain,
            )
            .await?;
            reads.push((folder_slot_of(source), object_slot_of(source), answer));
        }
        let Some(answer) = cached(reads, source) else {
            return Err(auz::AUZ_DENIED);
        };
        // SEAM-16 INV-EXT-28: the source's own bucket, of this namespace; a name re-bound to another bucket is refused
        if answer.bucket.as_ref().map(|b| b.bucket) != Some(source.bucket) {
            return Err(auz::AUZ_DENIED);
        }
        // S4.7 task 3, the lineage pin: before any decision, so no owner of another version is ever decided on
        owner_pinned_to(source, answer.caller_is_owner, answer.evaluated_selection)?;
        authz::decide(&parts, answer).map(|_| ())
    }
}

/// S4.7 task 3, the lineage pin (graded MAJOR by the XO; nv-stx5's conditions): whether a source policy read's owner
/// comparison may be decided on for `source`.
/// - a Versioned source: yes (its version ID names the exact version, so field 13 is absent by design);
/// - no owner answered (field 12 absent: no folder, no caller principal, a closed gate, or no HELLO bit 24): yes, no
///   pin is needed and the folder layer treats the owner as unknown;
/// - an owner answered for a source read through its head (no version ID, or `null`): only beside field 13 naming the
///   source's own generation; the oneof absent, naming another version (the source overwritten since the plan's
///   snapshot), or `NoVersion` (field 14: the source vanished since the plan) is `MD_SELECTION_MOVED`, a 503 SlowDown
///   the client retries with a fresh plan.
///
/// # Errors
/// `MD_SELECTION_MOVED` as above.
pub(super) fn owner_pinned_to(
    source: &LineageSource,
    caller_is_owner: Option<bool>,
    evaluated: Option<EvaluatedSelection>,
) -> Result<(), ErrorCode> {
    if matches!(source.version_id, Some(PublicVersionId::Versioned(_))) || caller_is_owner.is_none()
    {
        return Ok(());
    }
    if evaluated == Some(EvaluatedSelection::Version(source.generation)) {
        return Ok(());
    }
    // SEAM-18 INV-TEL-10: the code and which case only, never the source's bucket, key, principal or generation
    tracing::info!(
        err.code = md::MD_SELECTION_MOVED.name(),
        evaluated = evaluated.is_some(),
        "lineage: a source's owner was compared on another version than the plan's; refused, retry with a fresh plan"
    );
    Err(md::MD_SELECTION_MOVED)
}
