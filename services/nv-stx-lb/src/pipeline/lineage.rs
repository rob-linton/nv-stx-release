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
//! Storage re-checks the lineage row and the sources' release in its own snapshot on every pinned read (defence in
//! depth) and refuses an unpinned (current, unresolved) read of a derived version, which the relay then resolves and
//! guards here before reading it pinned. A DELETE is not a read and never comes here.

use nv_stx_errors::{ErrorCode, RetryClass, auz, ext, md};
use nv_stx_locks::time::{MonotonicClock, QualifiedNow};
use nv_stx_metadata::lb_adapter::{EvaluatedSelection, LbReadPlan, LineageSource};
use nv_stx_s3::adapter::S3Error;
use nv_stx_s3::op::S3OperationId;
use nv_stx_s3::sigv4::{CredentialRestrictionView, EndpointBindingRef};
use nv_stx_types::PublicVersionId;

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
        for (index, source) in plan.lineage_sources.iter().enumerate() {
            // boxed: two policy reads and a decision, which would otherwise grow every read path's future past
            // clippy::large_futures' 16 KiB; paid only for a derived version
            if let Err(code) = Box::pin(self.source_decided(r, caller, source)).await {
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
    /// on, and that generation must be the source's: see [`owner_pinned_to`].
    async fn source_decided(
        &self,
        r: &Relay<'_, '_>,
        caller: Caller<'_>,
        source: &LineageSource,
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
        // SEAM-14 INV-AUZ-21: never from the policy cache; each source is read and decided afresh
        let answer = authz::read_policy_state(
            &self.meta,
            r.header,
            r.ev,
            &source.bucket_name,
            Some(&source.key),
            &chain,
        )
        .await?;
        // SEAM-16 INV-EXT-28: the source's own bucket, of this namespace; a name re-bound to another bucket is refused
        if answer.bucket.as_ref().map(|b| b.bucket) != Some(source.bucket) {
            return Err(auz::AUZ_DENIED);
        }
        // S4.7 task 3, the lineage pin: before any decision, so no owner of another version is ever decided on
        owner_pinned_to(source, answer.caller_is_owner, answer.evaluated_selection)?;
        authz::decide(&parts, &answer).map(|_| ())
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
