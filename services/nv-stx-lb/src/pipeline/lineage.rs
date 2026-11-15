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
//!    endpoint the request arrived on names it, and the sources' buckets are named by name within it); (S4.7 task 3)
//!    a decision that resolved `CREATOR OWNER` on the version a source's head selected is held to that generation by
//!    one pinned `ResolveRead` of the source, decided and resolved once more on `MD_SELECTION_MOVED`;
//! 3. refuses the request on any deny, with the one `EXT_LINEAGE_DENIED` (403 `AccessDenied`), whose rendering names no
//!    source bucket, key or reason. A transient failure (retry class `backoff`) keeps its own code.
//!
//! Storage re-checks the lineage row and the sources' release in its own snapshot on every pinned read (defence in
//! depth) and refuses an unpinned (current, unresolved) read of a derived version, which the relay then resolves and
//! guards here before reading it pinned. A DELETE is not a read and never comes here.

use nv_stx_errors::{ErrorCode, RetryClass, auz, ext, md};
use nv_stx_locks::time::{MonotonicClock, QualifiedNow};
use nv_stx_metadata::lb_adapter::{LbReadPlan, LineageSource};
use nv_stx_s3::adapter::S3Error;
use nv_stx_s3::op::S3OperationId;
use nv_stx_s3::sigv4::{CredentialRestrictionView, EndpointBindingRef};
use nv_stx_types::{PublicVersionId, PublicVersionSelector};

use super::Pipeline;
use super::authn::GrantFacts;
use super::authz;
use super::relay::Relay;
use crate::meta::MetaHeader;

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
            if let Err(code) = Box::pin(self.source_readable(r, caller, source)).await {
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

    /// [`Self::source_decided`], once more when its pinned `ResolveRead` found the source's head moved (S4.7 task 3, the
    /// M1 pin: `MD_SELECTION_MOVED`); a second move is the answer (SlowDown 503: a transient code keeps itself).
    async fn source_readable(
        &self,
        r: &Relay<'_, '_>,
        caller: Caller<'_>,
        source: &LineageSource,
    ) -> Result<(), ErrorCode> {
        match self.source_decided(r, caller, source).await {
            Err(c) if c == md::MD_SELECTION_MOVED => {
                // SEAM-18 INV-TEL-10: the code only, never the source's bucket, key or generation
                tracing::info!(
                    err.code = md::MD_SELECTION_MOVED.name(),
                    "lineage: a pinned source found its version moved; decided and resolved once more"
                );
                self.source_decided(r, caller, source).await
            }
            other => other,
        }
    }

    /// One source, decided exactly as a direct `GetObject` of it (`GetObjectVersion` for a named version) by `r`'s caller
    /// is: read #1 and #2 of its bucket by name, in the endpoint's namespace, then `decide` with its key's folder chain.
    /// The answered bucket must be the source's own: a name that now names another bucket is refused. (S4.7 task 3, the
    /// M1 pin) A decision that resolved `CREATOR OWNER` on the version the source's head selected is then held to it by
    /// one `ResolveRead` of the source pinned to that generation, as a direct GET of it is: a moved head refuses
    /// `MD_SELECTION_MOVED`, and an absent or concealed source denies.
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
        let decided = authz::decide(&parts, &answer)?;
        if decided.evaluated_generation.is_none() {
            return Ok(());
        }
        let selector = match source.version_id {
            None => PublicVersionSelector::Current,
            Some(PublicVersionId::Null) => PublicVersionSelector::Null,
            Some(PublicVersionId::Versioned(t)) => PublicVersionSelector::Id(t),
        };
        let scope = caller.endpoint.scope;
        let eh = MetaHeader {
            scope: super::relay::envelope_scope(&scope, &decided.view),
            ..r.header.clone()
        };
        let pinned =
            Pipeline::<C>::resolve_request_for(r.ev, &decided, scope, &source.key, selector);
        self.meta
            .resolve_read(&eh, &pinned)
            .await
            .map(|_| ())
            .map_err(|e| e.resolve_code())
    }
}
