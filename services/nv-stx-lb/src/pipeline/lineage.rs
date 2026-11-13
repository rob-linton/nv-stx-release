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
//!    endpoint the request arrived on names it, and the sources' buckets are named by name within it);
//! 3. refuses the request on any deny, with the one `EXT_LINEAGE_DENIED` (403 `AccessDenied`), whose rendering names no
//!    source bucket, key or reason. A transient failure (retry class `backoff`) keeps its own code.
//!
//! (S3.5 slice 3b-ii, the M1 bound) A plan naming more than [`MAX_LINEAGE_SOURCE_BUCKETS`] distinct source buckets is
//! refused `EXT_LINEAGE_DENIED` before any source is read (fail closed, never a partial evaluation). Within one guard
//! call a policy read is made at most once per distinct (source bucket, folder chain): sources sharing their bucket
//! and their key's candidate folders share the one read's answer, each still decided on its own key. Two keys in the
//! same bucket under different folders are two reads, as the folder ACL layer reads each key's own ancestors.
//!
//! Storage re-checks the lineage row and the sources' release in its own snapshot on every pinned read (defence in
//! depth) and refuses an unpinned (current, unresolved) read of a derived version, which the relay then resolves and
//! guards here before reading it pinned. A DELETE is not a read and never comes here.

use nv_stx_errors::{ErrorCode, RetryClass, auz, ext};
use nv_stx_locks::time::{MonotonicClock, QualifiedNow};
use nv_stx_metadata::lb_adapter::{LbReadPlan, LineageSource, PolicyStateAnswer};
use nv_stx_metadata::records::derived_artifact::MAX_LINEAGE_SOURCE_BUCKETS;
use nv_stx_s3::adapter::S3Error;
use nv_stx_s3::op::S3OperationId;
use nv_stx_s3::sigv4::{CredentialRestrictionView, EndpointBindingRef};
use nv_stx_types::id::BucketId;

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

/// The most distinct (source bucket, folder chain) policy evaluations one guard call makes (SEAM-05 owner's ruling, 13
/// November 2026, the M1 bound): each costs at most `authz::POLICY_READS` reads, so a derived read is bounded at 16 × 4.
pub(super) const MAX_LINEAGE_POLICY_READS: usize = 16;

/// Whether `sources` need more than [`MAX_LINEAGE_POLICY_READS`] distinct (bucket, folder chain) evaluations: the same
/// slot key `source_readable` caches on (a bounded scan of at most 64 sources).
fn over_read_cap(sources: &[LineageSource]) -> bool {
    let mut seen: Vec<ReadSlot> = Vec::with_capacity(MAX_LINEAGE_POLICY_READS);
    for s in sources {
        let (_, too_long) = authz::folder_chain_of(&s.key);
        let slot: ReadSlot = (s.bucket, folder_of(&s.key).to_vec(), too_long);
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
/// with equal values here send the same read.
fn folder_of(key: &[u8]) -> &[u8] {
    let last = key.len().saturating_sub(1);
    key.iter()
        .take(last)
        .rposition(|b| *b == b'/')
        .and_then(|i| key.get(..=i))
        .unwrap_or_default()
}

/// What one policy read is shared by inside one guard call: the source bucket, the key's folder and `too_long`.
type ReadSlot = (BucketId, Vec<u8>, bool);

/// The policy reads one guard call made, by [`ReadSlot`].
type ReadCache = Vec<(ReadSlot, PolicyStateAnswer)>;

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
            if let Err(code) = Box::pin(self.source_readable(r, caller, source, &mut reads)).await {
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
    /// The answered bucket must be the source's own: a name that now names another bucket is refused. A read this guard
    /// call already made for the source's [`ReadSlot`] is reused from `reads` (the same request, the same keys asked).
    async fn source_readable(
        &self,
        r: &Relay<'_, '_>,
        caller: Caller<'_>,
        source: &LineageSource,
        reads: &mut ReadCache,
    ) -> Result<(), ErrorCode> {
        let (chain, too_long) = authz::folder_chain_of(&source.key);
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
                chain: &chain,
                too_long,
                lower_ms: caller.lower_ms,
                upper_ms: caller.upper_ms,
            }),
        };
        let slot: ReadSlot = (source.bucket, folder_of(&source.key).to_vec(), too_long);
        if !reads.iter().any(|(s, _)| *s == slot) {
            // SEAM-14 INV-AUZ-21: never from the policy cache; each (bucket, folder chain) is read afresh in this
            // request, once
            let answer = authz::read_policy_state(
                &self.meta,
                r.header,
                r.ev,
                &source.bucket_name,
                Some(&source.key),
                &chain,
            )
            .await?;
            reads.push((slot.clone(), answer));
        }
        let Some((_, answer)) = reads.iter().find(|(s, _)| *s == slot) else {
            return Err(auz::AUZ_DENIED);
        };
        // SEAM-16 INV-EXT-28: the source's own bucket, of this namespace; a name re-bound to another bucket is refused
        if answer.bucket.as_ref().map(|b| b.bucket) != Some(source.bucket) {
            return Err(auz::AUZ_DENIED);
        }
        authz::decide(&parts, answer).map(|_| ())
    }
}
