//! Authentication (WP-D0-16 P5-3d-2, plan D4; SEAM-07 §3.6; SEAM-14 §3.8): after `parse_head`, the op gate and
//! `precheck_time`, the grant is fetched once ([`LbSigningKeyProvider::grant_for`]) and CP-021's `verify` is handed that
//! grant, pinned ([`PinnedGrant`]), never the cache. A signature mismatch refetches once and verifies once more against
//! the refetched grant (SEAM-14 §3.8 "No recency oracle"); never more than one retry.

use std::time::Duration;

use nv_stx_cp_021_s3::adapter::Cp021Adapter;
use nv_stx_errors::{NvStxError, auz, err, s3 as s3_codes};
use nv_stx_locks::time::{MonotonicClock, QualifiedNow};
use nv_stx_metadata::lb_adapter::{CredentialAnswer, LookupCredential, MembershipFact};
use nv_stx_s3::adapter::{ConnectionContext, ParsedRequest, S3Error, S3ProtocolAdapter as _};
use nv_stx_s3::op::VerifiedRequestEvidence;
use nv_stx_s3::sigv4::{
    AccessKeyId, CredentialRestrictionView, EndpointBindingRef, SigV4Date, SigningKeyError,
    SigningKeyGrant, SigningKeyProvider, SigningRegion,
};

use crate::signing::{
    CredentialFetch, CredentialLookup, FactGrant, LbSigningKeyProvider, PrincipalFacts,
};

/// An authenticated request: CP-021's evidence and the restriction of the very grant `verify` accepted (the first
/// fetch, or the refetch after a mismatch). The restriction is carried from the verified grant to the decision and is
/// never fetched again (fix round 3, SEAM-14 owner review MED-3).
#[derive(Debug)]
pub(crate) struct Verified {
    /// CP-021's evidence.
    pub(crate) evidence: VerifiedRequestEvidence,
    /// The verified grant's credential restriction (SEAM-14 §3.8 binding check 6); `None` is unrestricted.
    pub(crate) restriction: Option<CredentialRestrictionView>,
    /// (P5-3d-3a) The verified grant's binding: its credential at its generation, the principal and the namespace (the
    /// C2 `CredentialAnswer` it carried), for the kernel's `CredentialFacts`. Never fetched again.
    pub(crate) grant: GrantFacts,
}

/// The binding of the grant `verify` accepted (SEAM-07 `SigningKeyGrant`, from SEAM-03 `CredentialAnswer`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct GrantFacts {
    /// `CredentialAnswer.credential`: its id and generation.
    pub(crate) credential: nv_stx_types::CredentialRef,
    /// `CredentialAnswer.principal`.
    pub(crate) principal: nv_stx_types::id::PrincipalId,
    /// `CredentialAnswer.namespace_id`.
    pub(crate) namespace_id: nv_stx_types::id::NamespaceId,
    /// (SEAM-03 0.32) `CredentialAnswer`'s principal kind, home, membership and mirror generation (fields 7-10).
    pub(crate) facts: PrincipalFacts,
}

/// The grant cache's synchronous lookup in the pipeline: never used. The pipeline fetches through the asynchronous
/// front and pins the grant for `verify`, so a call here is a defect: `ERR_INTERNAL`, logged.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CacheOnly;

impl CredentialLookup for CacheOnly {
    fn lookup(&self, _: &LookupCredential) -> Result<CredentialAnswer, NvStxError> {
        tracing::error!("the S3 front end's grant cache was asked for a synchronous lookup");
        Err(NvStxError::builder(err::ERR_INTERNAL).build())
    }
}

/// One request's grant, pinned for CP-021's `verify` and its body validator (plan D4 "Why a pinned grant, not the
/// cache"): it answers only the exact (endpoint, access key, date, region) it was fetched for, so an entry aging past
/// 5 s or evicted between the fetch and `verify`, or between `verify` and the body, never turns a valid request into
/// a 500.
pub(crate) struct PinnedGrant<'a> {
    endpoint: &'a EndpointBindingRef,
    akid: &'a AccessKeyId,
    date: SigV4Date,
    region: &'a SigningRegion,
    grant: SigningKeyGrant,
    /// The principal's facts from the same answer as `grant` (SEAM-03 0.32).
    facts: PrincipalFacts,
}

impl core::fmt::Debug for PinnedGrant<'_> {
    // SEAM-14 INV-AUZ-42: no key material in diagnostics
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PinnedGrant")
            .field("endpoint", &self.endpoint.binding.endpoint)
            .finish_non_exhaustive()
    }
}

impl SigningKeyProvider for PinnedGrant<'_> {
    fn signing_key(
        &self,
        endpoint: &EndpointBindingRef,
        akid: &AccessKeyId,
        date: SigV4Date,
        region: &SigningRegion,
    ) -> Result<SigningKeyGrant, SigningKeyError> {
        // SEAM-07 INV-S3-03: the pinned grant answers its own key only; any other is a defect, never a lookup
        if endpoint != self.endpoint
            || akid != self.akid
            || date != self.date
            || region != self.region
        {
            tracing::error!("CP-021 asked the pinned grant for another key than the request's");
            return Err(SigningKeyError(
                NvStxError::builder(err::ERR_INTERNAL).build(),
            ));
        }
        Ok(SigningKeyGrant {
            k_signing: zeroize::Zeroizing::new(*self.grant.k_signing),
            credential: self.grant.credential,
            principal: self.grant.principal,
            namespace_id: self.grant.namespace_id,
            restriction: self.grant.restriction.clone(),
            not_after_ms: self.grant.not_after_ms,
        })
    }
}

/// Steps 4-6 of plan D4: the grant, `verify` against it, and on `S3_SIGNATURE_MISMATCH` one refetch (within `budget`,
/// what is left of the request's deadline) and one more `verify` against the refetched grant.
///
/// # Errors
/// The grant's or the refetch's error unchanged (unknown and revoked render alike), or `verify`'s.
#[allow(
    clippy::too_many_arguments,
    reason = "one request's authentication inputs, each a borrowed part of a different owner"
)]
pub(crate) async fn authenticate<C: MonotonicClock, F: CredentialFetch>(
    adapter: &Cp021Adapter,
    keys: &LbSigningKeyProvider<CacheOnly, C>,
    fetch: &F,
    req: &ParsedRequest<'_>,
    ctx: &ConnectionContext<'_>,
    now: &QualifiedNow,
    budget: Duration,
) -> Result<Verified, S3Error> {
    let (endpoint, akid, date, region) =
        (&ctx.endpoint, req.access_key_id(), req.date(), req.region());
    let grant = keys
        .grant_for(fetch, endpoint, akid, date, region, now)
        .await
        .map_err(|e| S3Error::new(e.0))?;
    let pinned = |g: FactGrant| PinnedGrant {
        endpoint,
        akid,
        date,
        region,
        grant: g.grant,
        facts: g.facts,
    };
    // binding check 6 (SEAM-14 §3.8) reads the restriction of the grant that verified the signature, never another lookup
    let verified = |evidence, p: PinnedGrant<'_>| Verified {
        evidence,
        grant: GrantFacts {
            credential: p.grant.credential,
            principal: p.grant.principal,
            namespace_id: p.grant.namespace_id,
            facts: p.facts,
        },
        restriction: p.grant.restriction,
    };
    let first = pinned(grant);
    // D37 item C: CP-021's `verify` alone, as the child span `lb.sigv4` (bed_spans)
    let timer = crate::bed_spans::Timer::start();
    let checked = adapter.verify(req, ctx, &first, now);
    timer.end("lb.sigv4", checked.is_ok());
    let v = match checked {
        Ok(ev) => verified(ev, first),
        Err(e) if e.error().code() == s3_codes::S3_SIGNATURE_MISMATCH => {
            // SEAM-14 INV-AUZ-41: a mismatch is answered from one refetch, never from the cache, and never retried twice
            let fresh = pinned(
                keys.refetch_with(fetch, endpoint, akid, date, region, budget)
                    .await
                    .map_err(|e| S3Error::new(e.0))?,
            );
            let timer = crate::bed_spans::Timer::start();
            let checked = adapter.verify(req, ctx, &fresh, now);
            timer.end("lb.sigv4", checked.is_ok());
            checked.map(|ev| verified(ev, fresh))?
        }
        Err(e) => return Err(e),
    };
    check_membership(v)
}

/// SEAM-07 §3.9 "Body": a PUT's grant fetched again after the decision, for CP-021's body validator, which compares it
/// with the evidence and refuses a changed one fail closed. Fetched on the asynchronous front (a fresh cache entry,
/// else one awaited C2 read), pinned to the request's key as for `verify`, and never through the grant cache's
/// synchronous path ([`CacheOnly`]): handed the cache, the validator missed whenever the entry aged past 5 s between
/// `verify` and the body (an entry served near its age, a slow authorization read under load), and got a 500.
///
/// # Errors
/// The re-fetch's refusal unchanged (a revoked or unknown credential), as the validator passes a refused re-fetch on.
pub(crate) async fn body_grant<'a, C: MonotonicClock, F: CredentialFetch>(
    keys: &LbSigningKeyProvider<CacheOnly, C>,
    fetch: &F,
    req: &'a ParsedRequest<'_>,
    ctx: &'a ConnectionContext<'_>,
    now: &QualifiedNow,
) -> Result<PinnedGrant<'a>, S3Error> {
    let (endpoint, akid, date, region) =
        (&ctx.endpoint, req.access_key_id(), req.date(), req.region());
    let g = keys
        .grant_for(fetch, endpoint, akid, date, region, now)
        .await
        .map_err(|e| S3Error::new(e.0))?;
    Ok(PinnedGrant {
        endpoint,
        akid,
        date,
        region,
        grant: g.grant,
        facts: g.facts,
    })
}

/// SEAM-14 §3.8 binding check 4's membership half (0.29; SEAM-03 0.32 field 9), run only after `verify` accepted the
/// signature, so only a holder of the secret learns of the state: an `Inactive` membership is `AUZ_PRINCIPAL_INACTIVE`
/// (`AccessDenied`). The facts are the verified grant's own (the first fetch, or the refetch after a mismatch).
///
/// # Errors
/// `AUZ_PRINCIPAL_INACTIVE` for an `Inactive` membership.
pub(crate) fn check_membership(v: Verified) -> Result<Verified, S3Error> {
    match v.grant.facts.membership {
        MembershipFact::Active => Ok(v),
        MembershipFact::Inactive => {
            // SEAM-14 INV-AUZ-41: one denial, no detail; the debug line names no key or access key ID
            tracing::debug!(
                "credential binding check 4: the principal's membership is not active; denied"
            );
            Err(S3Error::new(
                NvStxError::builder(auz::AUZ_PRINCIPAL_INACTIVE).build(),
            ))
        }
    }
}
