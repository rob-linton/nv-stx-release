//! Cluster-scope session verification for `agent.mgmt.cluster` (SEAM-12 0x0007): the audience-bound cluster token
//! check that runs before routing (S1.18 sub-item, XO assignment of 13 November 2026; scope reviewed by nv-stx3 for
//! S1.18, nv-stx5 for SEAM-03 and sent to nv-stx7 for SEAM-14).
//!
//! The verifier is pure. The record comes from the caller's `resolve` (in the agent, an SCC dispatch to storage, which
//! reads CP-019 administrative `0x29` CredentialHashIndex then that `0x28` Session and the principal's standing), and
//! trusted time from a [`Clock`]. Refusal order (each later step runs only after every earlier one passed):
//!
//! 1. The presented text is an access token (`nvx1a_`, strict parse): else `AUZ_TOKEN_INVALID`, the same answer as an
//!    unknown token, so the parser is no oracle.
//! 2. Trusted time is available (SEAM-14 §3.7 L721, OD-AUZ-05; the XO's R-A ruling of 10 November 2026: the
//!    synchronised kernel clock's upper bound until SEAM-06 `TrustedClock`): else `AUZ_TIME_UNTRUSTED` (503,
//!    retryable), before any lookup.
//! 3. The lookup answers: a failure is `AUZ_DEPENDENCY_UNAVAILABLE` (503, never a 401 that sends the client to log in
//!    again); no record is `AUZ_TOKEN_INVALID`.
//! 4. The record's access hash equals the presented one in constant time; its audience is `ClusterMgmt(<the cluster
//!    storage named>)` and its authority that cluster (INV-AUZ-49); its deadlines are within §3.7's cluster bounds.
//!    Else `AUZ_TOKEN_INVALID`.
//! 5. Access, idle and absolute deadlines are all after now (`AUZ_TOKEN_EXPIRED`), on the one trusted reading.
//! 6. The session is active (`AUZ_SESSION_REVOKED`, `AUZ_TOKEN_EXPIRED`) and the principal (admin `0x04`, named by the
//!    session row, never the caller) is present, active and at the record's generations (SEAM-14 §3.7 L704). Any
//!    failure there answers `AUZ_TOKEN_INVALID`, like every other miss (nv-stx5's SEAM-03 ruling, 13 November 2026),
//!    so the answer never tells that the principal exists.
//!
//! A record whose deadlines exceed §3.7's cluster maxima (idle 4 h, absolute 24 h, access 60 min) is malformed and
//! refused, never clamped (nv-stx7's SEAM-14 ruling).
//!
//! **Read-only interim** (nv-stx3's review, Q3): the idle deadline is never extended here, so a cluster session lapses
//! at its stored idle deadline even while in use: shorter, never longer. The idle deadline is defined by the issuer's
//! refresh (nv-stx5's ruling, option b), and its extension belongs to the cluster session issuer's slice;
//! `last_used_ms` is never read, since nothing here advances it.
//!
//! Nothing here logs; the caller logs without the token or its hash (both are credentials: the hash is an index key).

use nv_stx_types::id::ClusterId;
use nv_stx_types::principal::AuthorityScope;

use crate::AuthError;
use crate::local::StoreError;
use crate::realm::Audience;
use crate::s3cred::Clock;
use crate::session::{
    PrincipalStanding, Restriction, SessionRecord, SessionState, VerifiedSession,
};
use crate::token::{self, TokenHash, TokenKind};

const MINUTE_MS: u64 = 60_000;
const HOUR_MS: u64 = 60 * MINUTE_MS;

/// The longest cluster session: §3.7's absolute bound, 24 h (default 12 h).
pub const MAX_CLUSTER_ABSOLUTE_MS: u64 = 24 * HOUR_MS;
/// The longest cluster idle window: §3.7's idle bound, 4 h (default 60 min).
pub const MAX_CLUSTER_IDLE_MS: u64 = 4 * HOUR_MS;
/// The longest access-token life: §3.7's access bound, 60 min.
pub const MAX_CLUSTER_ACCESS_MS: u64 = 60 * MINUTE_MS;

/// What a cluster session lookup found for one access-token hash: the session record and its principal's current
/// standing (`None`: the principal is absent or inactive).
#[derive(Clone, Debug)]
pub struct ResolvedSession {
    /// The `0x28` Session record the `0x29` index named.
    pub record: SessionRecord,
    /// The principal's current generations, or `None` when it is absent or not active.
    pub standing: Option<PrincipalStanding>,
}

/// One lookup by access-token hash: `Ok(None)` when no session is indexed under it (every miss answers alike), `Err`
/// when the store cannot be read.
pub type ResolveFn<'a> =
    &'a mut dyn FnMut(&TokenHash) -> Result<Option<(ResolvedSession, ClusterId)>, StoreError>;

/// Whether `rec`'s deadlines sit within §3.7's cluster bounds, measured from its authentication time: a record that
/// claims a longer life than any issuer may grant is refused, never honoured.
///
/// The idle and access windows are measured from `now`, never from `last_used_ms`: nothing in this slice advances that
/// field, so it is never read as fresh (nv-stx5's ruling). Whatever refresh set them, a granted idle deadline is at most
/// 4 h and an access deadline at most 60 min after a moment at or before `now`, so one further ahead is malformed.
fn within_bounds(rec: &SessionRecord, now: u64) -> bool {
    let start = rec.auth_time_ms;
    rec.absolute_expires_at_ms > start
        && rec.absolute_expires_at_ms - start <= MAX_CLUSTER_ABSOLUTE_MS
        && rec.idle_expires_at_ms <= rec.absolute_expires_at_ms
        && rec.access_expires_at_ms <= rec.absolute_expires_at_ms
        && rec.idle_expires_at_ms.saturating_sub(now) <= MAX_CLUSTER_IDLE_MS
        && rec.access_expires_at_ms.saturating_sub(now) <= MAX_CLUSTER_ACCESS_MS
}

/// Verifies `presented` as a cluster access token (module docs for the order). `resolve` is asked at most once, and
/// only after the token parsed and trusted time was read.
///
/// # Errors
/// `AUZ_TOKEN_INVALID`, `AUZ_TIME_UNTRUSTED`, `AUZ_DEPENDENCY_UNAVAILABLE`, `AUZ_TOKEN_EXPIRED`, `AUZ_SESSION_REVOKED`
/// or `AUZ_PRINCIPAL_INACTIVE`, as the module docs order them.
pub fn verify_cluster_access(
    presented: &str,
    clock: &dyn Clock,
    resolve: ResolveFn<'_>,
) -> Result<VerifiedSession, AuthError> {
    let h = token::parse(TokenKind::Access, presented)?;
    // SEAM-14 OD-AUZ-05: cluster expiry needs trusted time, never the local wall clock; checked before the lookup, so
    // an untrusted clock answers every token alike (§3.8 placement rule). This is the one reading; TrustedClock
    // replaces the caller's Clock and nothing here
    let now = clock.now_ms().ok_or(AuthError::TimeUntrusted)?;
    let Some((found, cluster)) = resolve(&h).map_err(|_| AuthError::DependencyUnavailable)? else {
        return Err(AuthError::TokenInvalid);
    };
    let rec = &found.record;
    // SEAM-14 INV-AUZ-49: the hash in constant time, then this cluster's audience and authority, before any state, so a
    // token of another cluster or endpoint learns nothing about its session
    if !rec.access_hash.ct_eq(&h)
        || rec.audience != Audience::ClusterMgmt(cluster)
        || rec.authority != AuthorityScope::Cluster(cluster)
        || rec.restriction != Restriction::None
        || !within_bounds(rec, now)
    {
        return Err(AuthError::TokenInvalid);
    }
    if now >= rec.access_expires_at_ms
        || now >= rec.idle_expires_at_ms
        || now >= rec.absolute_expires_at_ms
    {
        return Err(AuthError::TokenExpired);
    }
    match rec.state {
        SessionState::Active => {}
        SessionState::Revoked { .. } => return Err(AuthError::SessionRevoked),
        SessionState::Expired => return Err(AuthError::TokenExpired),
    }
    // SEAM-14 §3.7 L704: the principal's current state at every use. SEAM-03 INV-MD-05 (nv-stx5's ruling): an absent,
    // foreign or inactive principal, or one whose generations moved, answers exactly like an unknown token, so the
    // answer never tells that the principal still exists
    match found.standing {
        Some(s)
            if s.credential_generation == rec.session_generation
                && s.policy_generation == rec.policy_generation => {}
        _ => return Err(AuthError::TokenInvalid),
    }
    Ok(VerifiedSession {
        session_id: rec.session_id,
        principal_id: rec.principal_id,
        audience: rec.audience,
        assurance: rec.assurance,
        policy_generation: rec.policy_generation,
        access_expires_at_ms: rec.access_expires_at_ms,
        restriction: rec.restriction,
        auth_time_ms: rec.auth_time_ms,
        absolute_expires_at_ms: rec.absolute_expires_at_ms,
    })
}

#[cfg(test)]
#[path = "cluster_session_tests.rs"]
mod tests;
