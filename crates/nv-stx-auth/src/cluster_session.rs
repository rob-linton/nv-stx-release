//! Cluster-scope session verification for `agent.mgmt.cluster` (SEAM-12 0x0007): the audience-bound cluster token
//! check that runs before routing (S1.18 sub-item, XO assignment of 13 November 2026; scope reviewed by nv-stx3 for
//! S1.18, nv-stx5 for SEAM-03 and sent to nv-stx7 for SEAM-14).
//!
//! The verifier is pure. The record and trusted time both come from the caller's one `resolve` ([`ResolveAnswer`]; in
//! the agent, an SCC dispatch to storage, which reads its qualified time and then CP-019 administrative `0x29`
//! CredentialHashIndex, that `0x28` Session and the principal's standing). Refusal order (each later step runs only
//! after every earlier one passed):
//!
//! 1. The presented text is an access token (`nvx1a_`, strict parse): else `AUZ_TOKEN_INVALID`, the same answer as an
//!    unknown token, so the parser is no oracle; nothing is asked.
//! 2. The lookup answers: a failure is `AUZ_DEPENDENCY_UNAVAILABLE` (503, never a 401 that sends the client to log in
//!    again), except metadata quorum loss, which the caller classified from the store's own typed answer
//!    ([`ResolveFailure::QuorumUnavailable`]) and which stays SEAM-03 `MD_QUORUM_UNAVAILABLE` (SEAM-14 §6, never an
//!    `AUZ_*` code; SEAM-20 OD-ERR-18). Both are 503 and retryable, decided before anything token-specific, so every
//!    token that parsed gets the same answer.
//! 3. Trusted time came with the answer (SEAM-14 §3.7 L721, OD-AUZ-05; XO ruling TT-A1: storage's qualified time, SEAM-06
//!    T2, over the SCC, as the caller judged it): else `AUZ_TIME_UNTRUSTED` (503, retryable), whatever the answer
//!    found, so an untrusted clock answers every token alike (storage reads its time before any record, §3.8
//!    placement); no record is then `AUZ_TOKEN_INVALID`.
//! 4. The record's access hash equals the presented one in constant time; its audience is `ClusterMgmt(<the cluster
//!    storage named>)` and its authority that cluster (INV-AUZ-49); its deadlines are within §3.7's cluster bounds.
//!    Else `AUZ_TOKEN_INVALID`.
//! 5. Access, idle and absolute deadlines are all after now (`AUZ_TOKEN_EXPIRED`), on the one trusted reading.
//! 6. The session is active (`AUZ_SESSION_REVOKED`, `AUZ_TOKEN_EXPIRED`) and the principal (admin `0x04`, named by the
//!    session row, never the caller) is present, Active and at the `state_generation` the session was issued at
//!    (SEAM-14 §3.7 L704; nv-stx7's ruling of 13 November 2026). Any failure there answers `AUZ_TOKEN_INVALID`, like
//!    every other miss (nv-stx5's SEAM-03 ruling, 13 November 2026), so the answer never tells that the principal
//!    exists.
//!
//! **Cluster types, not the node's.** A cluster session is its own credential (its revocation is the `0x28` row's
//! state) and carries no role/policy generation (role and policy currency is the route's guard). The node
//! [`crate::session::SessionRecord`] requires a credential generation, a policy generation, a boot ID, `last_used_ms`
//! and a revision, none of which a cluster session has; so the cluster path uses its own [`ClusterSessionView`],
//! [`ClusterStanding`] and [`VerifiedClusterSession`] instead of filling them with invented values (nv-stx7's
//! amendment, 13 November 2026).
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

use core::fmt;

use nv_stx_types::generation::PrincipalStateGeneration;
use nv_stx_types::id::{ClusterId, CredentialId, PrincipalId};
use nv_stx_types::principal::{AuthorityScope, PrincipalHome, PrincipalKind};

use crate::realm::Audience;
use crate::session::{Assurance, Restriction, SessionState};
use crate::token::{self, TokenHash, TokenKind};

const MINUTE_MS: u64 = 60_000;
const HOUR_MS: u64 = 60 * MINUTE_MS;

/// The longest cluster session: §3.7's absolute bound, 24 h (default 12 h).
pub const MAX_CLUSTER_ABSOLUTE_MS: u64 = 24 * HOUR_MS;
/// The longest cluster idle window: §3.7's idle bound, 4 h (default 60 min).
pub const MAX_CLUSTER_IDLE_MS: u64 = 4 * HOUR_MS;
/// The longest access-token life: §3.7's access bound, 60 min.
pub const MAX_CLUSTER_ACCESS_MS: u64 = 60 * MINUTE_MS;

/// The fields of one `0x28` cluster Session row the verifier reads (SEAM-14 §3.7), as CP-019 decoded them.
#[derive(Clone, PartialEq, Eq)]
pub struct ClusterSessionView {
    /// The session (its own credential).
    pub session_id: CredentialId,
    /// Its principal.
    pub principal_id: PrincipalId,
    /// The issuing authority: a cluster.
    pub authority: AuthorityScope,
    /// The one audience: `ClusterMgmt(cluster)`.
    pub audience: Audience,
    /// The assurance reached.
    pub assurance: Assurance,
    /// When the principal authenticated (Unix ms, trusted time).
    pub auth_time_ms: u64,
    /// The Principal `0x04` row's `state_generation` at issue.
    pub principal_state_generation: PrincipalStateGeneration,
    /// SHA-256 of the current access token.
    pub access_hash: TokenHash,
    /// When the current access token expires.
    pub access_expires_at_ms: u64,
    /// Idle deadline, set by the issuer's refresh.
    pub idle_expires_at_ms: u64,
    /// Absolute deadline.
    pub absolute_expires_at_ms: u64,
    /// State.
    pub state: SessionState,
    /// The restriction fixed at issue.
    pub restriction: Restriction,
}

impl fmt::Debug for ClusterSessionView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: no token hash in a log
        f.debug_struct("ClusterSessionView")
            .field("session_id", &self.session_id)
            .field("principal_id", &self.principal_id)
            .field("audience", &self.audience)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// The principal's current standing as the `0x04` row holds it, present only while the row is Active (SEAM-14 §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterStanding {
    /// The row's `state_generation` (the `Principal(p)` guard), bumped on every state change.
    pub state_generation: PrincipalStateGeneration,
    /// The row's kind (KMS 2e (ii-a2), nv-stx7's SEAM-14 ruling: from the same `0x04` read, never defaulted).
    pub kind: PrincipalKind,
    /// The row's home: the system or one tenant (same read; never inferred from a request's target).
    pub home: PrincipalHome,
}

/// What a cluster session lookup found for one access-token hash: the session and its principal's current standing
/// (`None`: the principal is absent, Suspended or Deleted).
#[derive(Clone, Debug)]
pub struct ResolvedSession {
    /// The `0x28` Session row the `0x29` index named.
    pub record: ClusterSessionView,
    /// The principal's standing, or `None` when it is absent or not Active.
    pub standing: Option<ClusterStanding>,
}

/// A verified cluster session: what a route may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedClusterSession {
    /// The session.
    pub session_id: CredentialId,
    /// Its principal.
    pub principal_id: PrincipalId,
    /// The principal's kind, from the `0x04` row the standing check read ([`ClusterStanding::kind`]).
    pub principal_kind: PrincipalKind,
    /// The principal's home, from the same row ([`ClusterStanding::home`]).
    pub principal_home: PrincipalHome,
    /// Its audience: `ClusterMgmt(cluster)`.
    pub audience: Audience,
    /// Its assurance.
    pub assurance: Assurance,
    /// The principal state generation it was checked against.
    pub principal_state_generation: PrincipalStateGeneration,
    /// When the access token expires.
    pub access_expires_at_ms: u64,
    /// The session's restriction (always `None` today: a restricted cluster row is refused).
    pub restriction: Restriction,
    /// When the principal authenticated.
    pub auth_time_ms: u64,
    /// The session's absolute deadline.
    pub absolute_expires_at_ms: u64,
}

/// One lookup's answer: the trusted time it brought and what it found.
#[derive(Clone, Debug)]
pub struct ResolveAnswer {
    /// Trusted time for this request, Unix ms, the protective (upper) side, as the caller judged it from the answer's
    /// own reading (in the agent: storage's `upper_ms` plus the monotonic time elapsed since the request was sent);
    /// `None` when the answer brought no trusted time.
    pub now_ms: Option<u64>,
    /// The session and the cluster storage serves; `None` when no session is indexed under the hash (every miss
    /// answers alike).
    pub found: Option<(ResolvedSession, ClusterId)>,
}

/// Why one lookup failed, as the caller classified it. Exhaustive (never `#[non_exhaustive]`, no catch-all), so a new
/// cause cannot reach a caller's match unnamed. Classified by cause only, never by a count or a timing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolveFailure {
    /// The store could not be read, or its answer could not be classified: a timeout, a broken channel, a refusal
    /// other than quorum loss, anything unparsed. [`ClusterRefusal::DependencyUnavailable`].
    Unavailable,
    /// The store itself answered metadata quorum loss: SEAM-03's typed `MD_QUORUM_UNAVAILABLE` (CP-019's
    /// classification of the TiKV/PD error, carried in storage's answer). Never inferred.
    /// [`ClusterRefusal::QuorumUnavailable`].
    QuorumUnavailable,
}

/// One lookup by access-token hash; `Err` when the store cannot be read.
pub type ResolveFn<'a> = &'a mut dyn FnMut(&TokenHash) -> Result<ResolveAnswer, ResolveFailure>;

/// Why [`verify_cluster_access`] refused. Exhaustive (never `#[non_exhaustive]`), so the host's mapping to a code names
/// every case with no catch-all arm. None carries a token, hash, session or principal field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClusterRefusal {
    /// `AUZ_TOKEN_INVALID` (401): malformed, unknown, another audience or authority, out of bounds, or a principal
    /// absent, not Active or at another state generation: one answer for each (INV-AUZ-41).
    TokenInvalid,
    /// `AUZ_DEPENDENCY_UNAVAILABLE` (503, retryable): the lookup failed for any cause but quorum loss.
    DependencyUnavailable,
    /// SEAM-03 `MD_QUORUM_UNAVAILABLE` (503, retryable): the store answered metadata quorum loss (SEAM-14 §6
    /// "Metadata quorum loss": never an `AUZ_*` code; a management route renders it SEAM-20 OD-ERR-18 (b)).
    QuorumUnavailable,
    /// `AUZ_TIME_UNTRUSTED` (503, retryable): the answer brought no trusted time.
    TimeUntrusted,
    /// `AUZ_TOKEN_EXPIRED` (401).
    TokenExpired,
    /// `AUZ_SESSION_REVOKED` (401).
    SessionRevoked,
}

impl ClusterRefusal {
    /// The registered code this refusal renders (SEAM-14 §6; `MD_QUORUM_UNAVAILABLE` is SEAM-03's).
    pub const fn code(self) -> &'static str {
        match self {
            Self::TokenInvalid => "AUZ_TOKEN_INVALID",
            Self::DependencyUnavailable => "AUZ_DEPENDENCY_UNAVAILABLE",
            // SEAM-20 OD-ERR-18: SEAM-14 §6 quorum loss propagates MD_QUORUM_UNAVAILABLE, never an AUZ code
            Self::QuorumUnavailable => "MD_QUORUM_UNAVAILABLE",
            Self::TimeUntrusted => "AUZ_TIME_UNTRUSTED",
            Self::TokenExpired => "AUZ_TOKEN_EXPIRED",
            Self::SessionRevoked => "AUZ_SESSION_REVOKED",
        }
    }
}

impl fmt::Display for ClusterRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for ClusterRefusal {}

/// Whether `rec`'s deadlines sit within §3.7's cluster bounds, measured from its authentication time: a record that
/// claims a longer life than any issuer may grant is refused, never honoured.
///
/// The idle and access windows are measured from `now`, never from `last_used_ms`: nothing in this slice advances that
/// field, so it is never read as fresh (nv-stx5's ruling). Whatever refresh set them, a granted idle deadline is at most
/// 4 h and an access deadline at most 60 min after a moment at or before `now`, so one further ahead is malformed.
fn within_bounds(rec: &ClusterSessionView, now: u64) -> bool {
    let start = rec.auth_time_ms;
    rec.absolute_expires_at_ms > start
        && rec.absolute_expires_at_ms - start <= MAX_CLUSTER_ABSOLUTE_MS
        && rec.idle_expires_at_ms <= rec.absolute_expires_at_ms
        && rec.access_expires_at_ms <= rec.absolute_expires_at_ms
        && rec.idle_expires_at_ms.saturating_sub(now) <= MAX_CLUSTER_IDLE_MS
        && rec.access_expires_at_ms.saturating_sub(now) <= MAX_CLUSTER_ACCESS_MS
}

/// Verifies `presented` as a cluster access token (module docs for the order). `resolve` is asked at most once, and
/// only after the token parsed; its answer brings the one trusted reading.
///
/// # Errors
/// [`ClusterRefusal`]: `AUZ_TOKEN_INVALID`, `AUZ_DEPENDENCY_UNAVAILABLE` or `MD_QUORUM_UNAVAILABLE`,
/// `AUZ_TIME_UNTRUSTED`, `AUZ_TOKEN_EXPIRED` or `AUZ_SESSION_REVOKED`, as the module docs order them.
pub fn verify_cluster_access(
    presented: &str,
    resolve: ResolveFn<'_>,
) -> Result<VerifiedClusterSession, ClusterRefusal> {
    // every parse failure is the unknown token's answer (token::parse has no other)
    let h = token::parse(TokenKind::Access, presented).map_err(|_| ClusterRefusal::TokenInvalid)?;
    // SEAM-20 OD-ERR-18: SEAM-14 §6, classified by the failure's cause alone, before anything the answer found: quorum
    // loss stays MD_QUORUM_UNAVAILABLE, never an AUZ code; every other failure is AUZ_DEPENDENCY_UNAVAILABLE. Both fail
    // closed (no session) and are 503, retryable
    let answer = resolve(&h).map_err(|f| match f {
        ResolveFailure::Unavailable => ClusterRefusal::DependencyUnavailable,
        ResolveFailure::QuorumUnavailable => ClusterRefusal::QuorumUnavailable,
    })?;
    // SEAM-14 OD-AUZ-05: cluster expiry needs trusted time, never the local wall clock (XO ruling TT-A1: storage's
    // qualified time over the SCC); judged before anything the answer found, so an untrusted clock answers every
    // token alike. This is the one reading, used for this request only
    let now = answer.now_ms.ok_or(ClusterRefusal::TimeUntrusted)?;
    let Some((found, cluster)) = answer.found else {
        return Err(ClusterRefusal::TokenInvalid);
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
        return Err(ClusterRefusal::TokenInvalid);
    }
    if now >= rec.access_expires_at_ms
        || now >= rec.idle_expires_at_ms
        || now >= rec.absolute_expires_at_ms
    {
        return Err(ClusterRefusal::TokenExpired);
    }
    match rec.state {
        SessionState::Active => {}
        SessionState::Revoked { .. } => return Err(ClusterRefusal::SessionRevoked),
        SessionState::Expired => return Err(ClusterRefusal::TokenExpired),
    }
    // SEAM-03 INV-MD-05: (SEAM-14 §3.7 L704, the principal's current state at every use; nv-stx5's ruling) an absent,
    // foreign, Suspended or Deleted principal, or one whose state generation moved since issue (nv-stx7's ruling),
    // answers exactly like an unknown token, so the answer never tells that the principal still exists
    let standing = match found.standing {
        Some(s) if s.state_generation == rec.principal_state_generation => s,
        _ => return Err(ClusterRefusal::TokenInvalid),
    };
    Ok(VerifiedClusterSession {
        session_id: rec.session_id,
        principal_id: rec.principal_id,
        principal_kind: standing.kind,
        principal_home: standing.home,
        audience: rec.audience,
        assurance: rec.assurance,
        principal_state_generation: rec.principal_state_generation,
        access_expires_at_ms: rec.access_expires_at_ms,
        restriction: rec.restriction,
        auth_time_ms: rec.auth_time_ms,
        absolute_expires_at_ms: rec.absolute_expires_at_ms,
    })
}

pub mod wire;

/// (S1.18 issuer) The `internal.auz.account_lookup` and `internal.auz.session_issue` bodies.
pub mod issue_wire;

#[cfg(test)]
#[path = "cluster_session_tests.rs"]
mod tests;
