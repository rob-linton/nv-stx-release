//! The `internal.auz.session_resolve` result body (`schemas/rpc/auz/session-resolve.v1.proto`): its hand-written prost
//! mirror, nv-stx-storage's encoder and the agent's decoder (S1.18 cluster session verifier, step 4).
//!
//! The request body is the 32-byte access-token hash alone ([`TOKEN_HASH_LEN`]); there is no request message. The
//! result is `FOUND` with what [`super::verify_cluster_access`] needs ([`ResolvedSession`] and the cluster storage
//! serves) or `NOT_FOUND`, one encoding for every miss at one instant ([`encode_not_found`]). Both carry storage's
//! qualified time ([`ServedTime`], XO ruling TT-A1), which depends on storage's clock only, never on the token, the
//! principal or the outcome (nv-stx7's condition). The decoder refuses anything it cannot turn into those types whole:
//! an unset outcome, a `FOUND` without its session, a field outside its rule, a `NOT_FOUND` that carries anything but
//! the time, a time with `upper_ms` 0 or `lower_ms > upper_ms`. An absent time decodes as `None` (an older storage);
//! the agent answers it `AUZ_TIME_UNTRUSTED`. Nothing here logs, and no `Debug` prints the access hash.

use core::fmt;

use nv_stx_types::generation::PrincipalStateGeneration;
use nv_stx_types::id::{ClusterId, CredentialId, PrincipalId};
use nv_stx_types::principal::AuthorityScope;
use prost::Message as _;

use super::{ClusterSessionView, ClusterStanding, ResolvedSession};
use crate::realm::Audience;
use crate::session::{Assurance, Restriction, RevokeReason, SessionState};
use crate::token::TokenHash;

/// The request body's one length: SHA-256 of the presented access token.
pub const TOKEN_HASH_LEN: usize = 32;

/// The `quality` of a qualified reading: nv-stx-locks `TimeQuality::Qualified`'s code. The only one the agent accepts.
pub const QUALITY_QUALIFIED: u32 = 1;
/// The `quality` of a development test-clock reading: nv-stx-locks `TimeQuality::TestClock`'s code (never accepted).
pub const QUALITY_TEST_CLOCK: u32 = 3;

/// Storage's qualified time for one answer (`QualifiedTimeWire`): the true time lies in `[lower_ms, upper_ms]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServedTime {
    /// The earliest possible true time, Unix ms.
    pub lower_ms: u64,
    /// The latest possible true time, Unix ms; non-zero.
    pub upper_ms: u64,
    /// The nv-stx-locks `TimeQuality` code ([`QUALITY_QUALIFIED`], [`QUALITY_TEST_CLOCK`]).
    pub quality: u32,
}

/// One decoded answer: storage's time (`None`: the answer carried none) and what the lookup found (`None`: a miss).
#[derive(Clone, Debug)]
pub struct Decoded {
    /// Storage's reading, as sent.
    pub time: Option<ServedTime>,
    /// The session and the cluster storage serves, for `FOUND`.
    pub found: Option<(ResolvedSession, ClusterId)>,
}

/// `SessionResolveOutcome`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum SessionResolveOutcome {
    Unspecified = 0,
    Found = 1,
    NotFound = 2,
}

/// `SessionResolveResult`.
#[derive(Clone, PartialEq, ::prost::Message)]
#[prost(skip_debug)]
pub struct SessionResolveResult {
    #[prost(enumeration = "SessionResolveOutcome", tag = "1")]
    pub outcome: i32,
    #[prost(message, optional, tag = "2")]
    pub session: Option<ClusterSessionWire>,
    #[prost(uint64, tag = "3")]
    pub standing_state_generation: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub cluster_id: Vec<u8>,
    #[prost(message, optional, tag = "5")]
    pub time: Option<QualifiedTimeWire>,
}

impl fmt::Debug for SessionResolveResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: no token hash in a log
        f.debug_struct("SessionResolveResult")
            .field("outcome", &self.outcome)
            .field("session", &self.session)
            .field("time", &self.time)
            .finish_non_exhaustive()
    }
}

/// `QualifiedTimeWire`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct QualifiedTimeWire {
    #[prost(uint64, tag = "1")]
    pub lower_ms: u64,
    #[prost(uint64, tag = "2")]
    pub upper_ms: u64,
    #[prost(uint32, tag = "3")]
    pub quality: u32,
}

impl From<&ServedTime> for QualifiedTimeWire {
    fn from(t: &ServedTime) -> Self {
        Self {
            lower_ms: t.lower_ms,
            upper_ms: t.upper_ms,
            quality: t.quality,
        }
    }
}

/// `ClusterSessionWire`: the `0x28` row's fields the verifier reads.
#[derive(Clone, PartialEq, ::prost::Message)]
#[prost(skip_debug)]
pub struct ClusterSessionWire {
    #[prost(bytes = "vec", tag = "1")]
    pub session_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub principal_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub cluster_id: Vec<u8>,
    #[prost(uint32, tag = "4")]
    pub aal: u32,
    #[prost(uint32, tag = "5")]
    pub factors: u32,
    #[prost(uint64, tag = "6")]
    pub auth_time_ms: u64,
    #[prost(uint64, tag = "7")]
    pub principal_state_generation: u64,
    #[prost(bytes = "vec", tag = "8")]
    pub access_hash: Vec<u8>,
    #[prost(uint64, tag = "9")]
    pub access_expires_at_ms: u64,
    #[prost(uint64, tag = "10")]
    pub idle_expires_at_ms: u64,
    #[prost(uint64, tag = "11")]
    pub absolute_expires_at_ms: u64,
    #[prost(uint32, tag = "12")]
    pub state: u32,
    #[prost(uint32, tag = "13")]
    pub revoke_reason: u32,
    #[prost(uint32, tag = "14")]
    pub restriction: u32,
}

impl fmt::Debug for ClusterSessionWire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: no token hash in a log
        f.debug_struct("ClusterSessionWire")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// A result body the decoder refused (see the module docs); the agent answers it as an unreadable store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MalformedResult;

impl fmt::Display for MalformedResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed internal.auz.session_resolve result")
    }
}

impl std::error::Error for MalformedResult {}

/// The `NOT_FOUND` body at storage's reading `time`: the outcome and the time only, so every miss answered at one
/// instant is the same bytes.
#[must_use]
pub fn encode_not_found(time: &ServedTime) -> Vec<u8> {
    SessionResolveResult {
        outcome: SessionResolveOutcome::NotFound as i32,
        time: Some(time.into()),
        ..SessionResolveResult::default()
    }
    .encode_to_vec()
}

/// The `FOUND` body of `found`, served for `cluster` at storage's reading `time`.
#[must_use]
pub fn encode_found(found: &ResolvedSession, cluster: ClusterId, time: &ServedTime) -> Vec<u8> {
    let r = &found.record;
    let row_cluster = match r.authority {
        AuthorityScope::Cluster(c) => c.as_bytes().to_vec(),
        // a view is built with a cluster authority only; anything else is refused by the decoder (empty is malformed)
        _ => Vec::new(),
    };
    let (state, revoke_reason) = match r.state {
        SessionState::Active => (1, 0),
        SessionState::Revoked { reason } => (
            2,
            match reason {
                RevokeReason::Logout => 1,
                RevokeReason::Administrative => 2,
                RevokeReason::RefreshReuse => 3,
            },
        ),
        SessionState::Expired => (3, 0),
    };
    SessionResolveResult {
        outcome: SessionResolveOutcome::Found as i32,
        session: Some(ClusterSessionWire {
            session_id: r.session_id.as_bytes().to_vec(),
            principal_id: r.principal_id.as_bytes().to_vec(),
            cluster_id: row_cluster,
            aal: u32::from(r.assurance.aal()),
            factors: u32::from(r.assurance.factors()),
            auth_time_ms: r.auth_time_ms,
            principal_state_generation: r.principal_state_generation.get(),
            access_hash: r.access_hash.as_bytes().to_vec(),
            access_expires_at_ms: r.access_expires_at_ms,
            idle_expires_at_ms: r.idle_expires_at_ms,
            absolute_expires_at_ms: r.absolute_expires_at_ms,
            state,
            revoke_reason,
            restriction: match r.restriction {
                Restriction::None => 0,
                Restriction::HostMaintenance => 1,
            },
        }),
        standing_state_generation: found.standing.map_or(0, |s| s.state_generation.get()),
        cluster_id: cluster.as_bytes().to_vec(),
        time: Some(time.into()),
    }
    .encode_to_vec()
}

fn id16(b: &[u8]) -> Result<[u8; 16], MalformedResult> {
    <[u8; 16]>::try_from(b).map_err(|_| MalformedResult)
}

/// The time an answer carries: `None` when absent; refused when `upper_ms` is 0 or the interval is inverted.
fn time_of(t: Option<QualifiedTimeWire>) -> Result<Option<ServedTime>, MalformedResult> {
    let Some(t) = t else {
        return Ok(None);
    };
    if t.upper_ms == 0 || t.lower_ms > t.upper_ms {
        return Err(MalformedResult);
    }
    Ok(Some(ServedTime {
        lower_ms: t.lower_ms,
        upper_ms: t.upper_ms,
        quality: t.quality,
    }))
}

/// The agent's reading of a result body: storage's time, and `None` for `NOT_FOUND` or the session and cluster for
/// `FOUND`.
///
/// # Errors
/// [`MalformedResult`] for a body that does not decode or breaks a rule (module docs).
pub fn decode(body: &[u8]) -> Result<Decoded, MalformedResult> {
    let r = SessionResolveResult::decode(body).map_err(|_| MalformedResult)?;
    let time = time_of(r.time)?;
    let found = match SessionResolveOutcome::try_from(r.outcome) {
        Ok(SessionResolveOutcome::NotFound) => {
            // the one miss encoding: nothing but the time may ride with it
            if r.session.is_some() || r.standing_state_generation != 0 || !r.cluster_id.is_empty() {
                return Err(MalformedResult);
            }
            None
        }
        Ok(SessionResolveOutcome::Found) => {
            let s = r.session.ok_or(MalformedResult)?;
            let cluster =
                ClusterId::from_bytes(id16(&r.cluster_id)?).map_err(|_| MalformedResult)?;
            let row_cluster =
                ClusterId::from_bytes(id16(&s.cluster_id)?).map_err(|_| MalformedResult)?;
            let state = match (s.state, s.revoke_reason) {
                (1, 0) => SessionState::Active,
                (2, 1) => SessionState::Revoked {
                    reason: RevokeReason::Logout,
                },
                (2, 2) => SessionState::Revoked {
                    reason: RevokeReason::Administrative,
                },
                (2, 3) => SessionState::Revoked {
                    reason: RevokeReason::RefreshReuse,
                },
                (3, 0) => SessionState::Expired,
                _ => return Err(MalformedResult),
            };
            // fail closed: no restriction is enforced for cluster sessions, so one is never read
            if s.restriction != 0 {
                return Err(MalformedResult);
            }
            let record = ClusterSessionView {
                session_id: CredentialId::from_bytes(id16(&s.session_id)?)
                    .map_err(|_| MalformedResult)?,
                principal_id: PrincipalId::from_bytes(id16(&s.principal_id)?)
                    .map_err(|_| MalformedResult)?,
                authority: AuthorityScope::Cluster(row_cluster),
                audience: Audience::ClusterMgmt(row_cluster),
                assurance: Assurance::new(
                    u8::try_from(s.aal).map_err(|_| MalformedResult)?,
                    u16::try_from(s.factors).map_err(|_| MalformedResult)?,
                )
                .map_err(|_| MalformedResult)?,
                auth_time_ms: s.auth_time_ms,
                principal_state_generation: PrincipalStateGeneration::new(
                    s.principal_state_generation,
                )
                .ok_or(MalformedResult)?,
                access_hash: TokenHash::from_bytes(
                    <[u8; 32]>::try_from(s.access_hash.as_slice()).map_err(|_| MalformedResult)?,
                ),
                access_expires_at_ms: s.access_expires_at_ms,
                idle_expires_at_ms: s.idle_expires_at_ms,
                absolute_expires_at_ms: s.absolute_expires_at_ms,
                state,
                restriction: Restriction::None,
            };
            let standing = PrincipalStateGeneration::new(r.standing_state_generation)
                .map(|state_generation| ClusterStanding { state_generation });
            Some((ResolvedSession { record, standing }, cluster))
        }
        _ => return Err(MalformedResult),
    };
    Ok(Decoded { time, found })
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
