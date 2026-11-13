//! S1.18 cluster session verifier, step 3 (nv-stx5's SEAM-03 ruling of 13 November 2026, conditions 1-4; SEAM-14
//! §3.7): the CP-019 half of one `internal.auz.session_resolve` dispatch. It finds the cluster Session `0x28` an
//! access-token hash names and its principal's Principal `0x04` row, and converts them to nv-stx-auth's cluster types
//! ([`to_cluster_view`]), which `nv_stx_auth::cluster_session::verify_cluster_access` checks.
//!
//! - **Scope.** Only a `ClusterSessionRead` scope, built from a kernel-minted `ClusterSessionReadGrant`
//!   (`MetadataScope::for_cluster_session_read`). The store's gate admits under it exact-key point gets of `0x29`,
//!   `0x28` and `0x04` and nothing else (`nv_stx_metadata::scope_gate`); this module adds the order: the `0x29` row
//!   first, then the `0x28` row its `credential_id` names, then the `0x04` row under the home scope that `0x28` row
//!   names. The home scope is taken only from the `0x28` row, never from the caller.
//! - **Reads.** One system-scope snapshot reads the `0x29` index (credential kind 1, the hash) and then the `0x28`
//!   session; a second, separate exact read under the same scope (the same grant) reads the `0x04` principal under the
//!   session's home scope. Two snapshots are fine for this check: the chain check below re-binds the three rows to one
//!   another, and a principal changed between the two reads is read as it now is (its state and `state_generation` are
//!   what the check needs current). No range read, no write, no cache: every dispatch reads again.
//! - **Concealed misses.** Every miss answers `Ok(None)` alike: no index row, no session row, no principal row, a row
//!   that does not decode or is stamped for another owner, and a chain that does not bind (`check_session_chain`: the
//!   rows disagree, or the principal is not Active at the session's `principal_state_generation`). Nothing logs the
//!   token or its hash (the hash is an index key and a credential). A decode or owner fault logs one
//!   `tracing::error!` naming only the family and the reason; a principal no longer in standing is an ordinary miss
//!   and logs nothing.
//! - **Fail closed.** A store failure (the store unreachable, a deadline, a refused scope) is `Err`, never a miss.
//!   The cluster ID is the caller's verified infrastructure catalog's (`Catalog::cluster()`, bound to the trust
//!   bundle's cluster at load; the bed's `BedConfigSource::cluster()`): no metadata record holds it (the ClusterBootstrap
//!   `0x2B` latch records the first tenant, not the cluster, and only its own purpose reads it). A host with no
//!   verified catalog passes `None`, and the lookup fails closed (`ERR_DEPENDENCY_UNAVAILABLE`) before any read.

use nv_stx_auth::cluster_session::{ClusterSessionView, ClusterStanding, ResolvedSession};
use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{Assurance, Restriction, RevokeReason, SessionState};
use nv_stx_auth::token::TokenHash;
use nv_stx_errors::{ErrorCode, NvStxError, err, md};
use nv_stx_metadata::authority::{
    ClusterSessionKey, CredentialHashIndexKey, GuardedTxn, MdError, MetadataAuthority,
    MetadataScope, PrincipalKey, ScopePurpose, TxnMode, TxnOptions,
};
use nv_stx_metadata::records::cluster_session::{
    ChainMismatch, ClusterSessionRecord, CredentialHashIndexRecord, KIND_ACCESS_TOKEN,
    PRINCIPAL_ACTIVE, PrincipalRecord, STATE_ACTIVE, STATE_EXPIRED, STATE_REVOKED,
    check_session_chain,
};
use nv_stx_types::generation::PrincipalStateGeneration;
use nv_stx_types::id::{ClusterId, CredentialId, PrincipalId, TenantId};
use nv_stx_types::principal::{AuthorityScope, PrincipalHome};

/// What one lookup found: the session, its principal, the principal's home scope (taken from the session row; `None`
/// is the system scope) and the cluster the caller's verified catalog names.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedClusterSession {
    /// The `0x28` Session row the `0x29` index named.
    pub session: ClusterSessionRecord,
    /// The `0x04` Principal row, read under `home`.
    pub principal: PrincipalRecord,
    /// The session's home: `None` for the system scope, else the tenant.
    pub home: Option<[u8; 16]>,
    /// The cluster this host serves (its verified catalog's).
    pub cluster: ClusterId,
}

impl core::fmt::Debug for ResolvedClusterSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-14 INV-AUZ-42: no token hash in a log (the session row carries the access and refresh hashes)
        f.debug_struct("ResolvedClusterSession")
            .field("home", &self.home)
            .field("cluster", &self.cluster)
            .finish_non_exhaustive()
    }
}

/// A read-only transaction: no mutation, no write bytes, the scope's (the grant's) deadline.
fn read_only(scope: &MetadataScope) -> TxnOptions {
    TxnOptions {
        mode: TxnMode::Optimistic,
        max_mutations: 0,
        max_write_bytes: 0,
        deadline: scope.deadline(),
    }
}

/// The codes of a fault confined to one stored row (it did not decode, names another key, is stamped for another
/// owner, or needs what this reader does not know): answered as a miss, never as a store failure.
const RECORD_FAULTS: [ErrorCode; 4] = [
    md::MD_VALUE_MALFORMED,
    md::MD_SCHEMA_TOO_NEW,
    md::MD_OWNERSHIP_MISMATCH,
    md::MD_UNKNOWN_REQUIRED_CAPABILITY,
];

/// One point read's answer with a record fault concealed as absent (one `error!` naming `family` and the fault's
/// code), every other error passed on.
fn concealed<R>(
    family: &'static str,
    got: Result<Option<R>, MdError>,
) -> Result<Option<R>, MdError> {
    match got {
        Ok(v) => Ok(v),
        Err(e) if RECORD_FAULTS.contains(&e.code()) => {
            // SEAM-03 INV-MD-05: (nv-stx5's ruling, condition 4) a row that fails the §3.5 checks answers as a miss;
            // the log names the family and the reason only, never the key (the 0x29 key is the token hash)
            tracing::error!(
                family,
                reason = %e.code(),
                "cluster session lookup: a stored row failed its checks; answered as no session"
            );
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// A concealed miss for a row whose own fields cannot form the next key (the body checks make this unreachable).
fn fault(family: &'static str, reason: &'static str) -> Option<ResolvedClusterSession> {
    tracing::error!(
        family,
        reason,
        "cluster session lookup: a stored row failed its checks; answered as no session"
    );
    None
}

/// Finds the cluster session `token_hash` indexes and its principal (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION` for a scope that is not `ClusterSessionRead`, before anything is read.
/// - `ERR_DEPENDENCY_UNAVAILABLE` when `cluster` is `None` (no verified catalog), before anything is read.
/// - The store's failure class (`MD_DEADLINE`, `MD_QUORUM_UNAVAILABLE`, ...): never a miss.
pub async fn resolve<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
    cluster: Option<ClusterId>,
    token_hash: &[u8; 32],
) -> Result<Option<ResolvedClusterSession>, MdError> {
    // SEAM-03 INV-MD-02: only the grant's read-only scope looks a session up
    if scope.purpose() != ScopePurpose::ClusterSessionRead {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    // fail closed: no cluster identity, no session (the session's audience could not be checked), before any snapshot.
    // The cluster ID is only ever the caller's verified catalog's: never request bytes, never a 0x28 or 0x29 body (the
    // 0x28 row's cluster_id is the session's claim, which the verifier checks against this one)
    let Some(cluster) = cluster else {
        return Err(NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build());
    };

    // snapshot 1 (system scope): the index, then the session it names
    let mut txn = authority.begin(scope, read_only(scope)).await?;
    let first = index_then_session(&mut txn, token_hash).await;
    let _ = txn.rollback().await;
    let Some((index, session_key, session)) = first? else {
        return Ok(None);
    };

    // the home scope comes from the 0x28 row only (nv-stx5's ruling: the 0x04 read is an exact read under it)
    let home = match session.home_tenant_id.len() {
        0 => None,
        16 => match <[u8; 16]>::try_from(session.home_tenant_id.as_slice())
            .ok()
            .and_then(|b| TenantId::from_bytes(b).ok())
        {
            Some(t) => Some(t),
            None => return Ok(fault("0x28", "home_tenant_id")),
        },
        _ => return Ok(fault("0x28", "home_tenant_id")),
    };
    let Some(principal_id) = <[u8; 16]>::try_from(session.principal_id.as_slice())
        .ok()
        .and_then(|b| PrincipalId::from_bytes(b).ok())
    else {
        return Ok(fault("0x28", "principal_id"));
    };

    // snapshot 2: a separate exact read of the principal under that home, with the same scope (the same grant). Two
    // snapshots are fine for this check (module docs).
    let mut txn = authority.begin(scope, read_only(scope)).await?;
    let got = txn
        .get::<PrincipalRecord>(&PrincipalKey {
            home,
            principal: principal_id,
        })
        .await
        .map(|o| o.map(|v| v.record));
    let _ = txn.rollback().await;
    let Some(principal) = concealed("0x04", got)? else {
        return Ok(None);
    };

    let home = home.map(|t| *t.as_bytes());
    // SEAM-03 INV-MD-05: (nv-stx5's ruling, conditions 1 and 4) the three rows bind to one another and to the key
    match check_session_chain(
        KIND_ACCESS_TOKEN,
        token_hash,
        &index,
        &session_key,
        &session,
        home.as_ref(),
        &principal,
    ) {
        Ok(()) => Ok(Some(ResolvedClusterSession {
            session,
            principal,
            home,
            cluster,
        })),
        // a principal of this session and home that is no longer Active at the session's generation: an ordinary miss
        Err(ChainMismatch::Principal)
            if principal.principal_id == session.principal_id
                && principal.home_tenant_id == session.home_tenant_id =>
        {
            Ok(None)
        }
        Err(m) => Ok(fault(
            "chain",
            match m {
                ChainMismatch::Index => "index",
                ChainMismatch::Session => "session",
                ChainMismatch::Principal => "principal",
            },
        )),
    }
}

/// The index row and the session row it names: `None` for a miss (concealed faults included).
async fn index_then_session<T: GuardedTxn>(
    txn: &mut T,
    token_hash: &[u8; 32],
) -> Result<Option<(CredentialHashIndexRecord, [u8; 16], ClusterSessionRecord)>, MdError> {
    let got = txn
        .get::<CredentialHashIndexRecord>(&CredentialHashIndexKey {
            credential_kind: KIND_ACCESS_TOKEN,
            token_hash: *token_hash,
        })
        .await
        .map(|o| o.map(|v| v.record));
    let Some(index) = concealed("0x29", got)? else {
        return Ok(None);
    };
    let Some(session_id) = <[u8; 16]>::try_from(index.credential_id.as_slice())
        .ok()
        .and_then(|b| CredentialId::from_bytes(b).ok())
    else {
        tracing::error!(
            family = "0x29",
            reason = "credential_id",
            "cluster session lookup: a stored row failed its checks; answered as no session"
        );
        return Ok(None);
    };
    let got = txn
        .get::<ClusterSessionRecord>(&ClusterSessionKey { session_id })
        .await
        .map(|o| o.map(|v| v.record));
    let Some(session) = concealed("0x28", got)? else {
        return Ok(None);
    };
    Ok(Some((index, *session_id.as_bytes(), session)))
}

/// The nv-stx-auth view of a resolved session and its principal's standing (present only while the `0x04` row is
/// Active), with the cluster `verify_cluster_access` checks the session's audience and authority against. The
/// session's authority and audience are its own row's `cluster_id`, never the catalog's, so a session of another
/// cluster is refused by the verifier rather than relabelled here. `None` (one `error!`, family and field only) for a
/// row whose fields do not form the view; the row checks make that unreachable for a decoded row.
#[must_use]
pub fn to_cluster_view(r: &ResolvedClusterSession) -> Option<(ResolvedSession, ClusterId)> {
    let view = view_of(&r.session);
    let Some(record) = view else {
        tracing::error!(
            family = "0x28",
            reason = "view",
            "cluster session lookup: a stored row failed its checks; answered as no session"
        );
        return None;
    };
    let standing = if r.principal.state == PRINCIPAL_ACTIVE {
        // SEAM-14 (nv-stx7's ruling, KMS 2e (ii-a2)): kind and home from this same 0x04 read, never defaulted; the row
        // checks (kind 1..=6, home empty or a 16-byte non-zero tenant) make a miss here unreachable for a decoded row
        let home = if r.principal.home_tenant_id.is_empty() {
            PrincipalHome::System
        } else {
            PrincipalHome::Tenant(TenantId::from_bytes(id16(&r.principal.home_tenant_id)?).ok()?)
        };
        Some(ClusterStanding {
            state_generation: PrincipalStateGeneration::new(r.principal.state_generation)?,
            kind: nv_stx_auth::cluster_session::wire::kind_of(r.principal.kind)?,
            home,
        })
    } else {
        None
    };
    Some((ResolvedSession { record, standing }, r.cluster))
}

fn id16(b: &[u8]) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(b).ok()
}

fn view_of(s: &ClusterSessionRecord) -> Option<ClusterSessionView> {
    let cluster = ClusterId::from_bytes(id16(&s.cluster_id)?).ok()?;
    let state = match (s.state, s.revoke_reason) {
        (STATE_ACTIVE, 0) => SessionState::Active,
        (STATE_REVOKED, 1) => SessionState::Revoked {
            reason: RevokeReason::Logout,
        },
        (STATE_REVOKED, 2) => SessionState::Revoked {
            reason: RevokeReason::Administrative,
        },
        (STATE_REVOKED, 3) => SessionState::Revoked {
            reason: RevokeReason::RefreshReuse,
        },
        (STATE_EXPIRED, 0) => SessionState::Expired,
        _ => return None,
    };
    // fail closed: a restricted cluster row is never read as unrestricted
    if s.restriction != 0 {
        return None;
    }
    Some(ClusterSessionView {
        session_id: CredentialId::from_bytes(id16(&s.session_id)?).ok()?,
        principal_id: PrincipalId::from_bytes(id16(&s.principal_id)?).ok()?,
        authority: AuthorityScope::Cluster(cluster),
        audience: Audience::ClusterMgmt(cluster),
        assurance: Assurance::new(u8::try_from(s.aal).ok()?, u16::try_from(s.factors).ok()?)
            .ok()?,
        auth_time_ms: s.auth_time_ms,
        principal_state_generation: PrincipalStateGeneration::new(s.principal_state_generation)?,
        access_hash: TokenHash::from_bytes(<[u8; 32]>::try_from(s.access_hash.as_slice()).ok()?),
        access_expires_at_ms: s.access_expires_at_ms,
        idle_expires_at_ms: s.idle_expires_at_ms,
        absolute_expires_at_ms: s.absolute_expires_at_ms,
        state,
        restriction: Restriction::None,
    })
}

#[cfg(test)]
#[path = "cluster_session_tests.rs"]
mod tests;
