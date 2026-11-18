#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::Cell;

use nv_stx_types::id::{ClusterId, CredentialId, NodeId, PrincipalId};

use super::*;
use crate::session::{Assurance, RevokeReason};
use crate::token::IssuedToken;

const T0: u64 = 1_800_000_000_000; // auth time, Unix ms
const NOW: u64 = T0 + 10 * MINUTE_MS;

fn cluster(b: u8) -> ClusterId {
    ClusterId::from_bytes([b; 16]).unwrap()
}

fn sgen(n: u64) -> PrincipalStateGeneration {
    PrincipalStateGeneration::new(n).unwrap()
}

/// An active cluster-9 session for `tok`, issued at T0 with the §3.7 defaults (access 15 min, idle 60 min, absolute
/// 12 h), its principal at state generation 3 when it was issued.
fn record(tok: &IssuedToken) -> ClusterSessionView {
    ClusterSessionView {
        session_id: CredentialId::from_bytes([0x51; 16]).unwrap(),
        principal_id: PrincipalId::from_bytes([0xa1; 16]).unwrap(),
        authority: AuthorityScope::Cluster(cluster(9)),
        audience: Audience::ClusterMgmt(cluster(9)),
        assurance: Assurance::new(1, 0).unwrap(),
        auth_time_ms: T0,
        principal_state_generation: sgen(3),
        access_hash: tok.hash(),
        access_expires_at_ms: T0 + 15 * MINUTE_MS,
        idle_expires_at_ms: T0 + 60 * MINUTE_MS,
        absolute_expires_at_ms: T0 + 12 * HOUR_MS,
        state: SessionState::Active,
        restriction: Restriction::None,
    }
}

/// The principal's `0x04` row Active at state generation 3.
fn standing() -> Option<ClusterStanding> {
    Some(ClusterStanding {
        state_generation: sgen(3),
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(nv_stx_types::id::TenantId::from_bytes([0x61; 16]).unwrap()),
    })
}

/// Verifies `presented` against a store holding `found` for storage's `cluster`, whose answer brings trusted time `now`
/// (`None`: none); also answers how often the lookup ran.
fn verify(
    presented: &str,
    now: Option<u64>,
    found: Result<Option<ResolvedSession>, ResolveFailure>,
    cluster: ClusterId,
) -> (Result<VerifiedClusterSession, ClusterRefusal>, u32) {
    let calls = Cell::new(0);
    let mut answer = Some(found);
    let mut resolve = |_: &TokenHash| {
        calls.set(calls.get() + 1);
        answer.take().unwrap().map(|o| ResolveAnswer {
            now_ms: now,
            found: o.map(|r| (r, cluster)),
        })
    };
    let r = verify_cluster_access(presented, &mut resolve);
    (r, calls.get())
}

fn ok(rec: ClusterSessionView) -> Result<Option<ResolvedSession>, ResolveFailure> {
    Ok(Some(ResolvedSession {
        record: rec,
        standing: standing(),
    }))
}

/// ALLOW: an active session of this cluster, inside every deadline, with its principal active at the session's
/// generations, verifies once, and the view names its session, principal and audience.
#[test]
fn allow_an_in_window_session_of_this_cluster() {
    let tok = token::issue(TokenKind::Access).unwrap();
    let (r, calls) = verify(tok.text(), Some(NOW), ok(record(&tok)), cluster(9));
    let v = r.unwrap();
    assert_eq!(calls, 1);
    assert_eq!(v.audience, Audience::ClusterMgmt(cluster(9)));
    assert_eq!(v.principal_id, record(&tok).principal_id);
    assert_eq!(v.session_id, record(&tok).session_id);
    // (KMS 2e (ii-a2)) the principal's kind and home are the standing's, from the same 0x04 read
    let s = standing().unwrap();
    assert_eq!((v.principal_kind, v.principal_home), (s.kind, s.home));
    // one millisecond before each deadline still verifies
    let edge = T0 + 15 * MINUTE_MS - 1;
    assert!(
        verify(tok.text(), Some(edge), ok(record(&tok)), cluster(9))
            .0
            .is_ok()
    );
}

/// DENY (SEAM-14 §3.7 L721, §3.8 placement; XO ruling TT-A1): an answer without trusted time is AUZ_TIME_UNTRUSTED
/// (503, retryable) before anything it found is looked at: a valid session, an unknown token and an expired session
/// alike. A store failure stays AUZ_DEPENDENCY_UNAVAILABLE. ALLOW: the same valid session with time verifies.
#[test]
fn deny_untrusted_time_refuses_whatever_the_answer_found() {
    let tok = token::issue(TokenKind::Access).unwrap();
    let mut expired = record(&tok);
    expired.access_expires_at_ms = T0;
    for found in [ok(record(&tok)), Ok(None), ok(expired)] {
        let (r, calls) = verify(tok.text(), None, found, cluster(9));
        assert_eq!(r.unwrap_err(), ClusterRefusal::TimeUntrusted);
        assert_eq!(calls, 1, "the one lookup brought no time");
    }
    let (r, _) = verify(
        tok.text(),
        None,
        Err(ResolveFailure::Unavailable),
        cluster(9),
    );
    assert_eq!(r.unwrap_err(), ClusterRefusal::DependencyUnavailable);
    // a malformed token is refused first, as an unknown one, with no lookup
    let (r, calls) = verify("nvx1a_short", None, ok(record(&tok)), cluster(9));
    assert_eq!(r.unwrap_err(), ClusterRefusal::TokenInvalid);
    assert_eq!(calls, 0);
    assert!(
        verify(tok.text(), Some(NOW), ok(record(&tok)), cluster(9))
            .0
            .is_ok()
    );
}

/// DENY: past the access, idle or absolute deadline (each at exactly the deadline) is AUZ_TOKEN_EXPIRED.
#[test]
fn deny_expired_access_idle_and_absolute() {
    let tok = token::issue(TokenKind::Access).unwrap();
    // access deadline
    let (r, _) = verify(
        tok.text(),
        Some(T0 + 15 * MINUTE_MS),
        ok(record(&tok)),
        cluster(9),
    );
    assert_eq!(r.unwrap_err(), ClusterRefusal::TokenExpired);
    // idle: an access token that would still be valid, but the idle deadline is now
    let mut rec = record(&tok);
    rec.access_expires_at_ms = T0 + 59 * MINUTE_MS;
    rec.idle_expires_at_ms = T0 + 30 * MINUTE_MS;
    let (r, _) = verify(tok.text(), Some(T0 + 30 * MINUTE_MS), ok(rec), cluster(9));
    assert_eq!(r.unwrap_err(), ClusterRefusal::TokenExpired);
    // absolute: a session refreshed near its end, idle and access ahead of now, absolute reached
    let mut rec = record(&tok);
    let end = T0 + 12 * HOUR_MS;
    rec.access_expires_at_ms = end;
    rec.idle_expires_at_ms = end;
    let (r, _) = verify(tok.text(), Some(end), ok(rec.clone()), cluster(9));
    assert_eq!(r.unwrap_err(), ClusterRefusal::TokenExpired);
    // PRESERVE: the same record one millisecond earlier verifies
    assert!(
        verify(tok.text(), Some(end - 1), ok(rec), cluster(9))
            .0
            .is_ok()
    );
}

/// DENY: another cluster's session, a node or console audience, a node authority, and a hash that does not match
/// are each AUZ_TOKEN_INVALID (INV-AUZ-49).
#[test]
fn deny_wrong_audience_cluster_authority_or_hash() {
    let tok = token::issue(TokenKind::Access).unwrap();
    // storage reports cluster 8: a cluster-9 session is another cluster's
    let (r, _) = verify(tok.text(), Some(NOW), ok(record(&tok)), cluster(8));
    assert_eq!(r.unwrap_err(), ClusterRefusal::TokenInvalid);
    let node = NodeId::from_bytes([0x31; 16]).unwrap();
    let edits: [fn(&mut ClusterSessionView, NodeId); 4] = [
        |r, n| r.audience = Audience::NodeMgmt(n),
        |r, n| r.audience = Audience::Recovery(n),
        |r, n| r.authority = AuthorityScope::Node(n),
        |r, _| r.access_hash = TokenHash::of("nvx1a_another"),
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut rec = record(&tok);
        edit(&mut rec, node);
        let (r, _) = verify(tok.text(), Some(NOW), ok(rec), cluster(9));
        assert_eq!(r.unwrap_err(), ClusterRefusal::TokenInvalid, "edit {i}");
    }
    // a refresh token is never an access token
    let refresh = token::issue(TokenKind::Refresh).unwrap();
    let (r, calls) = verify(refresh.text(), Some(NOW), ok(record(&tok)), cluster(9));
    assert_eq!(r.unwrap_err(), ClusterRefusal::TokenInvalid);
    assert_eq!(calls, 0);
}

/// DENY: a record claiming more than §3.7's cluster maxima is malformed and refused, never clamped (nv-stx7's ruling):
/// absolute over 24 h, idle window over 4 h, access life over 60 min, or a restricted session.
#[test]
fn deny_a_record_over_the_cluster_maxima() {
    let tok = token::issue(TokenKind::Access).unwrap();
    let edits: [fn(&mut ClusterSessionView); 4] = [
        |r| r.absolute_expires_at_ms = T0 + 24 * HOUR_MS + 1,
        // the idle and access windows count from now (nv-stx5's ruling; a cluster row has no last_used_ms)
        |r| r.idle_expires_at_ms = NOW + 4 * HOUR_MS + 1,
        |r| r.access_expires_at_ms = NOW + 60 * MINUTE_MS + 1,
        |r| r.restriction = Restriction::HostMaintenance,
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut rec = record(&tok);
        edit(&mut rec);
        let (r, _) = verify(tok.text(), Some(NOW), ok(rec), cluster(9));
        assert_eq!(r.unwrap_err(), ClusterRefusal::TokenInvalid, "edit {i}");
    }
    // PRESERVE: exactly at each maximum verifies
    let mut rec = record(&tok);
    rec.absolute_expires_at_ms = T0 + 24 * HOUR_MS;
    rec.idle_expires_at_ms = NOW + 4 * HOUR_MS;
    rec.access_expires_at_ms = NOW + 60 * MINUTE_MS;
    assert!(verify(tok.text(), Some(NOW), ok(rec), cluster(9)).0.is_ok());
}

/// DENY: a revoked session is AUZ_SESSION_REVOKED; an expired one AUZ_TOKEN_EXPIRED. A Suspended or Deleted principal
/// (CP-019 answers no standing) whose session is still inside its access deadline, and an Active principal whose state
/// generation moved since issue (suspended and reactivated), answer exactly the unknown token's error (nv-stx5's SEAM-03
/// ruling: no existence oracle; nv-stx7's SEAM-14 ruling: the moved generation renders like an unknown session).
/// PRESERVE: Active at the issue generation verifies.
#[test]
fn deny_revoked_session_and_disabled_or_moved_principal() {
    let tok = token::issue(TokenKind::Access).unwrap();
    let mut rec = record(&tok);
    rec.state = SessionState::Revoked {
        reason: RevokeReason::Administrative,
    };
    assert_eq!(
        verify(tok.text(), Some(NOW), ok(rec), cluster(9))
            .0
            .unwrap_err(),
        ClusterRefusal::SessionRevoked
    );
    let mut rec = record(&tok);
    rec.state = SessionState::Expired;
    assert_eq!(
        verify(tok.text(), Some(NOW), ok(rec), cluster(9))
            .0
            .unwrap_err(),
        ClusterRefusal::TokenExpired
    );
    // the oracle: what an unknown token answers
    let unknown = verify(tok.text(), Some(NOW), Ok(None), cluster(9))
        .0
        .unwrap_err();
    assert_eq!(unknown, ClusterRefusal::TokenInvalid);
    for (why, s) in [
        ("suspended", None),
        ("deleted", None),
        (
            "state generation moved",
            Some(ClusterStanding {
                state_generation: sgen(4),
                ..standing().unwrap()
            }),
        ),
    ] {
        let found = Ok(Some(ResolvedSession {
            record: record(&tok),
            standing: s,
        }));
        let refused = verify(tok.text(), Some(NOW), found, cluster(9))
            .0
            .unwrap_err();
        assert_eq!(refused, unknown, "{why}");
        assert_eq!(refused.code(), unknown.code(), "{why}");
    }
    // PRESERVE: Active at the generation the session was issued at
    assert!(
        verify(tok.text(), Some(NOW), ok(record(&tok)), cluster(9))
            .0
            .is_ok()
    );
}

/// DENY: an unknown token is AUZ_TOKEN_INVALID; a store that cannot be read is AUZ_DEPENDENCY_UNAVAILABLE (503), never
/// a 401 that would send the client to log in again.
#[test]
fn deny_unknown_token_and_unreadable_store() {
    let tok = token::issue(TokenKind::Access).unwrap();
    let (r, calls) = verify(tok.text(), Some(NOW), Ok(None), cluster(9));
    assert_eq!(r.unwrap_err(), ClusterRefusal::TokenInvalid);
    assert_eq!(calls, 1);
    let (r, _) = verify(
        tok.text(),
        Some(NOW),
        Err(ResolveFailure::Unavailable),
        cluster(9),
    );
    assert_eq!(r.unwrap_err(), ClusterRefusal::DependencyUnavailable);
}

/// SEAM-14 §6 "Metadata quorum loss"; SEAM-20 OD-ERR-18, CT-ERR-09 (unit half). DENY: a lookup the caller classified
/// as quorum loss is `MD_QUORUM_UNAVAILABLE`, never an AUZ code, and any other failure stays
/// `AUZ_DEPENDENCY_UNAVAILABLE`: two distinct refusals, both without a session. Each is decided before anything
/// token-specific: a valid token, a revoked session's, an unknown one and a well-formed random one get the same
/// refusal after one lookup. PRESERVE: the valid token verifies against a store that answers.
#[test]
fn quorum_loss_stays_md_quorum_unavailable_and_any_other_failure_is_dependency_unavailable() {
    let tok = token::issue(TokenKind::Access).unwrap();
    let revoked = token::issue(TokenKind::Access).unwrap();
    let unknown = token::issue(TokenKind::Access).unwrap();
    let random = token::issue(TokenKind::Access).unwrap();
    for (failure, want) in [
        (
            ResolveFailure::QuorumUnavailable,
            ClusterRefusal::QuorumUnavailable,
        ),
        (
            ResolveFailure::Unavailable,
            ClusterRefusal::DependencyUnavailable,
        ),
    ] {
        for presented in [&tok, &revoked, &unknown, &random] {
            let (r, calls) = verify(presented.text(), Some(NOW), Err(failure), cluster(9));
            assert_eq!(r.unwrap_err(), want, "{failure:?}");
            assert_eq!(calls, 1);
        }
    }
    assert_eq!(
        ClusterRefusal::QuorumUnavailable.code(),
        "MD_QUORUM_UNAVAILABLE"
    );
    assert_ne!(
        ClusterRefusal::QuorumUnavailable.code(),
        ClusterRefusal::DependencyUnavailable.code()
    );
    assert!(
        verify(tok.text(), Some(NOW), ok(record(&tok)), cluster(9))
            .0
            .is_ok()
    );
}

/// Every refusal names a code the SEAM-20 registry holds (the generated tables from `schemas/errors/`, an independent
/// source), at the kind SEAM-14 §6 gives it, and the six codes are distinct: quorum loss is SEAM-03's
/// `quorum_unavailable` code, the dependency failure AUZ's `dependency_unavailable` one, and the three token answers
/// keep their AUZ codes unchanged.
#[test]
fn every_refusal_is_a_registered_code_of_its_kind() {
    use nv_stx_errors::ErrorKind as K;
    let rows = [
        (ClusterRefusal::TokenInvalid, "AUZ_TOKEN_INVALID", None),
        (
            ClusterRefusal::DependencyUnavailable,
            "AUZ_DEPENDENCY_UNAVAILABLE",
            Some(K::DependencyUnavailable),
        ),
        (
            ClusterRefusal::QuorumUnavailable,
            "MD_QUORUM_UNAVAILABLE",
            Some(K::QuorumUnavailable),
        ),
        (ClusterRefusal::TimeUntrusted, "AUZ_TIME_UNTRUSTED", None),
        (ClusterRefusal::TokenExpired, "AUZ_TOKEN_EXPIRED", None),
        (ClusterRefusal::SessionRevoked, "AUZ_SESSION_REVOKED", None),
    ];
    let mut codes = Vec::new();
    for (refusal, name, kind) in rows {
        assert_eq!(refusal.code(), name);
        assert_eq!(refusal.to_string(), name);
        let entry = nv_stx_errors::registry::lookup_name(name)
            .unwrap_or_else(|| panic!("{name} is not registered"));
        if let Some(k) = kind {
            assert_eq!(entry.kind(), k, "{name}");
        }
        codes.push(name);
    }
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), 6);
}
